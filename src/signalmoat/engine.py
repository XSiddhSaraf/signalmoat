"""The SignalMoat decision engine.

One engine, three ways to put it in front of an app:

* ``signalmoat.SignalMoat``   -- ASGI middleware (FastAPI, Starlette, ...)
* ``signalmoat proxy``        -- reverse proxy in front of an app in any language
* ``signalmoat sidecar``      -- decision API used by the Node and ASP.NET middleware

Pipeline per request:
    banned IP? -> honeypot? -> identify agent (Web Bot Auth / published networks / User-Agent)
    -> policy rules -> rate limits -> session-hijack check
and, once the app has answered: scan detection (bursts of not-found paths),
sensitive-action watch, and sign-in monitoring (status codes or the app's
outcome header, per IP, per account and site-wide).
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Union

from .alerts import Alert, AlertDispatcher
from .clientip import network_prefix, resolve_client_ip
from .config import Config, RateLimit, load_config
from .detectors import (
    AuthOutcome,
    HoneypotDetector,
    LoginMonitor,
    ScanDetector,
    SessionMonitor,
    parse_auth_outcome,
)
from .identity import AgentIdentity, classify
from .ja4 import JA4, browser_mismatch
from .ja4 import from_headers as ja4_from_headers
from .networks import NetworkRegistry
from .paths import normalize_decoded_path, normalize_match_path, path_matches
from .policy import evaluate
from .state import NS_RATE, StateBackend, StateUnavailable, build_state
from .webbotauth import (
    Fetcher,
    KeyDirectory,
    VerificationResult,
    WebBotAuthVerifier,
    _httpx_fetch,
    normalize_authority,
)

log = logging.getLogger("signalmoat")

UNKNOWN_IP = "unknown"
_SESSION_TITLES = {
    "device_change": "Session token used from a different device — possible session hijack",
    "tls_change": "Session token replayed from a different TLS client — possible stolen cookie",
    "country_change": "Session moved to another country — possible session hijack",
}
_HIGH_RISK_SIGNATURE_FAILURES = {"bad signature", "replayed nonce"}
_MAX_ALERT_PATH = 200
_MAX_ALERT_METHOD = 16


@dataclass
class RequestInfo:
    """What the engine needs to know about one HTTP request.

    ``path`` is the raw request path exactly as the client sent it (needed to
    verify signatures); ``match_path`` is its canonical form used for rules.
    Header names are lower-case; duplicates are kept in order.
    """

    method: str
    scheme: str
    authority: str
    path: str
    query: str
    headers: list[tuple[str, str]]
    match_path: str

    def header_values(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k == name]

    @classmethod
    def from_parts(
        cls,
        *,
        method: str,
        scheme: str,
        host: str,
        target: str,
        headers: Iterable[tuple[str, str]],
    ) -> RequestInfo:
        """Build from a raw request target (``/path?query``) and header pairs."""
        raw_path, _, query = target.partition("?")
        raw_path = raw_path or "/"
        lowered = [(str(k).lower(), str(v)) for k, v in headers]
        if not host:
            host = next((v for k, v in lowered if k == "host"), "")
        scheme = scheme.lower()
        return cls(
            method=method.upper(),
            scheme=scheme,
            authority=normalize_authority(host, scheme),
            path=raw_path,
            query=query,
            headers=lowered,
            match_path=normalize_match_path(raw_path),
        )

    @classmethod
    def from_scope(cls, scope: Any) -> RequestInfo:
        """Build from an ASGI HTTP or WebSocket scope.

        A WebSocket handshake is an HTTP GET; ``ws``/``wss`` map to ``http``/``https``.
        """
        headers = [(k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in scope.get("headers", [])]
        scheme = {"ws": "http", "wss": "https"}.get(scope.get("scheme", "http"), scope.get("scheme", "http"))
        host = next((v for k, v in headers if k == "host"), "")
        if not host and scope.get("server"):
            server_host, server_port = scope["server"][0], scope["server"][1]
            host = f"{server_host}:{server_port}" if server_port else str(server_host)
        raw = scope.get("raw_path")
        if raw:
            raw_path = raw.decode("latin-1").split("?", 1)[0] or "/"
            match_path = normalize_match_path(raw_path)
        else:  # no raw path available: scope["path"] is already percent-decoded
            raw_path = scope.get("path", "/") or "/"
            match_path = normalize_decoded_path(raw_path)
        return cls(
            method=scope.get("method", "GET").upper(),
            scheme=scheme,
            authority=normalize_authority(host, scheme),
            path=raw_path,
            query=scope.get("query_string", b"").decode("latin-1"),
            headers=headers,
            match_path=match_path,
        )


@dataclass
class Verdict:
    request: RequestInfo
    client_ip: str
    identity: AgentIdentity
    block_status: Optional[int] = None
    #: True when the caller should report the response status (login monitoring).
    watch_response: bool = False
    #: JA4 TLS fingerprint from the trusted TLS terminator, when enabled and present.
    ja4: Optional[JA4] = None

    @property
    def blocked(self) -> bool:
        return self.block_status is not None


class Engine:
    def __init__(
        self,
        config: Union[Config, str, Path, dict, None] = None,
        *,
        dispatcher: Optional[AlertDispatcher] = None,
        key_fetcher: Fetcher = _httpx_fetch,
        clock: Callable[[], float] = time.time,
        state: Optional[StateBackend] = None,
    ) -> None:
        if isinstance(config, Config):
            self.config = config
        else:
            self.config = load_config(config if config is not None else {})
        cfg = self.config
        #: Bans, counters, nonces and session fingerprints (per process, or shared via Redis).
        self.state: StateBackend = state if state is not None else build_state(cfg.state, cfg.limits.max_tracked_keys)
        shared = cfg.state.backend != "memory" or state is not None
        if dispatcher is None:
            dispatcher = AlertDispatcher.from_config(cfg.alerts, shared_state=self.state if shared else None)
        elif shared:
            dispatcher.use_shared_state(self.state)
        self.alerts = dispatcher
        self._verifier: Optional[WebBotAuthVerifier] = None
        if cfg.web_bot_auth.enabled and cfg.web_bot_auth.trusted_agents:
            directory = KeyDirectory(cfg.web_bot_auth, fetcher=key_fetcher, clock=clock)
            self._verifier = WebBotAuthVerifier(cfg.web_bot_auth, directory, clock=clock, state=self.state)
        self._honeypot = HoneypotDetector(cfg.honeypots)
        self._login = LoginMonitor(cfg.login, self.state)
        self._sessions = SessionMonitor(cfg.session, self.state)
        self._scan = ScanDetector(cfg.scan, self.state)
        #: Named network lists from ``networks`` and ``network_files``.
        self.networks = NetworkRegistry.from_config(cfg.networks, cfg.network_files)
        self._agent_networks = {name.lower(): net for name, net in cfg.agent_networks.items()}

    def fail_open_for(self, path: str) -> bool:
        """Whether a request to ``path`` (raw) may pass when it could not be screened."""
        if not self.config.fail_open:
            return False
        if not self.config.fail_closed_paths:
            return True
        return not path_matches(normalize_match_path(path.partition("?")[0] or "/"), self.config.fail_closed_paths)

    def _wants_response(self, method: str, match_path: str) -> bool:
        if self._scan.enabled or self._login.is_login_path(match_path):
            return True
        method = method.upper()
        return any(
            ("*" in rule.methods or method in rule.methods) and path_matches(match_path, rule.paths)
            for rule in self.config.watch
        )

    def _state_outage(self, method: str, path: str, reason: str) -> None:
        self.alerts.emit(
            Alert(
                type="state_unavailable",
                severity="critical",
                title="SignalMoat cannot reach its shared state store — requests are not fully screened",
                detail=f"{reason[:200]}; fail_open={self.config.fail_open}",
                client_ip=UNKNOWN_IP,
                method=method.upper()[:_MAX_ALERT_METHOD],
                path=path[:_MAX_ALERT_PATH],
                agent="-",
                action_taken=(
                    "requests refused (503)"
                    if not self.config.fail_open
                    else "requests pass unscreened, except fail_closed_paths (503)"
                    if self.config.fail_closed_paths
                    else "requests pass unscreened"
                ),
                dedupe_key="state_unavailable",
            )
        )

    @property
    def enforcing(self) -> bool:
        return self.config.mode == "enforce"

    async def aclose(self) -> None:
        """Flush pending alerts and close HTTP and Redis clients (call on shutdown)."""
        await self.alerts.aclose()
        await self.state.aclose()

    # -- request side --------------------------------------------------------

    async def inspect(self, request: RequestInfo, peer_ip: Optional[str]) -> Verdict:
        """Classify the caller and decide whether the request may proceed.

        ``peer_ip`` is the address of the TCP peer (which may be your own
        load balancer); the real client is derived using ``trusted_proxy_hops``.
        Raises :class:`~signalmoat.state.StateUnavailable` (after a critical alert)
        when the shared state store is down; the caller applies ``fail_open``.
        """
        try:
            return await self._inspect(request, peer_ip)
        except StateUnavailable as exc:
            self._state_outage(request.method, request.path, str(exc))
            raise

    async def _inspect(self, request: RequestInfo, peer_ip: Optional[str]) -> Verdict:
        cfg = self.config
        client_ip = resolve_client_ip(peer_ip, request.header_values("x-forwarded-for"), cfg.trusted_proxy_hops)
        # An unknown address is shared by every client we could not identify, so it
        # must never be banned or rate-counted: that would punish everyone at once.
        ip_known = client_ip != UNKNOWN_IP
        user_agent = ", ".join(request.header_values("user-agent"))
        # Preliminary (User-Agent only) classification so early alerts carry context;
        # refined below once any agent signature has been verified.
        verdict = Verdict(
            request,
            client_ip,
            classify(user_agent, None, cfg.declared_bot_tokens, cfg.automation_tokens),
            watch_response=self._wants_response(request.method, request.match_path),
        )

        if self.enforcing and ip_known and await self.state.is_banned(client_ip):
            verdict.block_status = 403
            return verdict

        if self._honeypot.is_trap(request.match_path):
            banned = self.enforcing and ip_known and cfg.honeypots.ban_seconds > 0
            if banned:
                await self.state.ban(client_ip, cfg.honeypots.ban_seconds)
            self._alert(
                verdict,
                "honeypot_hit",
                "critical",
                "Decoy path requested — someone is probing this app",
                f"User-Agent: {user_agent[:200] or '-'}",
                action=("blocked; IP banned" if banned else "blocked") if self.enforcing else "observed (monitor mode)",
                dedupe=f"honeypot|{client_ip}",
            )
            if self.enforcing:
                verdict.block_status = cfg.honeypots.response_status
                return verdict

        verification: Optional[VerificationResult] = None
        if self._verifier is not None and request.header_values("signature-input"):
            verification = await self._verifier.verify(request)
            if not verification.verified:
                high = verification.reason in _HIGH_RISK_SIGNATURE_FAILURES
                self._alert(
                    verdict,
                    "agent_signature_invalid",
                    "high" if high else "low",
                    "AI agent signature failed verification" + (" — possible impersonation" if high else ""),
                    f"reason: {verification.reason}",
                    action="treated as unverified",
                    dedupe=f"sig|{client_ip}|{verification.reason}",
                )
        verdict.identity = classify(user_agent, verification, cfg.declared_bot_tokens, cfg.automation_tokens)
        if verdict.identity.kind == "declared" and verdict.identity.name and ip_known:
            verdict.identity = self._check_agent_network(verdict, verdict.identity, user_agent)

        if cfg.ja4.enabled:
            verdict.ja4 = ja4_from_headers(request.header_values(cfg.ja4.header))
            if (
                verdict.ja4 is not None
                and cfg.ja4.alert_on_browser_mismatch
                and verdict.identity.kind == "unclassified"
            ):
                reason = browser_mismatch(user_agent, verdict.ja4)
                if reason is not None:
                    self._alert(
                        verdict,
                        "ja4_browser_mismatch",
                        cfg.ja4.mismatch_severity,
                        "Client pretends to be a browser — TLS fingerprint says otherwise",
                        f"{reason}; JA4 {verdict.ja4.value}",
                        action="observed",
                        dedupe=f"ja4mismatch|{client_ip}|{verdict.ja4.value}",
                    )

        def in_networks(selectors: list[str]) -> bool:
            return self.networks.matches(selectors, client_ip)

        decision = evaluate(cfg.rules, verdict.identity, request.method, request.match_path, verdict.ja4, in_networks)
        if decision.action in ("block", "monitor") and decision.rule is not None:
            will_block = decision.action == "block" and self.enforcing
            if decision.action == "block":
                action = "blocked" if will_block else "would block (monitor mode)"
            else:
                action = "allowed (monitor rule)"
            self._alert(
                verdict,
                "policy_match",
                decision.rule.severity,
                f"Rule '{decision.rule.name}' matched {verdict.identity.label}",
                "; ".join(
                    part
                    for part in (verdict.identity.detail, f"JA4 {verdict.ja4.value}" if verdict.ja4 else "")
                    if part
                ),
                action=action,
                dedupe=f"rule|{decision.rule.name}|{client_ip}|{verdict.identity.label}",
            )
            if will_block:
                verdict.block_status = 403
                return verdict

        for limit in cfg.rate_limits:
            if not self._rate_limit_applies(limit, verdict, in_networks):
                continue
            if await self._rate_limit_exceeded(limit, verdict):
                return verdict

        country = ""
        if cfg.session.country_header:
            country = ", ".join(request.header_values(cfg.session.country_header))
        signal = await self._sessions.observe(
            request.header_values("cookie"),
            client_ip,
            user_agent,
            ", ".join(request.header_values("accept-language")),
            ja4=verdict.ja4.value if verdict.ja4 is not None else "",
            country=country,
        )
        if signal is not None:
            self._alert(
                verdict,
                f"session_{signal.kind}",
                signal.severity,
                _SESSION_TITLES.get(signal.kind, "Session moved to a new network"),
                f"{signal.detail} (session #{signal.session_hash})",
                action="allowed; review and revoke the session if unexpected",
                dedupe=f"session|{signal.kind}|{signal.session_hash}",
            )
        return verdict

    async def is_banned(self, client_ip: Optional[str]) -> bool:
        """True if ``client_ip`` is banned right now and bans are enforced.

        Used to cut off long-lived connections (WebSockets) whose IP was banned
        after they were opened.
        """
        if not self.enforcing or not client_ip or client_ip == UNKNOWN_IP:
            return False
        return await self.state.is_banned(client_ip)

    # -- response side -------------------------------------------------------

    async def on_response(
        self,
        *,
        client_ip: str,
        method: str,
        path: str,
        agent: str,
        status: int,
        auth_outcome: Optional[str] = None,
    ) -> None:
        """Record the app's response to a request.

        ``path`` is the raw request path; ``auth_outcome`` is the value of the
        app's sign-in outcome header (``login.outcome_header``), if it sent one.
        Safe to call for every response: feeds scan detection, the
        sensitive-action watch and sign-in monitoring, and ignores the rest.
        """
        try:
            await self._on_response(client_ip, method, path, agent, status, auth_outcome)
        except StateUnavailable as exc:
            self._state_outage(method, path, str(exc))
            raise

    async def _on_response(
        self, client_ip: str, method: str, path: str, agent: str, status: int, auth_outcome: Optional[str]
    ) -> None:
        cfg = self.config
        raw_path = path.partition("?")[0] or "/"
        match_path = normalize_match_path(raw_path)
        method = method.upper()[:_MAX_ALERT_METHOD]
        ip_known = client_ip != UNKNOWN_IP

        def emit(type_: str, severity: str, title: str, detail: str, action: str, dedupe: str) -> None:
            self.alerts.emit(
                Alert(
                    type=type_,
                    severity=severity,
                    title=title,
                    detail=detail,
                    client_ip=client_ip,
                    method=method,
                    path=raw_path[:_MAX_ALERT_PATH],
                    agent=agent,
                    action_taken=action,
                    dedupe_key=dedupe,
                )
            )

        if ip_known:
            scan = await self._scan.observe(client_ip, match_path, status)
            if scan is not None:
                banned = self.enforcing and cfg.scan.ban_seconds > 0
                if banned:
                    await self.state.ban(client_ip, cfg.scan.ban_seconds)
                emit(
                    "scan_detected",
                    cfg.scan.severity,
                    "Burst of requests for paths that do not exist — scanner or attack agent probing this app",
                    f"{scan.count} different not-found paths within {scan.window_seconds}s from {scan.key}",
                    "IP banned" if banned else "observed",
                    f"scan|{scan.key}",
                )

        for rule in cfg.watch:
            if (
                status in rule.statuses
                and ("*" in rule.methods or method in rule.methods)
                and path_matches(match_path, rule.paths)
            ):
                emit(
                    "sensitive_action",
                    rule.severity,
                    rule.title or f"Sensitive action '{rule.name}' succeeded",
                    f"status {status}; confirm it was the account owner, and revoke it if not",
                    "observed",
                    f"watch|{rule.name}|{client_ip}",
                )

        outcome: Optional[AuthOutcome] = None
        if cfg.login.enabled and cfg.login.outcome_header:
            outcome = parse_auth_outcome(auth_outcome)
        if outcome is None and self._login.is_login_path(match_path):
            if self._login.is_failure(status):
                outcome = AuthOutcome("failure")
            elif status in cfg.login.success_statuses:
                outcome = AuthOutcome("success")
        if outcome is None:
            return

        if outcome.result == "failure":
            for sig in await self._login.record_failure(client_ip if ip_known else None):
                if sig.scope == "ip":
                    await self._login.flag("ip", client_ip)
                    emit(
                        "login_bruteforce",
                        "high",
                        "Repeated failed logins from one IP — likely brute force",
                        f"{sig.count} failures within {sig.window_seconds}s",
                        "observed",
                        f"login|ip|{client_ip}",
                    )
                else:
                    emit(
                        "login_spike",
                        "critical",
                        "Site-wide spike in failed logins — likely credential stuffing",
                        f"{sig.count} failures within {sig.window_seconds}s across all IPs",
                        "observed",
                        "login|global",
                    )
            if outcome.account is not None:
                acct_sig = await self._login.record_account_failure(outcome.account)
                if acct_sig is not None:
                    await self._login.flag("acct", outcome.account)
                    emit(
                        "login_account_targeted",
                        "high",
                        "One account is getting repeated failed logins — targeted guessing or password spraying",
                        f"{acct_sig.count} failures within {acct_sig.window_seconds}s for account #{outcome.account}",
                        "observed",
                        f"login|acct|{outcome.account}",
                    )
            return

        flagged_by = None
        if outcome.account is not None and await self._login.is_flagged("acct", outcome.account):
            flagged_by = f"account #{outcome.account}"
        elif ip_known and await self._login.is_flagged("ip", client_ip):
            flagged_by = f"IP {client_ip}"
        if flagged_by is not None:
            emit(
                "login_success_after_failures",
                "critical",
                "Successful login right after a burst of failures — an account may be compromised",
                f"{flagged_by} had repeated failed logins shortly before this success; "
                "check the account, end its sessions and reset its password if it was not the owner",
                "observed",
                f"loginok|{outcome.account or client_ip}",
            )

    # -- helpers -------------------------------------------------------------

    def _check_agent_network(self, verdict: Verdict, identity: AgentIdentity, user_agent: str) -> AgentIdentity:
        """Declared agents with a published network: inside it they are verified, outside an impostor."""
        assert identity.name is not None  # noqa: S101 -- checked by the caller
        network = self._agent_networks.get(identity.name.lower())
        if network is None:
            return identity
        if self.networks.contains(network, verdict.client_ip):
            return AgentIdentity("verified", identity.name, f"source network {network}")
        impostor = AgentIdentity(
            "automation", identity.name, f"claims to be {identity.name} but comes from outside network list {network}"
        )
        verdict.identity = impostor
        self._alert(
            verdict,
            "agent_impersonation",
            "high",
            f"Client claims to be {identity.name} but does not come from its published networks",
            f"User-Agent: {user_agent[:200]}",
            action="treated as automation",
            dedupe=f"impostor|{verdict.client_ip}|{identity.name}",
        )
        return impostor

    def _rate_limit_applies(self, limit: RateLimit, verdict: Verdict, in_networks: Callable[[list[str]], bool]) -> bool:
        request = verdict.request
        if "*" not in limit.methods and request.method not in limit.methods:
            return False
        if not path_matches(request.match_path, limit.paths):
            return False
        if not any(verdict.identity.matches(sel) for sel in limit.agents):
            return False
        return limit.networks == ["*"] or in_networks(limit.networks)

    def _rate_key(self, limit: RateLimit, verdict: Verdict) -> Optional[str]:
        ip_known = verdict.client_ip != UNKNOWN_IP
        if limit.key == "global":
            return "all"
        if limit.key == "session":
            session = self._sessions.session_hash(verdict.request.header_values("cookie"))
            if session is not None:
                return f"s|{session}"
        if not ip_known:
            return None  # never rate-count the shared "unknown" bucket
        if limit.key == "network":
            return network_prefix(verdict.client_ip)
        return verdict.client_ip

    async def _rate_limit_exceeded(self, limit: RateLimit, verdict: Verdict) -> bool:
        """Count the request; alert and (when enforcing a block rule) mark the verdict blocked."""
        key = self._rate_key(limit, verdict)
        if key is None:
            return False
        count = await self.state.hit(f"{NS_RATE}:{limit.name}", key, limit.window_seconds, limit.limit + 1)
        if count <= limit.limit:
            return False
        will_block = limit.action == "block" and self.enforcing
        banned = will_block and limit.ban_seconds > 0 and verdict.client_ip != UNKNOWN_IP
        if banned:
            await self.state.ban(verdict.client_ip, limit.ban_seconds)
        if will_block:
            action = "blocked (429); IP banned" if banned else "blocked (429)"
        elif limit.action == "block":
            action = "would block (monitor mode)"
        else:
            action = "allowed (monitor rule)"
        self._alert(
            verdict,
            "rate_limit",
            limit.severity,
            f"Rate limit '{limit.name}' exceeded",
            f"more than {limit.limit} requests within {limit.window_seconds}s per {limit.key}",
            action=action,
            dedupe=f"rl|{limit.name}|{key}",
        )
        if will_block:
            verdict.block_status = 429
            return True
        return False

    def _alert(
        self,
        verdict: Verdict,
        type_: str,
        severity: str,
        title: str,
        detail: str,
        *,
        action: str,
        dedupe: str,
    ) -> None:
        self.alerts.emit(
            Alert(
                type=type_,
                severity=severity,
                title=title,
                detail=detail,
                client_ip=verdict.client_ip,
                method=verdict.request.method[:_MAX_ALERT_METHOD],
                path=verdict.request.path[:_MAX_ALERT_PATH],
                agent=verdict.identity.label,
                action_taken=action,
                dedupe_key=dedupe,
            )
        )
