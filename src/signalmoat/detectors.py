"""Detectors that produce early warnings without any change to the app."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Literal, Optional

from .clientip import network_prefix
from .config import HoneypotConfig, LoginConfig, ScanConfig, SessionConfig
from .paths import path_matches
from .state import (
    NS_LOGIN_ACCOUNT,
    NS_LOGIN_FLAG,
    NS_LOGIN_GLOBAL,
    NS_LOGIN_IP,
    NS_SCAN,
    NS_SCAN_SEEN,
    NS_SESSION,
    StateBackend,
)


def short_hash(value: str) -> str:
    """First 16 hex digits of SHA-256: enough to tell values apart, never stored in the clear."""
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:16]


class HoneypotDetector:
    """Decoy paths no legitimate user ever requests (e.g. /.env, /backup.zip)."""

    def __init__(self, cfg: HoneypotConfig) -> None:
        self._cfg = cfg

    def is_trap(self, path: str) -> bool:
        return self._cfg.enabled and path_matches(path, self._cfg.paths)


@dataclass(frozen=True)
class LoginSignal:
    scope: str  # "ip" | "global"
    count: int
    window_seconds: int


class LoginMonitor:
    """Detects credential stuffing / brute force from failed-login responses."""

    def __init__(self, cfg: LoginConfig, state: StateBackend) -> None:
        self._cfg = cfg
        self._state = state

    def is_login_path(self, path: str) -> bool:
        return self._cfg.enabled and path_matches(path, self._cfg.paths)

    def is_failure(self, status: int) -> bool:
        return status in self._cfg.failure_statuses

    async def record_failure(self, client_ip: Optional[str]) -> list[LoginSignal]:
        """Count one failed login. Pass ``None`` when the client address is unknown:
        the failure then counts only towards the site-wide total."""
        cfg = self._cfg
        signals = []
        if client_ip is not None:
            ip_count = await self._state.hit(NS_LOGIN_IP, client_ip, cfg.window_seconds, cfg.per_ip_threshold)
            if ip_count >= cfg.per_ip_threshold:
                signals.append(LoginSignal("ip", ip_count, cfg.window_seconds))
        global_count = await self._state.hit(NS_LOGIN_GLOBAL, "all", cfg.window_seconds, cfg.global_threshold)
        if global_count >= self._cfg.global_threshold:
            signals.append(LoginSignal("global", global_count, self._cfg.window_seconds))
        return signals

    async def record_account_failure(self, account: str) -> Optional[LoginSignal]:
        """Count one failed login for an account (hashed), from any address."""
        cfg = self._cfg
        count = await self._state.hit(NS_LOGIN_ACCOUNT, account, cfg.window_seconds, cfg.per_account_threshold)
        if count >= cfg.per_account_threshold:
            return LoginSignal("account", count, cfg.window_seconds)
        return None

    async def flag(self, kind: str, key: str) -> None:
        """Remember that ``key`` (an IP or account hash) was under attack, for one window."""
        await self._state.claim(NS_LOGIN_FLAG, f"{kind}|{key}", self._cfg.window_seconds * 10)

    async def is_flagged(self, kind: str, key: str) -> bool:
        return await self._state.get(NS_LOGIN_FLAG, f"{kind}|{key}") is not None


_OUTCOME_WORDS = {
    "failure": "failure",
    "fail": "failure",
    "failed": "failure",
    "success": "success",
    "ok": "success",
    "succeeded": "success",
}
_MAX_OUTCOME_HEADER = 512


@dataclass(frozen=True)
class AuthOutcome:
    result: Literal["success", "failure"]
    #: SHA-256 prefix of the account identifier the app reported, if any.
    account: Optional[str] = None


def parse_auth_outcome(value: Optional[str]) -> Optional[AuthOutcome]:
    """Parse ``failure; user=<id>`` / ``success; user=<id>``. Returns None if unreadable."""
    if not value or len(value) > _MAX_OUTCOME_HEADER:
        return None
    parts = [p.strip() for p in value.split(";")]
    result = _OUTCOME_WORDS.get(parts[0].lower())
    if result is None:
        return None
    account = None
    for part in parts[1:]:
        name, sep, raw = part.partition("=")
        if sep and name.strip().lower() in ("user", "account"):
            raw = raw.strip().strip('"')
            if raw:
                account = short_hash(raw)
    return AuthOutcome(result, account)  # type: ignore[arg-type]


@dataclass(frozen=True)
class ScanSignal:
    key: str
    count: int
    window_seconds: int


class ScanDetector:
    """Many different not-found paths from one client within a window: a scanner or an attack agent."""

    def __init__(self, cfg: ScanConfig, state: StateBackend) -> None:
        self._cfg = cfg
        self._state = state

    @property
    def enabled(self) -> bool:
        return self._cfg.enabled

    def key_for(self, client_ip: str) -> str:
        return network_prefix(client_ip) if self._cfg.key == "network" else client_ip

    async def observe(self, client_ip: str, match_path: str, status: int) -> Optional[ScanSignal]:
        cfg = self._cfg
        if not cfg.enabled or status not in cfg.statuses:
            return None
        key = self.key_for(client_ip)
        # Count each path once per window, so one broken link requested many times is not a scan.
        if not await self._state.claim(NS_SCAN_SEEN, f"{key}|{short_hash(match_path)}", cfg.window_seconds):
            return None
        count = await self._state.hit(NS_SCAN, key, cfg.window_seconds, cfg.distinct_paths)
        if count >= cfg.distinct_paths:
            return ScanSignal(key, count, cfg.window_seconds)
        return None


_COUNTRY = re.compile(r"^[A-Za-z]{2,3}$")


def clean_country(value: str) -> str:
    value = value.strip()
    return value.upper() if _COUNTRY.match(value) else ""


def parse_cookies(header_values: list[str]) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for header in header_values:
        for part in header.split(";"):
            name, sep, value = part.strip().partition("=")
            if sep and name and name not in cookies:
                cookies[name] = value.strip().strip('"')
    return cookies


@dataclass(frozen=True)
class _Fingerprint:
    user_agent: str
    accept_language: str
    net: str
    ja4: str = ""
    country: str = ""

    def dumps(self) -> str:
        return json.dumps(
            [self.user_agent, self.accept_language, self.net, self.ja4, self.country], separators=(",", ":")
        )

    @classmethod
    def loads(cls, raw: str) -> Optional[_Fingerprint]:
        try:
            values = json.loads(raw)
        except (ValueError, TypeError):
            return None
        if not isinstance(values, list) or len(values) not in (3, 5):  # 3: written by SignalMoat <= 0.4
            return None
        return cls(*(str(v) for v in values))


def _same_tls_client(first: str, now: str) -> bool:
    """Compare two JA4s. Browsers switch between QUIC (HTTP/3) and TCP, which changes the
    fingerprint legitimately, so fingerprints over different transports are not compared."""
    if not first or not now or first[0] != now[0]:
        return True
    return first == now


@dataclass(frozen=True)
class SessionSignal:
    kind: str  # "device_change" | "tls_change" | "country_change" | "network_change"
    severity: str
    detail: str
    session_hash: str


class SessionMonitor:
    """Flags a session token being used from a different device/network.

    The first fingerprint seen for a session is kept (an attacker replaying a
    stolen cookie cannot overwrite it). Session IDs are stored only as
    SHA-256 hashes.
    """

    def __init__(self, cfg: SessionConfig, state: StateBackend) -> None:
        self._cfg = cfg
        self._state = state

    def session_hash(self, cookie_headers: list[str]) -> Optional[str]:
        """Hash of the first configured session cookie present, or None."""
        if not self._cfg.cookie_names:
            return None
        cookies = parse_cookies(cookie_headers)
        token = next((cookies[n] for n in self._cfg.cookie_names if cookies.get(n)), None)
        if token is None:
            return None
        return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]

    async def observe(
        self,
        cookie_headers: list[str],
        client_ip: str,
        user_agent: str,
        accept_language: str,
        ja4: str = "",
        country: str = "",
    ) -> Optional[SessionSignal]:
        if not self._cfg.enabled or not self._cfg.cookie_names:
            return None
        session_hash = self.session_hash(cookie_headers)
        if session_hash is None:
            return None
        current = _Fingerprint(user_agent, accept_language, network_prefix(client_ip), ja4, clean_country(country))
        stored = await self._state.remember_first(NS_SESSION, session_hash, current.dumps(), self._cfg.ttl_seconds)
        if stored is None:
            return None
        known = _Fingerprint.loads(stored)
        if known is None:  # unreadable entry (e.g. written by another version): treat as unchanged
            return None
        if known.user_agent != current.user_agent or known.accept_language != current.accept_language:
            return SessionSignal(
                "device_change",
                "high",
                f"session first seen from network {known.net}, now used by a different "
                f"browser/device from {current.net}",
                session_hash,
            )
        if self._cfg.alert_on_tls_change and not _same_tls_client(known.ja4, current.ja4):
            return SessionSignal(
                "tls_change",
                "high",
                f"session first seen with TLS client {known.ja4} from {known.net}, now {current.ja4} from "
                f"{current.net} with the same browser headers: typical of a stolen cookie replayed by a tool",
                session_hash,
            )
        if known.country and current.country and known.country != current.country:
            return SessionSignal(
                "country_change",
                "medium",
                f"session moved from country {known.country} ({known.net}) to {current.country} ({current.net})",
                session_hash,
            )
        if known.net != current.net and self._cfg.alert_on_ip_change:
            return SessionSignal(
                "network_change",
                "low",
                f"session moved from network {known.net} to {current.net}",
                session_hash,
            )
        return None
