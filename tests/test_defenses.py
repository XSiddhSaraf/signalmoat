"""Defences added for the 2026 attack landscape.

Rate limits, scan detection, source-network rules and published agent networks,
sign-in outcomes reported by the app (per account), session fingerprint v2
(TLS client and country), the sensitive-action watch, and per-path fail mode.
"""

from __future__ import annotations

import asyncio
import json
from typing import Optional

import pytest
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient
from pydantic import ValidationError

from signalmoat import SignalMoat
from signalmoat.config import load_config
from signalmoat.engine import Engine, RequestInfo
from signalmoat.networks import NetworkRegistry, NetworkSet, parse_networks, read_network_file
from signalmoat.sidecar import DecisionAPI
from signalmoat.state import MemoryState, StateUnavailable

from .conftest import RecordingDispatcher

BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/141.0 Safari/537.36"
PEER = "203.0.113.5"
ARCHIVE_IP = "207.241.230.10"
CHROME_TCP = "t13d1516h2_8daaf6152771_d8a2da3f94cd"
CHROME_QUIC = "q13d0310h3_55b375c5d22e_cd85d2d88918"
TOOL_TLS = "t13d1517h2_8daaf6152771_b0da82dd1658"  # browser-like, but not the first client


def make_engine(cfg: dict, state=None) -> tuple[Engine, RecordingDispatcher]:
    alerts = RecordingDispatcher()
    cfg = {"alerts": {"sinks": [], "cooldown_seconds": 0}, **cfg}
    return Engine(cfg, dispatcher=alerts, state=state), alerts


def request(target: str = "/", method: str = "GET", headers: Optional[dict] = None) -> RequestInfo:
    return RequestInfo.from_parts(
        method=method,
        scheme="https",
        host="app.example",
        target=target,
        headers=list({"User-Agent": BROWSER_UA, **(headers or {})}.items()),
    )


def run(coro):
    return asyncio.run(coro)


# -- rate limits ----------------------------------------------------------------


def rate_policy(mode: str = "monitor", **limit) -> dict:
    return {
        "mode": mode,
        "rate_limits": [
            {"name": "signup", "paths": ["/signup"], "methods": ["POST"], "limit": 3, "window_seconds": 60, **limit}
        ],
    }


def test_rate_limit_alerts_in_monitor_mode_without_blocking():
    engine, alerts = make_engine(rate_policy(action="block", severity="high"))

    async def go():
        return [await engine.inspect(request("/signup", "POST"), PEER) for _ in range(5)]

    verdicts = run(go())
    assert all(v.block_status is None for v in verdicts)
    assert alerts.types() == ["rate_limit", "rate_limit"]  # 4th and 5th request (cooldown 0)
    assert alerts.records[0].action_taken == "would block (monitor mode)"
    assert alerts.records[0].severity == "high"


def test_rate_limit_blocks_with_429_and_can_ban_in_enforce_mode():
    engine, alerts = make_engine(rate_policy("enforce", action="block", ban_seconds=60))

    async def go():
        statuses = [(await engine.inspect(request("/signup", "POST"), PEER)).block_status for _ in range(4)]
        after = await engine.inspect(request("/"), PEER)  # banned now, on any path
        other = await engine.inspect(request("/signup", "POST"), "198.51.100.9")
        get = await engine.inspect(request("/signup", "GET"), "198.51.100.9")
        return statuses, after, other, get

    statuses, after, other, get = run(go())
    assert statuses == [None, None, None, 429]
    assert after.block_status == 403
    assert other.block_status is None and get.block_status is None
    assert alerts.records[-1].action_taken == "blocked (429); IP banned"


def test_rate_limit_by_network_session_and_global():
    async def count(limit_key: str, peers: list[str], cookies: Optional[list[str]] = None) -> int:
        engine, alerts = make_engine({**rate_policy(key=limit_key, limit=2), "session": {"cookie_names": ["sid"]}})
        for i, peer in enumerate(peers):
            headers = {"Cookie": f"sid={cookies[i]}"} if cookies else None
            await engine.inspect(request("/signup", "POST", headers), peer)
        return len(alerts.records)

    same_net = ["198.51.100.1", "198.51.100.2", "198.51.100.3"]
    spread = ["198.51.100.1", "192.0.2.1", "203.0.113.1"]
    assert run(count("ip", same_net)) == 0
    assert run(count("network", same_net)) == 1
    assert run(count("network", spread)) == 0
    assert run(count("global", spread)) == 1
    # one session cookie hopping between residential IPs is still one key
    assert run(count("session", spread, ["abc", "abc", "abc"])) == 1
    assert run(count("session", spread, ["a", "b", "c"])) == 0


def test_rate_limit_never_counts_unknown_clients():
    engine, alerts = make_engine(rate_policy("enforce", action="block", limit=1))

    async def go():
        return [(await engine.inspect(request("/signup", "POST"), None)).block_status for _ in range(3)]

    assert run(go()) == [None, None, None]
    assert alerts.records == []


def test_rate_limit_names_must_be_unique_and_safe():
    with pytest.raises(ValidationError, match="unique"):
        load_config({"rate_limits": [{"name": "a", "limit": 1}, {"name": "a", "limit": 2}]})
    with pytest.raises(ValidationError):
        load_config({"rate_limits": [{"name": "bad name", "limit": 1}]})


# -- scan detection -------------------------------------------------------------


def test_many_distinct_not_found_paths_raise_a_scan_alert_and_can_ban():
    engine, alerts = make_engine({"mode": "enforce", "scan": {"distinct_paths": 5, "ban_seconds": 60}})

    async def go():
        for i in range(5):
            await engine.on_response(client_ip=PEER, method="GET", path=f"/probe-{i}", agent="-", status=404)
        return await engine.inspect(request("/"), PEER)

    after = run(go())
    assert alerts.types() == ["scan_detected"]
    assert alerts.records[0].action_taken == "IP banned"
    assert after.block_status == 403


def test_one_missing_file_requested_repeatedly_is_not_a_scan():
    engine, alerts = make_engine({"scan": {"distinct_paths": 3}})

    async def go():
        for _ in range(10):
            await engine.on_response(client_ip=PEER, method="GET", path="/favicon.ico", agent="-", status=404)
        for i in range(10):
            await engine.on_response(client_ip=PEER, method="GET", path=f"/page-{i}", agent="-", status=200)

    run(go())
    assert alerts.records == []


def test_scan_by_network_catches_rotating_addresses():
    engine, alerts = make_engine({"scan": {"distinct_paths": 3, "key": "network"}})

    async def go():
        for i in range(3):
            await engine.on_response(
                client_ip=f"198.51.100.{i + 1}", method="GET", path=f"/x{i}", agent="-", status=404
            )

    run(go())
    assert alerts.types() == ["scan_detected"]
    assert "198.51.100.0/24" in alerts.records[0].detail


def test_scan_detection_makes_every_response_reported():
    on, _ = make_engine({})
    off, _ = make_engine({"scan": {"enabled": False}, "watch": [{"name": "mfa", "paths": ["/mfa"]}]})

    async def go():
        return (
            (await on.inspect(request("/"), PEER)).watch_response,
            (await off.inspect(request("/"), PEER)).watch_response,
            (await off.inspect(request("/mfa", "POST"), PEER)).watch_response,
        )

    assert run(go()) == (True, False, True)


# -- networks -------------------------------------------------------------------


def test_network_set_merges_ranges_and_handles_ipv6_and_mapped_addresses():
    nets = NetworkSet(parse_networks(["10.0.0.0/25", "10.0.0.128/25", "2001:db8::/32", "192.0.2.7"]))
    assert nets.size == 3  # the two /25 merged
    assert "10.0.0.200" in nets and "10.0.1.0" not in nets
    assert "2001:db8::1" in nets and "2001:db9::1" not in nets
    assert "::ffff:192.0.2.7" in nets and "192.0.2.8" not in nets
    assert "unknown" not in nets and None not in nets


def test_network_files_in_text_and_google_openai_json_formats(tmp_path):
    text = tmp_path / "archive.txt"
    text.write_text("# Internet Archive\n207.241.224.0/20   # main range\n\n")
    doc = tmp_path / "googlebot.json"
    doc.write_text(json.dumps({"prefixes": [{"ipv4Prefix": "66.249.64.0/27"}, {"ipv6Prefix": "2001:4860:4801::/64"}]}))
    assert [str(n) for n in read_network_file(text)] == ["207.241.224.0/20"]
    assert [str(n) for n in read_network_file(doc)] == ["66.249.64.0/27", "2001:4860:4801::/64"]
    bad = tmp_path / "bad.txt"
    bad.write_text("not-a-network\n")
    with pytest.raises(ValueError, match="not an IP address"):
        read_network_file(bad)


def test_relative_network_files_resolve_against_the_policy_file(tmp_path):
    (tmp_path / "lists").mkdir()
    (tmp_path / "lists" / "archive.txt").write_text("207.241.224.0/20\n")
    policy = tmp_path / "signalmoat.yaml"
    policy.write_text("network_files:\n  archive: lists/archive.txt\n")
    cfg = load_config(policy)
    registry = NetworkRegistry.from_config(cfg.networks, cfg.network_files)
    assert registry.contains("archive", ARCHIVE_IP)


def test_undefined_network_names_are_rejected():
    with pytest.raises(ValidationError, match="not defined"):
        load_config({"rules": [{"name": "r", "networks": ["nope"], "action": "block"}]})
    with pytest.raises(ValidationError, match="not defined"):
        load_config({"rate_limits": [{"name": "r", "networks": ["!nope"], "limit": 1}]})
    with pytest.raises(ValidationError, match="declared_bot_tokens"):
        load_config({"networks": {"g": ["66.249.64.0/27"]}, "agent_networks": {"NotABot": "g"}})


ARCHIVE_POLICY = {
    "mode": "enforce",
    "networks": {"archive": ["207.241.224.0/20"], "office": ["192.0.2.0/24"]},
    "rules": [
        {
            "name": "archive-may-not-post",
            "networks": ["archive"],
            "methods": ["POST"],
            "paths": ["/login", "/signup"],
            "action": "block",
            "severity": "high",
        },
        {"name": "admin-only-from-office", "networks": ["!office"], "paths": ["/admin*"], "action": "block"},
    ],
}


def test_rules_can_match_on_source_network_including_exclusions():
    engine, alerts = make_engine(ARCHIVE_POLICY)

    async def go():
        return [
            (await engine.inspect(request("/login", "POST"), ARCHIVE_IP)).block_status,
            (await engine.inspect(request("/login", "GET"), ARCHIVE_IP)).block_status,
            (await engine.inspect(request("/login", "POST"), PEER)).block_status,
            (await engine.inspect(request("/admin/users"), PEER)).block_status,
            (await engine.inspect(request("/admin/users"), "192.0.2.10")).block_status,
        ]

    assert run(go()) == [403, None, None, 403, None]
    assert [a.title for a in alerts.records][0].startswith("Rule 'archive-may-not-post'")


AGENT_POLICY = {
    "mode": "enforce",
    "networks": {"google": ["66.249.64.0/19"]},
    "agent_networks": {"googlebot": "google"},
    "rules": [{"name": "no-bot-forms", "paths": ["/signup"], "agents": ["automation"], "action": "block"}],
}
GOOGLEBOT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


def test_declared_agent_from_its_published_network_is_verified():
    engine, alerts = make_engine(AGENT_POLICY)
    verdict = run(engine.inspect(request("/", headers={"User-Agent": GOOGLEBOT_UA}), "66.249.66.1"))
    assert verdict.identity.label == "verified:Googlebot"
    assert verdict.identity.detail == "source network google"
    assert alerts.records == []


def test_declared_agent_from_elsewhere_is_an_impostor():
    engine, alerts = make_engine(AGENT_POLICY)
    verdict = run(engine.inspect(request("/signup", headers={"User-Agent": GOOGLEBOT_UA}), PEER))
    assert verdict.identity.label == "automation:Googlebot"
    assert verdict.block_status == 403  # now covered by the automation rule
    assert alerts.types() == ["agent_impersonation", "policy_match"]
    assert alerts.records[0].severity == "high"


def test_agents_without_a_published_network_stay_declared():
    engine, _ = make_engine(AGENT_POLICY)
    verdict = run(engine.inspect(request("/", headers={"User-Agent": "Mozilla/5.0 (compatible; GPTBot/1.2)"}), PEER))
    assert verdict.identity.label == "declared:GPTBot"


# -- sign-in outcome reported by the app ----------------------------------------


def login_policy(**login) -> dict:
    return {"login": {"paths": ["/login"], "per_ip_threshold": 100, "per_account_threshold": 3, **login}}


def test_outcome_header_counts_failures_per_account_across_ips():
    engine, alerts = make_engine(login_policy())

    async def go():
        for i in range(3):
            await engine.on_response(
                client_ip=f"198.51.100.{i}",
                method="POST",
                path="/api/session",  # not a login path: the header alone counts
                agent="unclassified",
                status=200,
                auth_outcome="failure; user=alice@example.com",
            )

    run(go())
    assert alerts.types() == ["login_account_targeted"]
    assert "alice" not in alerts.records[0].detail  # only a hash is ever shown


def test_success_after_failures_is_critical():
    engine, alerts = make_engine(login_policy())

    async def go():
        for _ in range(3):
            await engine.on_response(
                client_ip=PEER, method="POST", path="/login", agent="-", status=401, auth_outcome="failure; user=bob"
            )
        await engine.on_response(
            client_ip="192.0.2.50",
            method="POST",
            path="/login",
            agent="-",
            status=200,
            auth_outcome="success; user=bob",
        )
        await engine.on_response(
            client_ip="192.0.2.51", method="POST", path="/login", agent="-", status=200, auth_outcome="ok; user=carol"
        )

    run(go())
    assert alerts.types() == ["login_account_targeted", "login_success_after_failures"]
    assert alerts.records[1].severity == "critical"


def test_success_status_after_ip_bruteforce_is_flagged():
    engine, alerts = make_engine(login_policy(per_ip_threshold=2, success_statuses=[303]))

    async def go():
        for _ in range(2):
            await engine.on_response(client_ip=PEER, method="POST", path="/login", agent="-", status=401)
        await engine.on_response(client_ip=PEER, method="POST", path="/login", agent="-", status=303)

    run(go())
    assert alerts.types() == ["login_bruteforce", "login_success_after_failures"]


@pytest.mark.parametrize("value", [None, "", "maybe", "x" * 600])
def test_unreadable_outcome_headers_are_ignored(value):
    engine, alerts = make_engine(login_policy(per_account_threshold=1))
    run(engine.on_response(client_ip=PEER, method="POST", path="/other", agent="-", status=200, auth_outcome=value))
    assert alerts.records == []


def test_middleware_reads_and_strips_the_outcome_header():
    app = FastAPI()
    alerts = RecordingDispatcher()

    @app.post("/signin")
    def signin(response: Response):
        response.headers["X-SignalMoat-Auth"] = "failure; user=dave"
        return {"ok": False}

    app.add_middleware(SignalMoat, config=login_policy(per_account_threshold=2), dispatcher=alerts)
    client = TestClient(app, client=(PEER, 50000))
    for _ in range(2):
        r = client.post("/signin", headers={"User-Agent": BROWSER_UA})
        assert r.status_code == 200 and "x-signalmoat-auth" not in r.headers
    assert alerts.types() == ["login_account_targeted"]


# -- session fingerprint v2 -----------------------------------------------------


def session_policy(**session) -> dict:
    return {
        "trusted_proxy_hops": 1,
        "ja4": {"enabled": True},
        "session": {"cookie_names": ["sid"], **session},
    }


def session_request(ja4: str, country: str = "", ip: str = PEER) -> RequestInfo:
    headers = {"Cookie": "sid=stolen-token", "cf-ja4": ja4, "X-Forwarded-For": ip}
    if country:
        headers["CF-IPCountry"] = country
    return request("/", headers=headers)


def test_cookie_replayed_from_another_tls_client_with_same_browser_headers():
    engine, alerts = make_engine(session_policy())

    async def go():
        await engine.inspect(session_request(CHROME_TCP), "10.0.0.1")
        await engine.inspect(session_request(TOOL_TLS, ip="198.51.100.77"), "10.0.0.1")

    run(go())
    assert alerts.types() == ["session_tls_change"]
    assert alerts.records[0].severity == "high"


def test_switching_between_http3_and_tcp_is_not_a_tls_change():
    engine, alerts = make_engine(session_policy())

    async def go():
        await engine.inspect(session_request(CHROME_TCP), "10.0.0.1")
        await engine.inspect(session_request(CHROME_QUIC), "10.0.0.1")
        await engine.inspect(session_request(CHROME_TCP), "10.0.0.1")

    run(go())
    assert alerts.records == []


def test_session_moving_country_is_flagged():
    engine, alerts = make_engine(session_policy(country_header="CF-IPCountry"))

    async def go():
        await engine.inspect(session_request(CHROME_TCP, "DE"), "10.0.0.1")
        await engine.inspect(session_request(CHROME_TCP, "de"), "10.0.0.1")
        await engine.inspect(session_request(CHROME_TCP, "BR", ip="198.51.100.77"), "10.0.0.1")

    run(go())
    assert alerts.types() == ["session_country_change"]
    assert alerts.records[0].severity == "medium"


def test_country_header_needs_a_trusted_proxy():
    with pytest.raises(ValidationError, match="country_header"):
        load_config({"session": {"cookie_names": ["sid"], "country_header": "cf-ipcountry"}})


def test_fingerprints_written_by_older_versions_are_still_read():
    state = MemoryState(1000)
    engine, alerts = make_engine({"session": {"cookie_names": ["sid"]}}, state=state)

    async def go():
        session_hash = engine._sessions.session_hash(["sid=old"])
        await state.remember_first("session", session_hash, json.dumps(["other-ua", "", "203.0.113.0/24"]), 60)
        await engine.inspect(request("/", headers={"Cookie": "sid=old"}), PEER)

    run(go())
    assert alerts.types() == ["session_device_change"]


# -- sensitive-action watch -----------------------------------------------------


def test_successful_sensitive_actions_alert_and_failures_do_not():
    engine, alerts = make_engine(
        {
            "watch": [
                {"name": "mfa-enrolled", "paths": ["/account/mfa/*"], "title": "New MFA device added"},
                {
                    "name": "device-code",
                    "paths": ["/oauth/device/approve"],
                    "methods": ["POST"],
                    "severity": "critical",
                },
            ]
        }
    )

    async def go():
        await engine.on_response(client_ip=PEER, method="POST", path="/account/mfa/totp", agent="-", status=201)
        await engine.on_response(client_ip=PEER, method="POST", path="/account/mfa/totp", agent="-", status=400)
        await engine.on_response(client_ip=PEER, method="GET", path="/account/mfa/totp", agent="-", status=200)
        await engine.on_response(client_ip=PEER, method="POST", path="/oauth/device/approve", agent="-", status=200)

    run(go())
    assert alerts.types() == ["sensitive_action", "sensitive_action"]
    assert alerts.records[0].title == "New MFA device added"
    assert alerts.records[1].severity == "critical"


# -- fail mode and state outages ------------------------------------------------


class DownState(MemoryState):
    """A shared state store that has gone away."""

    def __init__(self) -> None:
        super().__init__(100)

    async def is_banned(self, key: str) -> bool:
        raise StateUnavailable("connection refused")

    async def hit(self, *args, **kwargs) -> int:
        raise StateUnavailable("connection refused")


def test_state_outage_raises_a_critical_alert_and_applies_fail_mode_per_path():
    alerts = RecordingDispatcher()
    engine = Engine(
        {"mode": "enforce", "fail_closed_paths": ["/login", "/checkout*"], "alerts": {"sinks": []}},
        dispatcher=alerts,
        state=DownState(),
    )
    app = FastAPI()

    @app.api_route("/{path:path}", methods=["GET", "POST"])
    def anything(path: str):
        return {"path": path}

    app.add_middleware(SignalMoat, engine=engine)
    client = TestClient(app, client=(PEER, 50000))
    assert client.get("/", headers={"User-Agent": BROWSER_UA}).status_code == 200
    assert client.post("/login", headers={"User-Agent": BROWSER_UA}).status_code == 503
    assert client.get("/checkout/pay", headers={"User-Agent": BROWSER_UA}).status_code == 503
    assert "state_unavailable" in alerts.types()
    assert alerts.records[0].severity == "critical"


def test_sidecar_answers_fail_closed_paths_with_a_block_decision():
    engine = Engine(
        {"mode": "enforce", "fail_closed_paths": ["/login"], "alerts": {"sinks": []}},
        dispatcher=RecordingDispatcher(),
        state=DownState(),
    )
    token = "sidecar-test-token-0123456789"
    client = TestClient(DecisionAPI(engine, token))
    auth = {"Authorization": f"Bearer {token}"}

    def decide(target: str) -> dict:
        body = {"method": "POST", "target": target, "headers": [["user-agent", BROWSER_UA]], "peer_ip": PEER}
        r = client.post("/v1/inspect", json=body, headers=auth)
        assert r.status_code == 200
        return r.json()

    login, home = decide("/login"), decide("/")
    assert (login["action"], login["status"], login["degraded"]) == ("block", 503, True)
    assert (home["action"], home["degraded"]) == ("allow", True)


def test_sidecar_passes_the_outcome_header_to_the_engine():
    alerts = RecordingDispatcher()
    engine = Engine({**login_policy(per_account_threshold=1), "alerts": {"sinks": []}}, dispatcher=alerts)
    token = "sidecar-test-token-0123456789"
    client = TestClient(DecisionAPI(engine, token))
    report = {
        "client_ip": PEER,
        "method": "POST",
        "target": "/signin",
        "status": 200,
        "auth": "failure; user=erin",
    }
    r = client.post("/v1/response", json=report, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 204
    assert alerts.types() == ["login_account_targeted"]
