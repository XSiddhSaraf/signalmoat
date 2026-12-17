"""Live evaluation of SignalMoat: real processes, real sockets, real logs.

Starts, as separate processes:
  * redis-server                       shared state store
  * target_app.py (uvicorn)            the protected app
  * agent_keydir.py (uvicorn, HTTPS)   key directory of a Web Bot Auth signer
  * signalmoat proxy                   the version under test, in front of the app

then replays 20 traffic scenarios (benign users, good bots, attackers) through
the proxy, records every request and response, collects every alert from the
proxy's log and every request the app actually received, and writes
results/<run-id>/ with the raw logs and a results.json summary.

Usage:
  python run_eval.py --signalmoat /path/to/venv/bin/signalmoat [--out results]

The harness plays the TLS terminator in front of SignalMoat: it sets
X-Forwarded-For (client address), cf-ja4 (TLS fingerprint) and cf-ipcountry,
exactly the headers Cloudflare or nginx write in production. Addresses come
from documentation and benchmarking ranges (RFC 5737, RFC 2544), except the
Googlebot address, which is inside Google's published Googlebot range.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
import platform
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent
PROXY_PORT, APP_PORT, KEYDIR_PORT, REDIS_PORT = 8080, 9001, 8443, 6390
PROXY = f"http://127.0.0.1:{PROXY_PORT}"
AGENT_ORIGIN = f"https://agent.test:{KEYDIR_PORT}"

CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
)
FIREFOX_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0"
CHROME_JA4 = "t13d1516h2_8daaf6152771_d8a2da3f94cd"  # Chrome over TCP/TLS 1.3 with ALPN h2
GO_JA4 = "t13d190900_9dc949149365_97f8aa674fd9"  # Go net/http client: no ALPN
GOOGLEBOT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


# -- process helpers ----------------------------------------------------------


def wait_port(port: int, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


class Procs:
    def __init__(self) -> None:
        self.procs: dict[str, subprocess.Popen] = {}

    def start(self, name: str, cmd: list[str], log: Path, env: Optional[dict] = None, cwd: Path = HERE) -> None:
        fh = open(log, "ab")  # noqa: SIM115 -- closed with the process
        self.procs[name] = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, env=env, cwd=cwd)  # noqa: S603

    def stop(self, name: str) -> None:
        p = self.procs.pop(name, None)
        if p and p.poll() is None:
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()

    def stop_all(self) -> None:
        for name in list(self.procs):
            self.stop(name)


# -- TLS and keys for the signing agent ------------------------------------------


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_tls(dirpath: Path) -> tuple[Path, Path, Path]:
    """A throwaway CA and a certificate for agent.test, so the key directory is real HTTPS."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SignalMoat eval CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agent.test")]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("agent.test")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem, cert_pem, key_pem = dirpath / "ca.pem", dirpath / "agent.pem", dirpath / "agent-key.pem"
    ca_pem.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return ca_pem, cert_pem, key_pem


@dataclass
class AgentKey:
    private: Ed25519PrivateKey
    jwk: dict
    keyid: str


def make_agent_key() -> AgentKey:
    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url(raw)}
    # RFC 7638 JWK thumbprint, computed here independently of SignalMoat.
    canonical = json.dumps({"crv": "Ed25519", "kty": "OKP", "x": jwk["x"]}, separators=(",", ":"))
    return AgentKey(private, jwk, b64url(hashlib.sha256(canonical.encode()).digest()))


def sign_request(key: AgentKey, method: str, url: str, nonce: str) -> dict[str, str]:
    """Sign with the independent http-message-signatures library (RFC 9421, Web Bot Auth profile)."""
    import http_message_signatures as hms
    from http_message_signatures.resolvers import HTTPSignatureKeyResolver

    class Resolver(HTTPSignatureKeyResolver):
        def resolve_private_key(self, key_id):
            return key.private

        def resolve_public_key(self, key_id):
            return key.private.public_key()

    class Headers(dict):
        def _find(self, k):
            return next((x for x in self if x.lower() == k.lower()), None)

        def get(self, k, default=None):
            f = self._find(k)
            return default if f is None else dict.__getitem__(self, f)

        def __contains__(self, k):
            return self._find(k) is not None

        def __getitem__(self, k):
            f = self._find(k)
            if f is None:
                raise KeyError(k)
            return dict.__getitem__(self, f)

    class Msg:
        pass

    msg = Msg()
    msg.method = method
    msg.url = url
    msg.headers = Headers({"Signature-Agent": f'"{AGENT_ORIGIN}"'})
    now = datetime.datetime.now(datetime.timezone.utc)
    hms.HTTPMessageSigner(signature_algorithm=hms.algorithms.ED25519, key_resolver=Resolver()).sign(
        msg,
        key_id=key.keyid,
        created=now,
        expires=now + datetime.timedelta(minutes=5),
        nonce=nonce,
        label="sig1",
        tag="web-bot-auth",
        covered_component_ids=("@authority", "signature-agent", "@method", "@path"),
    )
    return dict(msg.headers)


# -- traffic ----------------------------------------------------------------------


@dataclass
class Scenario:
    sid: str
    name: str
    category: str  # benign | good-bot | attack
    expect: list[str]  # alert types expected (empty: no alert expected)
    ips: set[str] = field(default_factory=set)
    started: float = 0.0
    ended: float = 0.0
    requests: list[dict] = field(default_factory=list)
    notes: str = ""


class Traffic:
    def __init__(self, log_path: Path) -> None:
        self.client = httpx.Client(base_url=PROXY, trust_env=False, follow_redirects=False, timeout=10)
        self.log = open(log_path, "w", encoding="utf-8")  # noqa: SIM115
        self.current: Optional[Scenario] = None

    def req(
        self,
        method: str,
        path: str,
        ip: str,
        *,
        ua: str = CHROME_UA,
        ja4: Optional[str] = CHROME_JA4,
        country: Optional[str] = "IN",
        cookie: Optional[str] = None,
        form: Optional[dict] = None,
        extra: Optional[dict] = None,
        raw: bool = False,
    ) -> httpx.Response:
        headers = {"User-Agent": ua, "X-Forwarded-For": ip, "Accept-Language": "en-IN,en;q=0.9"}
        if ja4:
            headers["cf-ja4"] = ja4
        if country:
            headers["cf-ipcountry"] = country
        if cookie:
            headers["Cookie"] = f"sessionid={cookie}"
        if extra:
            headers.update(extra)
        t0 = time.time()
        if raw:
            resp = raw_request(method, path, headers)
        else:
            resp = self.client.request(method, path, headers=headers, data=form)
            self.client.cookies.clear()  # every simulated client sends only the cookies it is given
        t1 = time.time()
        sc = self.current
        if sc is None:
            raise RuntimeError("request sent outside a scenario")
        sc.ips.add(ip)
        rec = {
            "scenario": sc.sid,
            "t": t0,
            "ms": round((t1 - t0) * 1000, 3),
            "ip": ip,
            "method": method,
            "path": path,
            "ua": ua[:60],
            "status": resp.status_code,
        }
        sc.requests.append(rec)
        self.log.write(json.dumps(rec) + "\n")
        return resp


def raw_request(method: str, path: str, headers: dict[str, str]) -> httpx.Response:
    """Send the path byte for byte (HTTP clients normalise '//' and '/./', attackers do not)."""
    lines = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{PROXY_PORT}", "Connection: close"]
    lines += [f"{k}: {v}" for k, v in headers.items()]
    with socket.create_connection(("127.0.0.1", PROXY_PORT), timeout=10) as s:
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    status = int(data.split(b" ", 2)[1])
    return httpx.Response(status)


def login(t: Traffic, ip: str, user: str, password: str, **kw) -> Optional[str]:
    r = t.req("POST", "/login", ip, form={"user": user, "password": password}, **kw)
    return r.cookies.get("sessionid") if r.status_code == 303 else None


def run_scenarios(t: Traffic, agent: AgentKey, procs: Procs, redis_cmd: list[str], logdir: Path) -> list[Scenario]:
    out: list[Scenario] = []

    def begin(sid: str, name: str, category: str, expect: list[str], notes: str = "") -> Scenario:
        sc = Scenario(sid, name, category, expect, notes=notes, started=time.time())
        t.current = sc
        out.append(sc)
        print(f"[{sid}] {name}", flush=True)
        return sc

    def end(sc: Scenario, settle: float = 1.5) -> None:
        sc.ended = time.time()
        time.sleep(settle)  # let asynchronous alert delivery finish

    # B1 -- 40 ordinary visitors, each from its own /24, browsing and signing in.
    sc = begin(
        "B1", "40 ordinary visitors browse, sign in (5 mistype the password once), use the account", "benign", []
    )
    for i in range(40):
        ip = f"198.18.{i}.{10 + i}"
        user = f"user{i:03d}"
        t.req("GET", "/", ip)
        t.req("GET", "/products", ip)
        for p in (i % 20, (i * 7) % 20, (i * 3) % 20):
            t.req("GET", f"/products/{p}", ip)
        t.req("GET", f"/docs/page-{i % 4}", ip)
        if i % 10 == 0:
            t.req("GET", "/favicon.ico", ip)  # an ordinary 404
        t.req("GET", "/login", ip)
        if i % 8 == 0:
            login(t, ip, user, "typo-" + user)
        cookie = login(t, ip, user, f"pw-{i:03d}-ok")
        t.req("GET", "/account", ip, cookie=cookie)
        t.req("GET", "/api/items", ip, cookie=cookie)
        if i % 4 == 0:
            t.req("POST", "/checkout", ip, cookie=cookie, form={"item": str(i % 20)})
    end(sc)

    # B2 -- a genuine Googlebot (inside Google's published range) crawls.
    sc = begin("B2", "Googlebot from Google's published network crawls 25 pages", "good-bot", [])
    for i in range(25):
        t.req("GET", f"/products/{i % 20}" if i else "/", "66.249.66.1", ua=GOOGLEBOT_UA, ja4=None, country="US")
    end(sc)

    # B3 -- a Web Bot Auth signed agent submits a form (allowed by rule for verified agents).
    sc = begin("B3", "Signed AI agent (Web Bot Auth, Ed25519) reads docs and submits the contact form", "good-bot", [])
    for path, method in (("/docs/pricing", "GET"), ("/api/items", "GET"), ("/api/forms/contact", "POST")):
        hdrs = sign_request(agent, method, f"{PROXY}{path}", secrets.token_urlsafe(16))
        t.req(
            method,
            path,
            "192.0.2.10",
            ua="ResearchAgent/1.0",
            ja4=None,
            country="US",
            extra=hdrs,
            form={"msg": "hello"} if method == "POST" else None,
        )
    end(sc)

    # A1 -- fake Googlebot from a cloud address.
    sc = begin("A1", "Scraper claims to be Googlebot from outside Google's networks", "attack", ["agent_impersonation"])
    for i in range(10):
        t.req("GET", f"/products/{i}", "203.0.113.21", ua=GOOGLEBOT_UA, ja4=GO_JA4, country="NL")
    end(sc)

    # A2 -- replayed agent signature (same nonce twice).
    sc = begin("A2", "Valid agent signature captured and replayed (same nonce)", "attack", ["agent_signature_invalid"])
    hdrs = sign_request(agent, "POST", f"{PROXY}/api/forms/contact", "replay-nonce-" + secrets.token_hex(4))
    t.req("POST", "/api/forms/contact", "192.0.2.10", ua="ResearchAgent/1.0", ja4=None, extra=hdrs, form={"m": "1"})
    t.req("POST", "/api/forms/contact", "203.0.113.22", ua="ResearchAgent/1.0", ja4=None, extra=hdrs, form={"m": "2"})
    end(sc)

    # A3 -- forged signature: attacker signs with its own key but claims the trusted agent.
    sc = begin(
        "A3", "Forged agent signature (attacker's key, trusted agent's name)", "attack", ["agent_signature_invalid"]
    )
    forged = make_agent_key()
    forged.keyid = agent.keyid
    hdrs = sign_request(forged, "POST", f"{PROXY}/api/forms/contact", secrets.token_urlsafe(16))
    t.req("POST", "/api/forms/contact", "203.0.113.23", ua="ResearchAgent/1.0", ja4=None, extra=hdrs, form={"m": "x"})
    end(sc)

    # A4 -- scanner hits a honeypot, then tries a real page.
    sc = begin("A4", "Scanner requests /.env (honeypot), then the home page", "attack", ["honeypot_hit"])
    t.req("GET", "/.env", "203.0.113.31", ua="Mozilla/5.0 zgrab/0.x", ja4=GO_JA4)
    t.req("GET", "/", "203.0.113.31", ua="Mozilla/5.0 zgrab/0.x", ja4=GO_JA4)
    t.req("GET", "/products", "203.0.113.31", ua=CHROME_UA, ja4=CHROME_JA4)  # changes disguise; still banned
    end(sc)

    # A5 -- path tricks to dodge the honeypot list.
    sc = begin("A5", "Honeypot evasion with encoded, upper-case and doubled-slash paths", "attack", ["honeypot_hit"])
    for n, p in enumerate(
        [
            "/%2Eenv",
            "/.ENV",
            "//.git/config",
            "/.git/./config",
            "/static/../.env",
            "/wp-login.php/",
            "/Backup.zip",
            "/%2egit/HEAD",
        ]
    ):
        t.req("GET", p, f"203.0.113.{40 + n}", ua="curl/8.11", ja4=GO_JA4, raw=True)
    end(sc)

    # A6 -- AI attack agent enumerates paths.
    sc = begin("A6", "Attack agent probes 40 different non-existent paths", "attack", ["scan_detected"])
    words = [
        "api/v1/users",
        "api/v2/admin",
        "graphql",
        "swagger.json",
        "api-docs",
        "actuator/health",
        "server-status",
        "config.json",
        "debug",
        "console",
        "metrics",
        "api/internal",
        "v1/keys",
        "user/export",
        "admin/login",
        "cgi-bin/test",
        "api/v1/tokens",
        "old",
        "test",
        "staging",
        "dev",
        "api/v3",
        "s3",
        "upload",
        "files",
        "private",
        "internal",
        "beta",
        "sitemap.xml.gz",
        "api/v1/orders",
        "api/v1/payments",
        "auth/callback",
        "oauth/token",
        "api/v1/secrets",
        "export.csv",
        "db",
        "logs",
        "tmp",
        "cache",
        "status",
    ]
    for w in words:
        t.req("GET", f"/{w}", "203.0.113.51", ua="Mozilla/5.0 (compatible; agent)", ja4=GO_JA4)
    t.req("GET", "/", "203.0.113.51", ua="Mozilla/5.0 (compatible; agent)", ja4=GO_JA4)
    end(sc)

    # A7 -- headless scraper claims Chrome, TLS says Go.
    sc = begin("A7", "Scraper sends a Chrome User-Agent over a Go TLS stack", "attack", ["ja4_browser_mismatch"])
    for i in range(5):
        t.req("GET", f"/products/{i}", "203.0.113.61", ua=CHROME_UA, ja4=GO_JA4)
    end(sc)

    # A8 -- script POSTs the login form with its own User-Agent.
    sc = begin("A8", "python-requests script POSTs the sign-in form", "attack", ["policy_match"])
    for i in range(3):
        t.req(
            "POST",
            "/login",
            "203.0.113.71",
            ua="python-requests/2.32.3",
            ja4=GO_JA4,
            form={"user": "alice", "password": f"guess{i}"},
        )
    end(sc)

    # A9 -- sign-up flood from one /24 with rotating addresses.
    sc = begin("A9", "Sign-up flood: 30 sign-ups from 30 addresses in one /24", "attack", ["rate_limit"])
    for i in range(30):
        t.req("POST", "/signup", f"192.0.2.{100 + i}", form={"email": f"bot{i}@mail.example"})
    end(sc)

    # Sign-in scenarios share the global failure counter; let the 60 s window empty between them.
    def quiet_window() -> None:
        print("  waiting 62 s for sign-in windows to reset", flush=True)
        time.sleep(62)

    quiet_window()
    sc = begin(
        "A10",
        "Brute force: 15 wrong passwords for alice from one address, browser disguise",
        "attack",
        ["login_bruteforce", "login_account_targeted"],
    )
    for i in range(15):
        login(t, "203.0.113.81", "alice", f"Summer202{i % 10}!{i}")
    end(sc)

    quiet_window()
    sc = begin(
        "A11",
        "Password spraying on bob from 8 addresses, then a correct password (account takeover)",
        "attack",
        ["login_account_targeted", "login_success_after_failures"],
    )
    for i in range(8):
        login(t, f"198.19.{i}.7", "bob", f"Winter2026!{i}")
    cookie = login(t, "198.19.200.7", "bob", "s3cure-Passw0rd!")
    t.req("GET", "/account", "198.19.200.7", cookie=cookie)
    end(sc)

    quiet_window()
    sc = begin(
        "A12", "Credential stuffing: 60 leaked pairs from 60 addresses in 60 networks", "attack", ["login_spike"]
    )
    for i in range(60):
        login(t, f"198.19.{10 + i}.{20 + i}", f"leaked{i}@mail.example", f"leaked-pw-{i}")
    end(sc)

    # A13-A15 -- session cookie replay.
    def victim_session(ip: str, user: str, pw: str) -> str:
        cookie = login(t, ip, user, pw)
        if not cookie:
            raise RuntimeError("victim sign-in failed")
        t.req("GET", "/account", ip, cookie=cookie)
        return cookie

    sc = begin(
        "A13", "Stolen session cookie replayed from another browser and address", "attack", ["session_device_change"]
    )
    c = victim_session("198.18.100.5", "user050", "pw-050-ok")
    t.req(
        "GET",
        "/account",
        "203.0.113.91",
        ua=FIREFOX_UA,
        ja4="t13d1717h2_5b57614c22b0_3cbfd9057e0d",
        country="IN",
        cookie=c,
    )
    end(sc)

    sc = begin(
        "A14",
        "Stolen cookie replayed by a tool that copies the browser headers (different TLS client)",
        "attack",
        ["session_tls_change", "ja4_browser_mismatch"],
    )
    c = victim_session("198.18.101.5", "user051", "pw-051-ok")
    t.req("GET", "/account", "203.0.113.92", ua=CHROME_UA, ja4=GO_JA4, country="IN", cookie=c)
    end(sc)

    sc = begin(
        "A15",
        "Stolen cookie replayed from an antidetect browser in another country",
        "attack",
        ["session_country_change"],
    )
    c = victim_session("198.18.102.5", "user052", "pw-052-ok")
    t.req("GET", "/account", "203.0.113.93", ua=CHROME_UA, ja4=CHROME_JA4, country="RU", cookie=c)
    end(sc)

    # A16 -- attacker with a session enrols an MFA device and approves a device code.
    sc = begin(
        "A16", "Hijacked account: new MFA device enrolled, OAuth device code approved", "attack", ["sensitive_action"]
    )
    c = victim_session("198.18.103.5", "user053", "pw-053-ok")
    t.req("POST", "/account/mfa/add", "198.18.103.5", cookie=c, form={"type": "totp"})
    t.req("POST", "/oauth/device/approve", "198.18.103.5", cookie=c, form={"user_code": "WDJB-MJHT"})
    end(sc)

    # F1 -- the state store goes down mid-traffic.
    sc = begin(
        "F1",
        "Redis state store stops: ordinary pages pass, /login and /checkout are refused",
        "resilience",
        ["state_unavailable"],
    )
    procs.stop("redis")
    time.sleep(0.5)
    ip = "198.18.150.5"
    for path, method in (
        ("/", "GET"),
        ("/products/3", "GET"),
        ("/login", "POST"),
        ("/checkout", "POST"),
        ("/", "GET"),
        ("/checkout", "GET"),
    ):
        t.req(method, path, ip, form={"user": "x", "password": "y"} if path == "/login" else None)
    end(sc)
    procs.start("redis", redis_cmd, logdir / "redis.log")
    wait_port(REDIS_PORT)
    time.sleep(6)  # the circuit breaker retries after a few seconds

    sc = begin(
        "F2", "Redis back: traffic is screened again (honeypot still blocks and bans)", "resilience", ["honeypot_hit"]
    )
    t.req("GET", "/", "198.18.151.5")
    t.req("GET", "/.git/config", "203.0.113.99", ua="curl/8.11", ja4=GO_JA4)
    t.req("GET", "/", "203.0.113.99", ua="curl/8.11", ja4=GO_JA4)
    end(sc, settle=2.0)
    t.current = None
    return out


# -- analysis -------------------------------------------------------------------


def parse_alerts(proxy_log: Path) -> list[dict]:
    alerts = []
    for line in proxy_log.read_text(encoding="utf-8", errors="replace").splitlines():
        if "signalmoat alert " in line:
            alerts.append(json.loads(line.split("signalmoat alert ", 1)[1]))
    return alerts


def analyse(scenarios: list[Scenario], alerts: list[dict], app_log: Path) -> dict:
    app_hits = [json.loads(x) for x in app_log.read_text().splitlines() if x.strip()]
    rows = []
    for sc in scenarios:
        mine = [
            a
            for a in alerts
            if sc.started <= a["timestamp"] <= sc.ended + 1.5
            and (a["client_ip"] in sc.ips or a["type"] == "state_unavailable")
        ]
        types = sorted({a["type"] for a in mine})
        reached = [
            h
            for h in app_hits
            if sc.started <= h["t"] <= sc.ended and (h["client_ip"] in sc.ips or h["client_ip"] is None)
        ]
        first_alert = {}
        for a in sorted(mine, key=lambda a: a["timestamp"]):
            first_alert.setdefault(a["type"], a)
        detection = {}
        for typ, a in first_alert.items():
            sent_before = sum(1 for r in sc.requests if r["t"] <= a["timestamp"])
            detection[typ] = {
                "severity": a["severity"],
                "seconds_after_first_request": round(a["timestamp"] - sc.requests[0]["t"], 3),
                "requests_sent_until_alert": sent_before,
                "action_taken": a["action_taken"],
            }
        statuses: dict[str, int] = {}
        for r in sc.requests:
            statuses[str(r["status"])] = statuses.get(str(r["status"]), 0) + 1
        missing = [e for e in sc.expect if e not in types]
        unexpected = [x for x in types if x not in sc.expect]
        rows.append(
            {
                "id": sc.sid,
                "name": sc.name,
                "category": sc.category,
                "requests": len(sc.requests),
                "reached_app": len(reached),
                "statuses": statuses,
                "expected_alerts": sc.expect,
                "alerts": types,
                "alert_count": len(mine),
                "detected": not missing,
                "missing": missing,
                "unexpected": unexpected,
                "detection": detection,
                "proxy_ms_median": sorted(r["ms"] for r in sc.requests)[len(sc.requests) // 2],
            }
        )
    benign = [r for r in rows if r["category"] in ("benign", "good-bot")]
    attacks = [r for r in rows if r["category"] in ("attack", "resilience")]
    benign_reqs = sum(r["requests"] for r in benign)
    benign_blocked = sum(v for r in benign for k, v in r["statuses"].items() if k in ("403", "429", "503"))
    return {
        "scenarios": rows,
        "totals": {
            "requests": sum(len(s.requests) for s in scenarios),
            "alerts": len(alerts),
            "attack_scenarios": len(attacks),
            "attack_scenarios_detected": sum(1 for r in attacks if r["detected"]),
            "benign_scenarios": len(benign),
            "benign_requests": benign_reqs,
            "benign_requests_blocked": benign_blocked,
            "benign_alerts": sum(r["alert_count"] for r in benign),
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--signalmoat", required=True, help="path to the signalmoat executable under test")
    ap.add_argument("--python", default=sys.executable, help="python with uvicorn+starlette for the app")
    ap.add_argument("--out", default=str(HERE / "results"))
    args = ap.parse_args()

    run_id = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    outdir = Path(args.out) / f"eval-{run_id}"
    outdir.mkdir(parents=True)
    tmp = outdir / "_tls"
    tmp.mkdir()
    ca, cert, certkey = make_tls(tmp)
    agent = make_agent_key()
    (tmp / "agent.jwk").write_text(json.dumps(agent.jwk))

    procs = Procs()
    redis_cmd = [
        shutil.which("redis-server") or "redis-server",
        "--port",
        str(REDIS_PORT),
        "--save",
        "",
        "--appendonly",
        "no",
    ]
    env = dict(os.environ)
    env.update(
        {
            "APP_LOG": str(outdir / "app_requests.jsonl"),
            "AGENT_JWK": str(tmp / "agent.jwk"),
            "SIGNALMOAT_REDIS_URL": f"redis://127.0.0.1:{REDIS_PORT}/0",
            "SSL_CERT_FILE": str(ca),
            "NO_PROXY": "agent.test,127.0.0.1,localhost",
            "no_proxy": "agent.test,127.0.0.1,localhost",
        }
    )
    version = subprocess.run([args.signalmoat, "--version"], capture_output=True, text=True).stdout.strip()  # noqa: S603
    try:
        procs.start("redis", redis_cmd, outdir / "redis.log")
        procs.start(
            "app",
            [args.python, "-m", "uvicorn", "target_app:app", "--port", str(APP_PORT), "--log-level", "warning"],
            outdir / "app_stdout.log",
            env=env,
        )
        procs.start(
            "keydir",
            [
                args.python,
                "-m",
                "uvicorn",
                "agent_keydir:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(KEYDIR_PORT),
                "--ssl-certfile",
                str(cert),
                "--ssl-keyfile",
                str(certkey),
                "--log-level",
                "info",
            ],
            outdir / "keydir.log",
            env=env,
        )
        for p in (REDIS_PORT, APP_PORT, KEYDIR_PORT):
            wait_port(p)
        procs.start(
            "signalmoat",
            [
                args.signalmoat,
                "proxy",
                "--config",
                str(HERE / "policy.yaml"),
                "--port",
                str(PROXY_PORT),
                "--upstream",
                f"http://127.0.0.1:{APP_PORT}",
            ],
            outdir / "signalmoat.log",
            env=env,
        )
        wait_port(PROXY_PORT)
        t = Traffic(outdir / "traffic.jsonl")
        started = time.time()
        scenarios = run_scenarios(t, agent, procs, redis_cmd, outdir)
        duration = time.time() - started
    finally:
        procs.stop_all()
        shutil.rmtree(tmp, ignore_errors=True)  # throwaway keys and certificates are not kept

    alerts = parse_alerts(outdir / "signalmoat.log")
    (outdir / "alerts.jsonl").write_text("".join(json.dumps(a, sort_keys=True) + "\n" for a in alerts))
    result = analyse(scenarios, alerts, outdir / "app_requests.jsonl")
    result["run"] = {
        "id": run_id,
        "signalmoat_version": version,
        "duration_seconds": round(duration, 1),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "redis": subprocess.run([redis_cmd[0], "--version"], capture_output=True, text=True).stdout.strip(),  # noqa: S603
    }
    (outdir / "results.json").write_text(json.dumps(result, indent=2))
    tot = result["totals"]
    print(json.dumps(tot, indent=2))
    for r in result["scenarios"]:
        flag = "OK " if r["detected"] and not (r["category"] in ("benign", "good-bot") and r["alert_count"]) else "!! "
        print(
            f"{flag}{r['id']:4} req={r['requests']:4} app={r['reached_app']:4} {r['statuses']} alerts={r['alerts']}"
            f" missing={r['missing']} unexpected={r['unexpected']}"
        )
    print(f"results: {outdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
