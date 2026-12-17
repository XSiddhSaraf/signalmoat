<p align="center">
  <img src="https://raw.githubusercontent.com/XSiddhSaraf/signalmoat/main/assets/signalmoat-icon-256.png" alt="SignalMoat logo" width="112" height="112">
</p>

<h1 align="center">SignalMoat</h1>

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25343002.svg)](https://doi.org/10.5281/zenodo.25343002)

**An open-source agent firewall and early-warning layer for web apps.**
Know *which* AI agent is calling your app, decide what each one may do, and get
an alert within seconds when someone probes your app, brute-forces logins or
replays a stolen session.

> Status: **alpha (0.5)**. Start in `monitor` mode. APIs may change before 1.0.
> SignalMoat was called **SentryCove** up to version 0.2.1; see the [changelog](https://github.com/XSiddhSaraf/signalmoat/blob/main/CHANGELOG.md) for what to rename.

**New here? Follow the [Getting Started guide](https://github.com/XSiddhSaraf/signalmoat/blob/main/GETTING_STARTED.md)**
— install, write a policy, plug it in, get alerts — for Python, Node, ASP.NET Core or any app via the reverse proxy.

**See how it works:** the [interactive architecture tour](https://xsiddhsaraf.github.io/signalmoat/architecture/)
follows a request through the nine checks for nine traffic and attack scenarios
(signed agents, honeypot probes, fake crawlers, path scans, credential stuffing,
session hijacks and more). Switch the front door and monitor/enforce mode to see
how the outcome changes.

<a href="https://xsiddhsaraf.github.io/signalmoat/architecture/"><img src="https://raw.githubusercontent.com/XSiddhSaraf/signalmoat/main/assets/architecture-preview.png" alt="SignalMoat architecture: callers, TLS edge, three front doors, the nine-check decision engine, state store and alert pipeline" width="100%"></a>

**Tested against live attacks:** the [whitepaper](https://github.com/XSiddhSaraf/signalmoat/blob/main/docs/whitepaper/README.md) ([PDF](https://github.com/XSiddhSaraf/signalmoat/raw/main/docs/whitepaper/signalmoat-whitepaper.pdf)) runs 0.5.0 against 16 attacks and a
state-store outage over real sockets: every attack raised the right alert, 447 legitimate requests raised none,
and about 1.3 ms was added per request. The test bed and every log are in [`benchmarks/live-eval`](https://github.com/XSiddhSaraf/signalmoat/tree/main/benchmarks/live-eval).
Cite it as Saraf, S. (2026), Zenodo, https://doi.org/10.5281/zenodo.25343002 (see [`CITATION.cff`](https://github.com/XSiddhSaraf/signalmoat/blob/main/CITATION.cff)).

## Why

Bot traffic is no longer "bot vs human". AI agents browse with real browsers
from cloud infrastructure, antidetect browsers replay stolen session cookies,
and User-Agent strings prove nothing. SignalMoat answers three questions on
every request:

1. **Who is this?** A cryptographically verified AI agent (Web Bot Auth / RFC 9421),
   a self-declared bot, a script, or an ordinary browser.
2. **Is it allowed to do this?** Per-agent rules: e.g. verified agents may read
   docs; unverified bots may not submit forms.
3. **Is something attacking us right now?** Honeypot hits, credential stuffing,
   session hijacking, forged agent signatures → alert to Slack, a webhook or your logs.

## Pick your integration

One detection engine, four ways to put it in front of your app:

| Your app | Use | Code change |
|---|---|---|
| Anything (PHP, Java, Go, Ruby, Rails, WordPress, ...) | [Reverse proxy](#reverse-proxy-any-language) (Docker) | none |
| Python: FastAPI, Starlette, any ASGI app | [ASGI middleware](#python-fastapi--starlette--asgi) | one line |
| Node: Express, Next.js, Hono, plain `http` | [`clients/node`](https://github.com/XSiddhSaraf/signalmoat/tree/main/clients/node) | a few lines |
| ASP.NET Core (.NET 8 / 10) | [`clients/dotnet`](https://github.com/XSiddhSaraf/signalmoat/tree/main/clients/dotnet) | a few lines |

All four read the same policy file — copy [`examples/signalmoat.yaml`](https://github.com/XSiddhSaraf/signalmoat/blob/main/examples/signalmoat.yaml)
and adjust the paths.

### Reverse proxy (any language)

```
client ──> your TLS terminator ──> signalmoat proxy ──> your app
```

```bash
docker build -t signalmoat .
docker run -p 8080:8080 --add-host=host.docker.internal:host-gateway \
  -e SIGNALMOAT_UPSTREAM=http://host.docker.internal:3000 \
  -v "$PWD/signalmoat.yaml:/etc/signalmoat/signalmoat.yaml:ro" \
  signalmoat
```

or `docker compose -f deploy/docker-compose.yml up --build` for a complete
example. Without Docker: `pip install ".[server]"` then
`signalmoat proxy --upstream http://127.0.0.1:3000 --config signalmoat.yaml`.

Your app receives two extra headers it can trust (client-sent copies are
removed): `X-SignalMoat-Agent` (e.g. `verified:example-agent`,
`automation:curl`) and `X-SignalMoat-Client-IP`. Make sure the app is only
reachable through the proxy.

### Python (FastAPI / Starlette / ASGI)

```python
from fastapi import FastAPI, Request
from signalmoat import SignalMoat

app = FastAPI()
app.add_middleware(SignalMoat, config="signalmoat.yaml")

@app.get("/")
def home(request: Request):
    return {"caller": request.state.signalmoat.label}   # e.g. "declared:GPTBot"
```

### Node and ASP.NET Core

These use a thin middleware that asks a local SignalMoat service (the
"decision API") for a verdict — about 1 ms per request on localhost in our
measurement:

```bash
export SIGNALMOAT_API_TOKEN=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
signalmoat sidecar --config signalmoat.yaml      # or deploy/docker-compose.sidecar.yml
```

```js
// Express
import { signalmoat } from "signalmoat/express";
app.use(signalmoat({ url: "http://127.0.0.1:8787", token: process.env.SIGNALMOAT_API_TOKEN }));
```

```csharp
// ASP.NET Core
builder.Services.AddSignalMoat(o => { o.Url = new Uri("http://127.0.0.1:8787"); o.Token = token; });
app.UseSignalMoat();
```

See [`clients/node`](https://github.com/XSiddhSaraf/signalmoat/tree/main/clients/node) (including Next.js) and
[`clients/dotnet`](https://github.com/XSiddhSaraf/signalmoat/tree/main/clients/dotnet) for details.

## What it detects

| Detection | Signal | Default action |
|---|---|---|
| Verified AI agent | Valid Web Bot Auth signature from a trusted signer | Classified `verified`, rules decide |
| Forged / replayed agent signature | Signature fails or nonce reused | **High** alert |
| Bots on sensitive endpoints | Rule match (e.g. unverified bot POSTing a form) | Alert; block in `enforce` |
| Probing / scanning | Request to a honeypot path (`/.env`, `/.git/*`…) | **Critical** alert; IP ban in `enforce` |
| Brute force | N failed logins from one IP in a window | **High** alert |
| Credential stuffing | Site-wide spike of failed logins | **Critical** alert |
| Session hijack | Session cookie reused from a different browser/device | **High** alert |
| Fake browser | User-Agent claims a browser, JA4 TLS fingerprint says HTTP library ([JA4](#ja4-tls-fingerprints)) | **Medium** alert |
| Known-bad TLS client | Rule with a `ja4` pattern matches the client's TLS fingerprint | Alert; block in `enforce` |
| Scanners and attack agents | Many different not-found paths from one IP or /24 in a short window ([scan](#rate-limits-scans-and-networks)) | **High** alert; optional IP ban |
| Floods (sign-up, SMS, reset, scraping) | Per-path rate limit per IP, network, session or site-wide ([rate limits](#rate-limits-scans-and-networks)) | Alert; 429 in `enforce` |
| Fake well-known agents | `Googlebot`/`ChatGPT-User` claim from outside the agent's published networks ([agent_networks](#rate-limits-scans-and-networks)) | **High** alert; treated as `automation` |
| Traffic from relays and fetch services | Rules match on source networks (`networks: [archive]`, `!office`) | Rules decide |
| Password spraying on one account | App reports `X-SignalMoat-Auth: failure; user=…`, counted per account across IPs ([sign-in outcomes](#sign-in-outcomes-sensitive-actions-and-fail-mode)) | **High** alert |
| Account taken over | Successful sign-in right after a burst of failures on that account or IP | **Critical** alert |
| Stolen cookie replayed by a tool | Same session, same browser headers, different TLS client (JA4) or country | **High** / **Medium** alert |
| Sensitive action | MFA device added, device-code approval, password reset, payout change succeeded (`watch`) | Alert |
| SignalMoat degraded | Shared state store unreachable | **Critical** alert; `fail_closed_paths` refuse traffic |

## Rate limits, scans and networks

Attack agents in 2026 probe hundreds of thousands of paths a day, spread
sign-ups and logins over residential proxies, and relay traffic through
public fetch services. These sections catch them without relying on the
User-Agent:

```yaml
rate_limits:                    # first-class velocity limits, evaluated after rules
  - name: signup-flood
    paths: ["/signup", "/api/otp/*"]
    methods: [POST]
    key: network                # ip | network (/24, /48) | session (cookie; falls back to ip) | global
    limit: 20
    window_seconds: 60
    action: block               # monitor | block (429 in enforce mode)
    ban_seconds: 0              # optionally ban the IP once exceeded

scan:                           # on by default, alert only
  distinct_paths: 30            # different not-found paths ...
  window_seconds: 60            # ... within this window
  statuses: [404]
  key: ip                       # or network, against rotating addresses
  ban_seconds: 0                # > 0 bans in enforce mode

networks:                       # named CIDR lists, usable in rules and rate limits
  office: ["192.0.2.0/24"]
network_files:                  # one CIDR per line, or a Google/OpenAI JSON range file
  google: lists/googlebot.json  #   curl -o lists/googlebot.json https://developers.google.com/static/search/apis/ipranges/googlebot.json
  archive: lists/archive.txt    # relative to this policy file

agent_networks:                 # declared agents that must come from their published ranges
  Googlebot: google             # inside: verified; outside: automation + high alert

rules:
  - name: archive-may-not-post
    networks: [archive]
    methods: [POST]
    paths: ["/login", "/signup", "/xmlrpc.php"]
    action: block
  - name: admin-only-from-office
    networks: ["!office"]       # everywhere except the office
    paths: ["/admin*"]
    action: block
```

Scan detection needs every response, so with it on the Node and .NET
middleware report each response to the decision API (after the response is
sent, never delaying it). Set `scan.enabled: false` to report only login and
watched paths.

## Sign-in outcomes, sensitive actions and fail mode

Many apps answer a failed login with 200 or a redirect, so status codes miss
it. Let the app say what happened in a response header; SignalMoat counts it
per IP, per account (only a SHA-256 prefix of the id is kept) and site-wide,
and raises a **critical** alert when a sign-in succeeds right after a burst of
failures:

```
X-SignalMoat-Auth: failure; user=<account id or your own opaque id>
X-SignalMoat-Auth: success; user=<account id>
```

```yaml
login:
  paths: ["/login"]
  outcome_header: x-signalmoat-auth   # "" disables; removed from responses by the Python middleware and proxy
  per_account_threshold: 5
  success_statuses: [303]             # optional: statuses on login paths that mean success

session:
  cookie_names: ["sessionid"]
  alert_on_tls_change: true           # needs the ja4 section: same cookie, different TLS client
  country_header: cf-ipcountry        # needs trusted_proxy_hops >= 1

watch:                                # alert whenever one of these succeeds
  - name: mfa-device-added
    paths: ["/account/mfa/*"]
    title: "New MFA device added to an account"
  - name: device-code-approved
    paths: ["/oauth/device/approve"]
    severity: critical

fail_open: true
fail_closed_paths: ["/login", "/checkout*", "/admin*"]   # refuse (503) here when SignalMoat cannot screen
```

If the shared state store goes down SignalMoat raises one **critical**
`state_unavailable` alert, lets ordinary traffic through (with `fail_open`)
and refuses requests to `fail_closed_paths`. The Node and .NET middleware
honour this too: the decision API answers those paths with a block decision.

## Several workers or hosts: shared state in Redis

By default each SignalMoat process keeps its own bans, counters, used
signature nonces and session fingerprints. With several workers or hosts,
point them all at one Redis (or Valkey) server so a ban, a brute-force count
or a replayed nonce is seen everywhere:

```yaml
state:
  backend: redis                     # default: memory
  redis_url_env: SIGNALMOAT_REDIS_URL  # env var holding redis:// or rediss:// URL (may include a password)
  key_prefix: "signalmoat:"
  timeout_seconds: 0.25
```

`pip install "signalmoat[redis]"` (the container image already includes it).
Every update is one atomic server-side script, so concurrent workers never
lose a count or accept a nonce twice; every key expires. Alerts raised by
several workers for the same event are sent once. If Redis cannot be reached,
SignalMoat stops trying for a few seconds (no request waits on a dead server)
and `fail_open` decides what happens to traffic.

## WebSockets

WebSocket connections are screened like any other request: the opening
handshake goes through the same rules, honeypots and bans, and a refused
handshake never reaches your app. The reverse proxy then relays messages in
both directions (text, binary, subprotocols and close codes are preserved);
the ASGI middleware screens FastAPI/Starlette WebSocket endpoints. In
`enforce` mode an open connection is closed (code 1008) if its client IP is
banned later, e.g. after it hits a honeypot.

```yaml
websocket:
  enabled: true              # false refuses all WebSocket handshakes
  ban_recheck_seconds: 15    # how often open connections are re-checked
  max_message_bytes: 1048576
```

## JA4 TLS fingerprints

A [JA4](https://github.com/FoxIO-LLC/ja4) fingerprint describes the client's
TLS handshake, which is much harder to fake than a User-Agent. SignalMoat
does not terminate TLS, so your TLS terminator computes JA4 and passes it in
a header (Cloudflare: the `cf-ja4` managed header; HAProxy or nginx with a
JA4 module: a header you set). Configure that proxy to **overwrite** the
header, and tell SignalMoat a trusted proxy is in front — otherwise a client
could send the header itself:

```yaml
trusted_proxy_hops: 1        # required for ja4
ja4:
  enabled: true
  header: cf-ja4
  alert_on_browser_mismatch: true
rules:
  - name: block-known-scraper-tls
    ja4: ["t13d190900_9dc949149365_*"]   # '*' wildcard
    action: block
    severity: high
```

Malformed values are ignored. The browser-mismatch alert only fires on
combinations real browsers never produce (no ALPN over TCP, TLS below 1.2).

## AI alert triage (optional)

Important alerts can arrive with a short, plain-language note — what
happened, how bad it is, what to do — written by an LLM:

```yaml
alerts:
  triage:
    enabled: true
    provider: anthropic          # or openai (any OpenAI-compatible API, incl. Ollama / vLLM)
    model: claude-haiku-5-5
    api_key_env: ANTHROPIC_API_KEY
    min_severity: high
    max_per_hour: 60             # cost cap
    timeout_seconds: 8
    max_tokens: 2048             # newer Claude models think first; this covers thinking + answer
    effort: low                  # anthropic only; set to null for older models
    # base_url: http://127.0.0.1:11434/v1   # local model; http only on localhost
```

The note is **advisory**: triage never blocks, bans or changes an alert's
severity or routing, and if the model is slow, down, over budget or answers
oddly, the alert is delivered unchanged. Alert fields written by the client
(path, User-Agent, ...) reach the model only as quoted, length-limited data it
is told not to obey; its answer must be a small JSON object, and links and
chat mentions are removed from it. A note that plays an alert down by more
than one level ("Low" for a critical alert) is withheld and logged as likely
prompt injection. Only the client's network (/24 or /48) is
sent unless you set `include_client_ip: true`.

## Rollout: monitor → enforce

1. Deploy with `mode: monitor`. Nothing is blocked; you only get alerts.
2. Tune rules and honeypot paths until alerts are meaningful.
3. Switch to `mode: enforce`. Blocking applies to `block` rules, honeypots and bans.

By default SignalMoat fails open: a bug or outage in SignalMoat never takes
your app down. Set `fail_open: false` (and `failOpen` / `FailOpen` in the Node
and .NET middleware) if you prefer requests to be refused instead.

## Security design

- **Rules cannot be dodged with path tricks.** Paths are matched in a canonical
  form, so `/LOGIN`, `/login/`, `//login`, `/lo%67in` and `/x/../login` all hit
  a rule on `/login`.
- **No SSRF**: key directories are fetched only from origins you list under
  `web_bot_auth.trusted_agents`, over HTTPS, without redirects, size-capped.
- **Spoof-resistant client IP**: `X-Forwarded-For` is ignored unless you set
  `trusted_proxy_hops`, and then only the proxy-written entry is used. The
  reverse proxy strips forged forwarding and `X-SignalMoat-*` headers.
- **Unknown addresses are never banned**: if the client address cannot be
  determined, IP bans and per-IP counters are skipped rather than applied to
  everyone at once.
- **Decision API is authenticated**: every call needs a bearer token, compared
  in constant time; it binds to localhost by default.
- **Bounded memory**: every tracker is size-capped and expires — in Redis too,
  where attacker-supplied keys (e.g. nonces) are hashed to a fixed length.
- **Privacy**: session tokens are stored only as truncated SHA-256 hashes; raw
  tokens never appear in alerts. Webhook URLs come from environment variables.
- **Strict config**: unknown keys are rejected so a typo cannot silently
  disable a protection.

## Limitations (honest list)

- State is **per process** unless you enable the [Redis backend](#several-workers-or-hosts-shared-state-in-redis).
- **Reverse proxy**: no TLS termination (run it behind your load balancer,
  Caddy or nginx), and it is a single Python process per worker — fine for
  small and medium sites, not a CDN.
- **WebSockets** are screened by the reverse proxy and the ASGI middleware.
  The Node and .NET middleware do not see WebSocket upgrades yet; put the
  reverse proxy in front if you need them screened.
- **JA4** needs a TLS terminator that computes it; SignalMoat only reads it.
- **Next.js / edge runtimes** cannot see the response status, so failed-login
  monitoring needs the Express middleware or the reverse proxy; see
  [`clients/node`](https://github.com/XSiddhSaraf/signalmoat/tree/main/clients/node) for how the client address is determined.
- Session-hijack detection compares User-Agent and Accept-Language (and, when
  enabled, the TLS client and country), so a browser auto-update can cause a
  false positive. It alerts; it never blocks. Fingerprints over QUIC and TCP are
  not compared with each other, because browsers switch between them.
- Network lists are files you keep up to date; SignalMoat does not download them.
- The .NET middleware does not forward the sign-in outcome header yet; status
  codes on login paths still work there.
- Web Bot Auth is an IETF **draft**; the verifier implements Ed25519 signatures
  with `@method`, `@authority`, `@scheme`, `@path`, `@query` and header
  components (including `;key=` dictionary members). Key-directory response
  signatures are not yet verified (HTTPS to a trusted origin is relied on).
- Behind a proxy that rewrites `Host`, signatures covering `@authority` will
  fail to verify — preserve the original Host header.

## Roadmap

- [x] ~~Publish to PyPI, npm, NuGet and a container registry~~ — **✅ Completed**
- [x] ~~Shared state via Redis; WebSocket proxying; JA4 TLS fingerprints~~ — **✅ Completed**
- [x] ~~LLM-assisted alert triage: plain-language "what happened, how bad, what to do"~~ — **✅ Completed**
- [x] ~~Rate limits, scan detection, source networks, per-account sign-in monitoring, session TLS/country checks, sensitive-action watch, per-path fail mode~~ — **✅ Completed (0.5)**
- [ ] Optional hosted console: fleet view, shared threat intelligence, team alert routing

## Repository layout

```
src/signalmoat/     engine, ASGI middleware, reverse proxy, decision API, CLI   (Python)
clients/node/       Express middleware and Next.js / fetch guard                (TypeScript)
clients/dotnet/     ASP.NET Core middleware                                     (C#)
deploy/             Docker Compose examples
examples/           example policy and FastAPI app
```

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check src tests && mypy --ignore-missing-imports src

(cd clients/node && npm ci && npm test)
dotnet run -c Release --project clients/dotnet/tests/SignalMoat.AspNetCore.Tests
```

Releases are described in [RELEASING.md](https://github.com/XSiddhSaraf/signalmoat/blob/main/RELEASING.md).

The Node and .NET suites start the real decision API and run the middleware
against it. The Python suite includes real-socket reverse-proxy tests, an
interoperability test that verifies signatures produced by the independent
`http-message-signatures` library, and the RFC 8037 JWK-thumbprint vector.

## License

Apache-2.0. Contributions require agreeing to the CLA — see
[CONTRIBUTING.md](https://github.com/XSiddhSaraf/signalmoat/blob/main/CONTRIBUTING.md). Report vulnerabilities privately as
described in [SECURITY.md](https://github.com/XSiddhSaraf/signalmoat/blob/main/SECURITY.md).
