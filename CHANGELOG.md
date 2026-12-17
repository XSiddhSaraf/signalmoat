# Changelog

All notable changes to SignalMoat (called SentryCove up to 0.2.1) are recorded here. The Python package, the
Node package, the .NET package and the container image share one version
number and are released together.

## Unreleased

### Fixed
- The Redis state backend passed redis-py's synchronous `Retry` to the asyncio client,
  so redis-py 8 logged a `UserWarning` at start-up. It now uses `redis.asyncio.retry.Retry`
  (present in every supported redis-py, 5.0 and later; behaviour unchanged: no client-side retries).

### Added
- `benchmarks/live-eval/`: the live test bed behind the whitepaper (real app, Redis,
  HTTPS Web Bot Auth key directory, 21 traffic scenarios, latency benchmark) with the
  raw logs of the reported runs.
- `CITATION.cff` and a DOI badge: the whitepaper is archived on Zenodo as
  [10.5281/zenodo.25343002](https://doi.org/10.5281/zenodo.25343002).

## 0.5.0

### Added
- **Rate limits** (`rate_limits`): per-path velocity limits keyed by IP, /24 or /48
  network, session cookie or site-wide; alert, or answer 429 in enforce mode, with an
  optional IP ban.
- **Scan detection** (`scan`, on by default, alert only): many different not-found
  paths from one IP or network in a short window; optional ban in enforce mode.
- **Source networks**: named CIDR lists (`networks`, `network_files` with text or
  Google/OpenAI JSON range files) usable in rules and rate limits, with `!name`
  exclusions. `agent_networks` checks declared agents against their published
  ranges: inside they are `verified`, outside they become `automation` and raise a
  high `agent_impersonation` alert.
- **Sign-in outcomes from the app** (`login.outcome_header`, default
  `x-signalmoat-auth`): counts failures that are answered with 200 or 302, per
  account across IPs (`login_account_targeted`), and raises a critical
  `login_success_after_failures` alert. `login.success_statuses` for status-based success.
- **Session fingerprint v2**: `session_tls_change` (same cookie and browser headers,
  different JA4) and `session_country_change` (`session.country_header`).
- **Sensitive-action watch** (`watch`): alert when MFA enrolment, device-code
  approval, password reset or similar actions succeed.
- **Per-path fail mode** (`fail_closed_paths`) and a critical `state_unavailable`
  alert when the shared state store is down.
- `StateBackend.get`. `check-config` also reads network files.
- Node client: `outcomeHeader` option; the sign-in outcome header is forwarded to the decision API.

### Changed
- `Engine.on_response` accepts `auth_outcome`; `/v1/response` accepts `auth`.
- With scan detection on (the default), the decision API asks the Node and .NET
  middleware to report every response (`report_response: true`).
- When a request cannot be screened, the decision API now always answers with a
  decision (`block` with status 503 for fail-closed paths) instead of HTTP 503, so
  the middleware's own `failOpen` can no longer override `fail_closed_paths`.

## 0.4.0

### Added
- **Shared state in Redis** (`state.backend: redis`, `pip install "signalmoat[redis]"`):
  bans, failed-login counters, session fingerprints, Web Bot Auth nonces and
  alert de-duplication are shared by every worker and host. Updates are atomic
  server-side scripts; every key expires; a circuit breaker makes a Redis
  outage fail fast so `fail_open` applies without slowing requests.
- **WebSocket support**: handshakes are screened by the engine in the reverse
  proxy and the ASGI middleware; the proxy relays messages both ways; open
  connections are closed (1008) when their IP is banned. New `websocket` section.
- **JA4 TLS fingerprints** from a trusted TLS terminator (`ja4` section, needs
  `trusted_proxy_hops >= 1`): rules can match `ja4` patterns, and a
  `ja4_browser_mismatch` alert flags clients faking a browser User-Agent.
- **AI alert triage** (`alerts.triage`, off by default): important alerts get an
  advisory "what happened / how bad / what to do" note from Anthropic or any
  OpenAI-compatible API, with time, cost and prompt-injection safeguards.
  A note that rates an alert more than one level below its real
  severity is withheld as likely prompt injection. Thinking blocks from newer Claude models are skipped, `effort: low` is sent
  by default and `max_tokens` (default 2048) leaves room for thinking; a rejected
  note is logged with its stop reason. Alerts gain an optional `triage` field.

### Changed
- `Engine.on_response` is now `async` (await it). Only matters if you call the
  engine directly; the middleware, proxy and decision API already do.
- The `server` extra now includes `websockets`; the container image includes
  the Redis client.

## 0.3.2

No changes to how SignalMoat behaves.

### Added
- SignalMoat icon: shown on the PyPI, npm and NuGet package pages, and as the
  NuGet package icon. Icon files are in `assets/`.
- Getting Started guide (`GETTING_STARTED.md`), linked from PyPI as the
  project's documentation.

## 0.3.1

No changes to how SignalMoat behaves. This release moves npm publishing to the
automated release pipeline (trusted publishing), as PyPI and NuGet already are.

## 0.3.0

### Changed (breaking: renamed)
SentryCove is now **SignalMoat**. nuget.org reserves package IDs beginning with
"Sentry" for another publisher, so the .NET package could never be published
under the old name, and the new name also avoids confusion with an existing brand.
Behaviour is unchanged; only names differ:

| Was | Now |
|---|---|
| `pip install sentrycove`, `import sentrycove`, class `SentryCove` | `pip install signalmoat`, `import signalmoat`, class `SignalMoat` |
| `npm install sentrycove`, `sentrycove/express` | `npm install signalmoat`, `signalmoat/express` |
| NuGet `SentryCove.AspNetCore`, `AddSentryCove`, `UseSentryCove`, `GetSentryCoveAgent` | `SignalMoat.AspNetCore`, `AddSignalMoat`, `UseSignalMoat`, `GetSignalMoatAgent` |
| `ghcr.io/xsiddhsaraf/sentrycove` | `ghcr.io/xsiddhsaraf/signalmoat` |
| `sentrycove` command, `sentrycove.yaml` | `signalmoat` command, `signalmoat.yaml` |
| `SENTRYCOVE_*` environment variables | `SIGNALMOAT_*` |
| `X-SentryCove-Agent`, `X-SentryCove-Client-IP` headers | `X-SignalMoat-Agent`, `X-SignalMoat-Client-IP` |
| `/_sentrycove/health`, `request.state.sentrycove`, `req.sentrycove` | `/_signalmoat/health`, `request.state.signalmoat`, `req.signalmoat` |

The old `sentrycove` packages on PyPI and npm (0.2.0, 0.2.1) remain available but
receive no further updates.

## 0.2.1

No changes to how SentryCove behaves. This is the first version published by
the automated release pipeline.

### Added
- Release workflow that publishes to PyPI, npm and NuGet via trusted publishing
  (no stored tokens), builds a multi-arch container image, and creates a GitHub
  release — after checking that all versions match and the full test suite passes.
- `RELEASING.md` with step-by-step setup for each registry.

## 0.2.0

First public release under the name SentryCove (the 0.1 prototype was called AgentGate).

### Added
- **Reverse proxy** (`sentrycove proxy`, container image): protect an app in any
  language with no code change. Streams requests and responses, strips forged
  forwarding headers, and tells the app who is calling via `X-SentryCove-Agent`.
- **Decision API** (`sentrycove sidecar`): token-protected local service that
  lets middleware in other languages use the same engine.
- **Node package**: Express / Connect / `node:http` middleware and a guard for
  Next.js and other web-standard runtimes.
- **ASP.NET Core package** for .NET 8 and .NET 10.
- `sentrycove check-config` to validate a policy file.

### Security
- Rules, honeypots and login paths are matched on a canonical path, so they can
  no longer be dodged with upper-case, percent-encoding, extra slashes or
  dot segments (`/LOGIN`, `/lo%67in`, `//login`, `/x/../login`).
- An undeterminable client address is never banned or rate-counted (a ban
  would otherwise have applied to every such client at once).
- IPv4-mapped IPv6 peers (`::ffff:203.0.113.9`) are treated as the IPv4 address.

### Changed
- Renamed from AgentGate: package `sentrycove`, class `SentryCove`,
  `request.state.sentrycove`, `sentrycove.yaml`, `SENTRYCOVE_*` environment variables.

## 0.1.0

Prototype (unreleased): ASGI middleware with Web Bot Auth verification,
per-agent rules, honeypots, login and session monitoring, and alerts.
