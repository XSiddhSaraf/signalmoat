# SignalMoat whitepaper: an agent firewall tested against live attacks

Siddharth Saraf · 17 December 2026 · [PDF](signalmoat-whitepaper.pdf) · DOI [10.5281/zenodo.25343002](https://doi.org/10.5281/zenodo.25343002)

## Abstract

In three identical live runs, SignalMoat 0.5.0 raised the expected alert for all 16 attacks and both state-store outage checks, raised none for 447 legitimate requests, and added about 1.3 ms per request.

SignalMoat is an open-source agent firewall and early-warning layer that sits in front of a web app. We ran the released package as a reverse proxy, with Redis shared state, in front of a shop-like app, and drove 21 scenarios through it over real sockets: impostor and signed AI agents, honeypot probes with path-encoding tricks, a path-scanning attack agent, a fake browser, sign-up flooding, brute force, password spraying ending in account takeover, credential stuffing, three kinds of stolen-cookie replay, MFA and device-code abuse, and a Redis outage.

Every alert arrived within 4.3 ms of the request that triggered it. The runs also show the limits: eleven of the sixteen attacks were detected but not stopped, because sign-in, session and identity signals alert rather than block. We give the policy that closes the sign-in gap, checked against the same app, and publish the harness and every log so others can repeat the test.

## The problem: the caller is often not a person

A web app in 2026 cannot tell who is calling from the User-Agent, because that header is free text. Four kinds of traffic matter, and each leaves a different trace:

- **AI agents acting for users.** They browse, read and submit forms. Some sign every request with Web Bot Auth ([HTTP Message Signatures for automated traffic](https://datatracker.ietf.org/doc/draft-meunier-webbotauth-httpsig-protocol/), an IETF draft built on [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)), so the site can check who they are. Most do not.
- **Impostors.** Scrapers and attack agents claim to be Googlebot or Chrome. The claim costs nothing, but the source network and the TLS handshake ([JA4](https://github.com/FoxIO-LLC/ja4)) are much harder to fake.
- **Credential attacks.** Brute force from one address, password spraying on one account from many addresses, and credential stuffing with leaked pairs. Many apps answer a failed sign-in with 200, so counting 401 responses misses all three.
- **Session theft.** A stolen session cookie is replayed from another browser, an HTTP tool or another country, and the attacker then enrols an MFA device or approves a device code to stay in.

SignalMoat sits in front of the app and answers three questions on every request: who is this, may it do this, and is something attacking us right now. This paper tests those answers against live traffic.

## How SignalMoat works

SignalMoat is an open-source layer that runs in front of an app as a reverse proxy, as Python ASGI middleware, or as a local decision service called by Node and ASP.NET Core middleware. All four use one engine and one policy file.

![Every request passes eight checks before the app; every response feeds three more](pipeline.png)

*SignalMoat 0.5.0 decision pipeline · 8 request checks, 3 response checks*

The request side decides before the app sees anything; the response side learns from what the app answered, such as a 404 or a failed sign-in. Bans, counters, used signature nonces and session fingerprints live in Redis, so several workers or hosts share them. In monitor mode nothing is refused and every check only alerts; enforce mode turns on blocking for rules, honeypots, rate limits and bans.

## Test bed and method

Every result here comes from real processes talking over real sockets on one Linux machine, with the released SignalMoat 0.5.0 package from PyPI. The installed package was compared file by file with the repository’s source and is identical.

**Processes, each started separately:**

1. Redis 7.0.15, SignalMoat’s shared state store.
2. A shop-like target app (Starlette on uvicorn) with sign-in, sign-up, contact form, checkout, MFA enrolment and OAuth device-code approval. Like many real apps it answers a failed sign-in with 200, and reports the outcome to SignalMoat in the `X-SignalMoat-Auth` header. It logs every request it actually receives.
3. An HTTPS key directory for a Web Bot Auth signer at `https://agent.test:8443`, with a certificate from a throwaway CA.
4. `signalmoat proxy` in front of the app, in enforce mode with every 0.5.0 defence on (policy in the repository at `benchmarks/live-eval/policy.yaml`).
5. A traffic driver that plays 21 scenarios through the proxy: 3 legitimate and 18 hostile.

**What is simulated, and why.** SignalMoat does not terminate TLS; in production a TLS terminator such as Cloudflare or nginx writes the client address (`X-Forwarded-For`), the JA4 TLS fingerprint (`cf-ja4`) and the country (`cf-ipcountry`). The driver writes those three headers itself, with `trusted_proxy_hops: 1`, exactly as such a terminator would. Addresses come from documentation and benchmarking ranges (RFC 5737, RFC 2544), except the Googlebot address, which lies inside Google’s published Googlebot range. Agent signatures are made with the independent `http-message-signatures` library, not with SignalMoat’s own code. Paths used to dodge the honeypot list are sent byte for byte over a raw socket, because ordinary HTTP clients clean up `//` and `/./` before sending.

**What is measured.** For each scenario: the alerts SignalMoat wrote to its log, the status codes the client saw, how many requests reached the app, the seconds from the scenario’s first request to each alert, and how many requests the attacker had sent by then. Sign-in scenarios are separated by 62 seconds so the 60-second counting windows do not mix. The whole evaluation ran three times. A separate benchmark measured latency and throughput.

## Results: every attack raised the right alert

All 16 attacks raised the alert they were designed to trigger, in all three runs, and the three runs produced the same alerts, status codes and counts. Eleven of the 16 were flagged on the attacker’s first hostile request. The other five are threshold detectors that wait for a configured count, and each fired exactly at its threshold.

| ID | Attack | Alert raised (severity) | Attacker requests until alert | What the attacker got |
| --- | --- | --- | --- | --- |
| A1 | Scraper claims to be Googlebot from a non-Google address | agent\_impersonation (high) | 1 | 10 of 10 pages served, labelled `automation` instead of `verified` |
| A2 | Captured agent signature replayed with the same nonce | agent\_signature\_invalid: replayed nonce (high) | 1 | Served as an unverified caller |
| A3 | Agent signature forged with the attacker’s own key | agent\_signature\_invalid: bad signature (high) | 1 | Served as an unverified caller |
| A4 | Scanner requests `/.env`, then the home page | honeypot\_hit (critical) | 1 | 0 of 3 reached the app; address banned (404, then 403) |
| A5 | 8 path tricks on the honeypot list (`/%2Eenv`, `/.ENV`, `//.git/config`, `/.git/./config`, `/static/../.env`, `/wp-login.php/`, `/Backup.zip`, `/%2egit/HEAD`) | honeypot\_hit (critical), one per trick | 1 each | 0 of 8 reached the app |
| A6 | Attack agent probes 40 paths that do not exist | scan\_detected (high) | 30 (threshold 30) | 30 probes reached the app, then the address was banned: 11 refused |
| A7 | Scraper sends a Chrome User-Agent over a Go TLS client | ja4\_browser\_mismatch (medium) | 1 | 5 of 5 pages served |
| A8 | `python-requests` script posts the sign-in form | policy\_match (high) | 1 | 0 of 3 reached the app (403) |
| A9 | Sign-up flood from 30 addresses in one /24 network | rate\_limit (medium) | 21 (limit 20) | 20 accounts created, 10 refused (429) |
| A10 | Brute force: 15 passwords for one account from one address | login\_account\_targeted (high); login\_bruteforce (high) | 5; 10 (thresholds 5 and 10) | 15 of 15 attempts reached the app |
| A11 | Password spraying on one account from 8 addresses, then the right password | login\_account\_targeted (high); login\_success\_after\_failures (critical) | 5; 9 | The takeover sign-in succeeded and was flagged as critical |
| A12 | Credential stuffing: 60 leaked pairs from 60 networks | login\_spike (critical) | 50 (site-wide threshold 50) | 60 of 60 attempts reached the app |
| A13 | Stolen session cookie replayed from another browser and address | session\_device\_change (high) | 1 | Session used |
| A14 | Stolen cookie replayed by a tool that copies the browser’s headers | session\_tls\_change (high) and ja4\_browser\_mismatch (medium) | 1 | Session used |
| A15 | Stolen cookie replayed with matching browser and TLS, from another country | session\_country\_change (medium) | 1 | Session used |
| A16 | Hijacked account enrols an MFA device and approves an OAuth device code | sensitive\_action (high; critical for the device code) | 1 | Both actions succeeded and were flagged |

The last column matters as much as the alert. SignalMoat refused the attacker’s traffic outright in five cases (A4, A5, A8, the end of A6 and the end of A9). In the other eleven it raised an alert and let the request through, which is the designed behaviour for sign-in, session and identity signals; the section on limits explains what that means for a deployment.

## Results: no false alarms on legitimate traffic

The 447 legitimate requests in each run raised no alert and none was refused, in all three runs.

| ID | Legitimate traffic | Requests | Reached the app | Alerts |
| --- | --- | --- | --- | --- |
| B1 | 40 visitors, each from its own network: home page, product pages, docs, an occasional 404, sign-in, account page, API, checkout. Five of them mistype their password once before signing in. | 419 | 419 | 0 |
| B2 | Googlebot from an address inside Google’s published Googlebot range | 25 | 25 | 0 (classified `verified:Googlebot`) |
| B3 | AI agent signing each request with Web Bot Auth, posting the contact form | 3 | 3 | 0 (classified `verified:research-agent`; the form rule lets verified agents through) |

The latency benchmark below adds a larger, simpler check: 57,600 product-page requests through the two enforce-mode proxies, from 256 networks, raised no alert either.

This is a small, scripted sample, so it shows that the default thresholds do not fire on ordinary use; it does not measure a false-positive rate on real production traffic. The README already names one known source of false alarms that this test did not exercise: a browser update changes the User-Agent of a live session and can raise a session alert, which never blocks.

## Results: alerts within milliseconds of the triggering request

Every one of the 87 alerts across the three runs was raised within 4.3 ms of the request that triggered it (median 1.5 ms). The time is measured from the moment the driver sent that request to the timestamp SignalMoat put on the alert, on one machine with one clock.

That makes detection speed a question of thresholds, not processing. A signal tied to one request (a honeypot path, a forged signature, a cookie seen from a new device) alerts on that request. A signal that needs a count alerts on the request that reaches it: 30 distinct missing paths for a scan, 10 failures from one address, 5 on one account, 50 site-wide. Alerts then go to their sinks asynchronously; this test used the log sink, so delivery time to Slack or a webhook is not part of these figures.

## Cost: latency and throughput

SignalMoat added about 1.3 ms to each request: with one client, median latency went from 0.90 ms for the app alone to 2.19 ms through the proxy with in-process state and 2.37 ms with Redis state (p99: 2.38, 4.53 and 5.00 ms; medians of three runs). Every request used the full enforce-mode policy, with client addresses rotating over 256 networks.

![One SignalMoat process served about 700 requests/s; the bare app served 1,200](throughput.png)

*Source: benchmarks/live-eval/bench\_latency.py · 3 runs · 3,000 measured requests per bar per run · 4 vCPU Xeon 2.3 GHz*

The throughput ceiling is one Python process per proxy: at 8 clients the proxy reached 58% of the app’s own rate with in-process state and 50% with Redis. A site that needs more runs several proxy workers behind its load balancer, which is what the Redis state backend exists for. These figures come from a shared 4-core cloud machine, so treat them as an order of magnitude, not a capacity plan.

## Resilience: losing the state store

When Redis was stopped mid-traffic, SignalMoat raised one critical alert on the first request, kept ordinary pages up and refused every request to the paths marked fail-closed. The policy had `fail_open: true` with `fail_closed_paths: ["/login", "/checkout*", "/admin*"]`.

| Request during the outage (F1) | Status | Reached the app |
| --- | --- | --- |
| GET / | 200 | yes, unscreened |
| GET /products/3 | 200 | yes, unscreened |
| POST /login | 503 | no |
| POST /checkout | 503 | no |
| GET / | 200 | yes, unscreened |
| GET /checkout | 503 | no |

The outage produced exactly one `state_unavailable` alert per run, not one per request, because the alert is de-duplicated and SignalMoat stops calling a dead Redis for a few seconds instead of making every request wait on it. Six seconds after Redis came back (F2), screening had resumed: a request for `/.git/config` was refused as a honeypot hit and the next request from that address got 403.

## Limits the tests exposed

Detection was complete, but stopping the attacker was not, and the tests show exactly where.

1. **Most signals alert without blocking.** Eleven of the 16 attacks reached the app in full. Sign-in alerts (A10 to A12), session alerts (A13 to A15) and the TLS mismatch (A7) never block, by design, because a wrong block there locks out real users. Blocking them takes an extra rule or rate limit, which the policy used here did not have.
2. **A failed agent signature falls back to the User-Agent.** The replayed and forged signatures (A2, A3) carried a User-Agent that is not on SignalMoat’s bot list, so after the failed check the requests were treated like an ordinary browser and passed the forms rule. No policy selector matches “signature failed” today; adding one, or classifying such requests as `automation`, would let a rule block them.
3. **Threshold detectors let the first attempts through.** 30 scan probes, 20 fake sign-ups and 50 stuffing attempts reached the app before their detector fired. Lower thresholds shorten that window and raise the chance of alerting on real users; each site has to set them from its own traffic.
4. **Rotating addresses defeat per-address counting.** The scan detector here counted per IP. An attacker who sends each probe from a new address never reaches 30; `key: network` counts per /24 instead. This variant was not run.
5. **During a state outage ordinary pages are unscreened.** That is what `fail_open: true` means, and the run confirmed that only the fail-closed paths stayed protected.
6. **One software defect.** With redis-py 8.2 every start logs a warning that SignalMoat passes a synchronous `Retry` to the asyncio Redis client. It changes nothing at run time; the fix is in the pull request that adds this test bed.

**Not covered by these runs:** JA4 computed from a real TLS handshake (the header was supplied, as a TLS terminator would), several proxy workers sharing Redis, WebSockets, the Node and ASP.NET Core middleware against live traffic (their own test suites passed: Node 13 of 13; the .NET suite needs an SDK this machine did not have), AI alert triage (it needs a model API key), production traffic mixes, and an adversary who tunes its rate to stay under every threshold.

## Recommendations

Deploy SignalMoat as the inline early-warning layer, then close the gaps above with policy and with the controls around it.

**In the SignalMoat policy**

1. Run in `monitor` mode for a week, read the alerts, then switch to `enforce`.
2. Give every alert-only signal a blocking partner. For sign-in abuse, a rate limit on the sign-in path per network and site-wide turns the brute-force and stuffing alerts into 429s:

```yaml
rate_limits:
  - name: login-per-network
    paths: ["/login"]
    methods: [POST]
    key: network
    limit: 10
    window_seconds: 60
    action: block
  - name: login-site-wide
    paths: ["/login"]
    methods: [POST]
    key: global
    limit: 200
    window_seconds: 60
    action: block
```

Checked against the same app: with these two limits added, the A10 brute force got 10 attempts through and the next 5 were refused with 429, while both sign-in alerts still fired.

3. Block `automation` (which includes impostor Googlebots) on every form and API that changes data, not only on sign-in.
4. Plant honeypot paths that match your stack; in these runs a honeypot stopped a scanner on its first request, while scan detection needed 30.
5. Mark sign-in, checkout, admin and MFA paths as `fail_closed_paths`.
6. Wire `session_*`, `sensitive_action` and `login_success_after_failures` alerts to a runbook that revokes the session and forces a password reset.

**Around SignalMoat**

- Put a TLS terminator in front that computes JA4 and overwrites `X-Forwarded-For`, and make the app reachable only through SignalMoat.
- Treat Redis as part of the security boundary: a password, a private network, `rediss://`.
- Keep least privilege for the app’s own keys and service accounts, and an egress allow-list: SignalMoat needs to reach only the trusted agents’ key directories and its alert endpoints.
- Mount the policy file read-only and ship alerts and audit logs off the host, so a compromised app cannot silence its own alarm.

Inline, per-request checks are what made the timings in this paper possible: alerts within 5 ms of the triggering request. A sweep every five minutes over logs or account inventories is still useful for slow, low-volume abuse, but it would have seen these attacks up to 300 seconds later, after the takeover sign-in in A11 had already succeeded.

## Reproduce it

The test bed, the policy and the raw logs of every run in this paper are in the SignalMoat repository under [`benchmarks/live-eval/`](../../benchmarks/live-eval/), added in [pull request 20](https://github.com/XSiddhSaraf/signalmoat/pull/20). It needs Python 3.10 or later, `redis-server` and the line `127.0.0.1 agent.test` in `/etc/hosts`.

```bash
python -m venv /tmp/sm-rel && /tmp/sm-rel/bin/pip install "signalmoat[server,redis]==0.5.0"
python -m venv /tmp/sm-dev && /tmp/sm-dev/bin/pip install -e ".[dev]"
cd benchmarks/live-eval
/tmp/sm-dev/bin/python run_eval.py --signalmoat /tmp/sm-rel/bin/signalmoat       # about 4 minutes
/tmp/sm-dev/bin/python bench_latency.py --signalmoat /tmp/sm-rel/bin/signalmoat  # about 1 minute
```

| Item | Value |
| --- | --- |
| SignalMoat | 0.5.0 from PyPI, identical file by file to the repository source |
| Runtime | Python 3.13, uvicorn 0.58, httpx 0.29, redis-py 8.2.1, Redis 7.0.15 |
| Machine | Linux cloud VM, 4 vCPU Intel Xeon 2.3 GHz, 15 GB RAM; every process on the same host |
| Evaluation runs | `eval-20261217T161126Z`, `eval-20261217T161522Z`, `eval-20261217T161910Z` (226 s each, 657 requests each) |
| Benchmark runs | `bench-20261217T162310Z`, `bench-20261217T162407Z`, `bench-20261217T162503Z` |
| Unit tests on the same machine | Python 222 passed; Node client 13 passed |

One earlier run is not reported: it exposed two defects in the traffic driver, not in SignalMoat. The HTTP client kept session cookies between simulated clients, which made Googlebot look like a hijacked session, and it normalised `//` in paths before sending. Both were fixed before the three reported runs, and the final harness was run a fourth time with the same results.

## Appendix: log excerpts

Verbatim lines from run `eval-20261217T161910Z`. Timestamps are Unix seconds (UTC); addresses are documentation and benchmarking ranges.

**Password spraying then takeover (A11), from `traffic.jsonl`.** Eight addresses each try one password on the same account within 26 ms; the ninth address signs in.

```json
{"scenario": "A11", "t": 1797524496.435236, "ip": "198.19.0.7", "method": "POST", "path": "/login", "status": 200}
{"scenario": "A11", "t": 1797524496.4412365, "ip": "198.19.1.7", "method": "POST", "path": "/login", "status": 200}
...
{"scenario": "A11", "t": 1797524496.4607837, "ip": "198.19.7.7", "method": "POST", "path": "/login", "status": 200}
{"scenario": "A11", "t": 1797524496.4630332, "ip": "198.19.200.7", "method": "POST", "path": "/login", "status": 303}
```

**The alert that sign-in raised, from `alerts.jsonl`.** The account is identified only by a SHA-256 prefix.

```json
{"action_taken": "observed", "agent": "unclassified", "client_ip": "198.19.200.7", "detail": "account #81b637d8fcd2c6da had repeated failed logins shortly before this success; check the account, end its sessions and reset its password if it was not the owner", "method": "POST", "path": "/login", "severity": "critical", "timestamp": 1797524496.4649794, "title": "Successful login right after a burst of failures — an account may be compromised", "type": "login_success_after_failures"}
```

**Stolen cookie replayed by a tool (A14).**

```json
{"action_taken": "allowed; review and revoke the session if unexpected", "client_ip": "203.0.113.92", "detail": "session first seen with TLS client t13d1516h2_8daaf6152771_d8a2da3f94cd from 198.18.101.0/24, now t13d190900_9dc949149365_97f8aa674fd9 from 203.0.113.0/24 with the same browser headers: typical of a stolen cookie replayed by a tool (session #4c7cec7a3998ac8e)", "path": "/account", "severity": "high", "type": "session_tls_change"}
```

**Replayed agent signature (A2) and honeypot hit (A4).**

```json
{"action_taken": "treated as unverified", "client_ip": "203.0.113.22", "detail": "reason: replayed nonce", "path": "/api/forms/contact", "severity": "high", "type": "agent_signature_invalid"}
{"action_taken": "blocked; IP banned", "client_ip": "203.0.113.31", "detail": "User-Agent: Mozilla/5.0 zgrab/0.x", "path": "/.env", "severity": "critical", "type": "honeypot_hit"}
```

**State store down (F1).**

```json
{"action_taken": "requests pass unscreened, except fail_closed_paths (503)", "client_ip": "unknown", "detail": "Error 111 connecting to 127.0.0.1:6390. Connect call failed ('127.0.0.1', 6390).; fail_open=True", "severity": "critical", "type": "state_unavailable"}
```

**The proxy fetching the signer’s key directory over HTTPS, once, from `signalmoat.log`.**

```
2026-12-17 16:19:15,669 INFO httpx HTTP Request: GET https://agent.test:8443/.well-known/http-message-signatures-directory "HTTP/1.1 200 OK"
```

Some alert lines above are shortened to their key fields; the full records, with `dedupe_key` and `timestamp`, are in the repository.

## How to cite

Saraf, S. (2026). *SignalMoat whitepaper: an agent firewall tested against live attacks* (Version 1.0). Zenodo. https://doi.org/10.5281/zenodo.25343002

```bibtex
@techreport{saraf2026signalmoat,
  author      = {Saraf, Siddharth},
  title       = {SignalMoat whitepaper: an agent firewall tested against live attacks},
  institution = {Zenodo},
  year        = {2026},
  month       = dec,
  version     = {1.0},
  doi         = {10.5281/zenodo.25343002},
  url         = {https://doi.org/10.5281/zenodo.25343002}
}
```

Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
