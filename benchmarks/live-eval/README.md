# Live evaluation of SignalMoat

Real processes, real sockets, real logs: the test bed behind the SignalMoat
whitepaper (December 2026). It puts the released `signalmoat proxy` in front of a
small shop-like app, plays 21 traffic scenarios through it (3 legitimate, 16
attacks, 2 state-store outage checks) and records every request, every alert and
every request the app actually received.

## What runs

| Process | File | Role |
|---|---|---|
| `redis-server` (port 6390) | - | SignalMoat's shared state |
| uvicorn (port 9001) | `target_app.py` | the protected app: sign-in that answers failures with 200 and reports the outcome in `X-SignalMoat-Auth`, sign-up, contact form, checkout, MFA enrolment, OAuth device-code approval |
| uvicorn, HTTPS (port 8443) | `agent_keydir.py` | Web Bot Auth key directory for `https://agent.test:8443`, with a throwaway CA |
| `signalmoat proxy` (port 8080) | `policy.yaml` | the version under test, enforce mode, every 0.5.0 defence on |
| driver | `run_eval.py` | the 21 scenarios |

The driver plays the TLS terminator: it writes `X-Forwarded-For`, `cf-ja4` and
`cf-ipcountry` (with `trusted_proxy_hops: 1`), as Cloudflare or nginx would.
Agent signatures are made with the independent `http-message-signatures`
library. Honeypot evasion paths are sent byte for byte over a raw socket,
because HTTP clients normalise `//` and `/./`.

`lists/googlebot.json` is an excerpt (24 IPv4 prefixes, 66.249.64.0 to
66.249.66.255) of Google's published
[googlebot.json](https://developers.google.com/static/search/apis/ipranges/googlebot.json)
(creationTime 2026-12-16).

## Run it

Needs Python 3.10+, `redis-server` and a line `127.0.0.1 agent.test` in `/etc/hosts`.

```bash
python -m venv /tmp/sm-rel && /tmp/sm-rel/bin/pip install "signalmoat[server,redis]==0.5.0"   # version under test
python -m venv /tmp/sm-dev && /tmp/sm-dev/bin/pip install -e ".[dev]"                        # app, driver, signer

cd benchmarks/live-eval
/tmp/sm-dev/bin/python run_eval.py --signalmoat /tmp/sm-rel/bin/signalmoat        # about 4 minutes
/tmp/sm-dev/bin/python bench_latency.py --signalmoat /tmp/sm-rel/bin/signalmoat   # about 1 minute
```

Each run writes `results/eval-<time>/` or `results/bench-<time>/`:

| File | Content |
|---|---|
| `traffic.jsonl` | every request the driver sent: scenario, time, address, method, path, status, latency |
| `alerts.jsonl` | every alert SignalMoat raised, as JSON |
| `app_requests.jsonl` | every request the app received, with the agent label and client address SignalMoat added |
| `signalmoat.log` | the proxy's own log |
| `results.json` | per-scenario summary: alerts, statuses, requests that reached the app, requests until each alert |
| `bench.json` | latency percentiles and throughput per target and concurrency |

## Results in this folder

`results/` holds the runs reported in the whitepaper, made on 2026-12-17 with
SignalMoat 0.5.0 from PyPI on a 4-vCPU cloud VM (Python 3.13, Redis 7.0.15):

- `eval-20261217T161126Z`, `eval-20261217T161522Z`, `eval-20261217T161910Z`: three
  identical outcomes. 16 of 16 attacks and 2 of 2 outage checks raised their
  expected alert; 447 legitimate requests raised none and none was refused.
- `bench-*`: three latency runs (proxy access logs gzipped; the app's own request
  logs are left out for size). About 1.3 ms added per request with one client.
- `recommendation-check/`: the sign-in rate-limit snippet from the whitepaper,
  checked against the brute-force scenario (10 attempts pass, the next 5 get 429).
- `unit-tests-python.txt`, `unit-tests-node.txt`: the repository's test suites on
  the same machine.

An earlier run is not included: it had two defects in the driver (the HTTP
client kept session cookies between simulated clients, and normalised `//` in
paths) and was replaced by the runs above once both were fixed.
