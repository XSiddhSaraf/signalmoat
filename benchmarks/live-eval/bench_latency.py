"""Latency and throughput cost of putting SignalMoat in front of an app.

Measures the same ordinary request (a product page, Chrome headers, client
addresses rotating over 256 networks) sent

  * directly to the app,
  * through `signalmoat proxy` with in-process state,
  * through `signalmoat proxy` with Redis shared state,

at several concurrency levels. The load generator runs in its own process.
Every proxy uses the full evaluation policy (enforce mode, all defences on).

Usage:
  python bench_latency.py --signalmoat /path/to/bin/signalmoat [--requests 3000] [--out results]
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
APP_PORT, MEM_PORT, REDIS_PROXY_PORT, REDIS_PORT = 9101, 8181, 8182, 6391
CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
)
CHROME_JA4 = "t13d1516h2_8daaf6152771_d8a2da3f94cd"


async def _load(url: str, total: int, concurrency: int, warmup: int) -> dict:
    import httpx

    limits = httpx.Limits(max_connections=concurrency, max_keepalive_connections=concurrency)
    async with httpx.AsyncClient(base_url=url, trust_env=False, limits=limits, timeout=30) as client:
        counter = 0
        lat: list[float] = []
        errors = 0

        async def one(i: int, record: bool) -> None:
            nonlocal errors
            headers = {
                "User-Agent": CHROME_UA,
                "Accept-Language": "en-IN,en;q=0.9",
                "X-Forwarded-For": f"198.18.{i % 256}.{(i // 256) % 250 + 1}",
                "cf-ja4": CHROME_JA4,
                "cf-ipcountry": "IN",
            }
            t0 = time.perf_counter()
            r = await client.get(f"/products/{i % 20}", headers=headers)
            dt = time.perf_counter() - t0
            if r.status_code != 200:
                errors += 1
            if record:
                lat.append(dt * 1000)

        async def worker(n: int, record: bool) -> None:
            nonlocal counter
            while True:
                if counter >= n:
                    return
                i = counter
                counter += 1
                await one(i, record)

        await asyncio.gather(*(worker(warmup, False) for _ in range(concurrency)))
        counter = 0
        t0 = time.perf_counter()
        await asyncio.gather(*(worker(total, True) for _ in range(concurrency)))
        elapsed = time.perf_counter() - t0
    lat.sort()

    def pct(p: float) -> float:
        return round(lat[min(len(lat) - 1, int(p / 100 * len(lat)))], 3)

    return {
        "requests": len(lat),
        "concurrency": concurrency,
        "errors": errors,
        "seconds": round(elapsed, 3),
        "rps": round(len(lat) / elapsed, 1),
        "mean_ms": round(statistics.fmean(lat), 3),
        "p50_ms": pct(50),
        "p90_ms": pct(90),
        "p99_ms": pct(99),
        "max_ms": round(lat[-1], 3),
    }


def wait_port(port: int) -> None:
    import socket

    deadline = time.time() + 15
    while time.time() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--signalmoat")
    ap.add_argument("--requests", type=int, default=3000)
    ap.add_argument("--concurrency", default="1,8,32")
    ap.add_argument("--out", default=str(HERE / "results"))
    ap.add_argument("--load", help=argparse.SUPPRESS)  # internal: run the load generator only
    args = ap.parse_args()

    if args.load:
        url, total, conc = args.load.split(",")
        print(json.dumps(asyncio.run(_load(url, int(total), int(conc), warmup=200))))
        return 0

    run_id = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    outdir = Path(args.out) / f"bench-{run_id}"
    outdir.mkdir(parents=True)
    policy = yaml.safe_load((HERE / "policy.yaml").read_text())
    policy["network_files"] = {"google": str(HERE / "lists/googlebot.json")}
    policy["alerts"]["sinks"] = [{"type": "log", "min_severity": "low"}]
    mem = dict(policy, state={"backend": "memory"})
    (outdir / "policy-memory.yaml").write_text(yaml.safe_dump(mem))
    (outdir / "policy-redis.yaml").write_text(yaml.safe_dump(policy))

    env = dict(
        os.environ,
        APP_LOG=str(outdir / "app_requests.jsonl"),
        SIGNALMOAT_REDIS_URL=f"redis://127.0.0.1:{REDIS_PORT}/0",
        NO_PROXY="127.0.0.1,localhost",
    )
    procs: list[subprocess.Popen] = []

    def start(cmd: list[str], log: str) -> None:
        out = open(outdir / log, "wb")  # noqa: SIM115 -- closed when the process exits
        procs.append(subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, env=env, cwd=HERE))  # noqa: S603

    results = []
    try:
        start(
            [
                shutil.which("redis-server") or "redis-server",
                "--port",
                str(REDIS_PORT),
                "--save",
                "",
                "--appendonly",
                "no",
            ],
            "redis.log",
        )
        start(
            [sys.executable, "-m", "uvicorn", "target_app:app", "--port", str(APP_PORT), "--log-level", "warning"],
            "app.log",
        )
        for port, pol, log in (
            (MEM_PORT, "policy-memory.yaml", "proxy-memory.log"),
            (REDIS_PROXY_PORT, "policy-redis.yaml", "proxy-redis.log"),
        ):
            start(
                [
                    args.signalmoat,
                    "proxy",
                    "--config",
                    str(outdir / pol),
                    "--port",
                    str(port),
                    "--upstream",
                    f"http://127.0.0.1:{APP_PORT}",
                ],
                log,
            )
        for p in (REDIS_PORT, APP_PORT, MEM_PORT, REDIS_PROXY_PORT):
            wait_port(p)
        targets = [
            ("direct to app", APP_PORT),
            ("SignalMoat proxy, memory state", MEM_PORT),
            ("SignalMoat proxy, Redis state", REDIS_PROXY_PORT),
        ]
        for conc in [int(c) for c in args.concurrency.split(",")]:
            for name, port in targets:
                out = subprocess.run(  # noqa: S603
                    [sys.executable, __file__, "--load", f"http://127.0.0.1:{port},{args.requests},{conc}"],
                    capture_output=True,
                    text=True,
                    check=True,
                    env=env,
                    cwd=HERE,
                )
                row = {"target": name, **json.loads(out.stdout)}
                results.append(row)
                print(json.dumps(row), flush=True)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
    version = subprocess.run([args.signalmoat, "--version"], capture_output=True, text=True).stdout.strip()  # noqa: S603
    (outdir / "bench.json").write_text(
        json.dumps(
            {
                "run": {
                    "id": run_id,
                    "signalmoat_version": version,
                    "python": platform.python_version(),
                    "platform": platform.platform(),
                    "cpu_count": os.cpu_count(),
                    "note": "app, proxies, Redis and load generator share one machine",
                },
                "results": results,
            },
            indent=2,
        )
    )
    print(f"results: {outdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
