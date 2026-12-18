"""Load test of the deployed stack through CloudFront: scans only, in concurrency steps.

    AWS_PROFILE=<profile> python scripts/load_test.py https://<distribution>.cloudfront.net --secret-id <name_prefix>/basic-auth --steps 5,10,20,30,50
    AWS_PROFILE=<profile> python scripts/load_test.py https://<distribution>.cloudfront.net --secret-id <name_prefix>/basic-auth --steps 40 --step-seconds 600

Every worker thread keeps one HTTPS connection and posts the synthetic samples to /api/scan.
80 % of the scans are unique (a random X-Load-Test header changes the email's SHA-256: a cache
miss and a new history row), 20 % repeat a sample unchanged (cache hits after the first one).
Reads the Basic-auth secret inside this process (smoke_test.basic_auth), or the environment with
--auth-env (smoke_test.env_auth), and never prints it. An http:// URL is load-tested over plain HTTP on its own port
(local stacks). The unavailable column counts results with history_status "unavailable".
At most 50 threads; only for your own deployment.
"""

from __future__ import annotations

import argparse
import http.client
import json
import random
import sys
import threading
import time
import uuid
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from smoke_test import SAMPLES, basic_auth, env_auth, multipart  # noqa: E402

MAX_THREADS = 50
UNIQUE_SHARE = 0.8


def percentile(values: list[float], q: float) -> float:
    if not values:
        return float("nan")
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(q * len(ordered)))]


def connect(url) -> http.client.HTTPConnection:
    if url.scheme == "http":
        return http.client.HTTPConnection(url.hostname, url.port or 80, timeout=30)
    return http.client.HTTPSConnection(url.hostname, url.port or 443, timeout=30)


def worker(url, auth: str, samples: list[bytes], end: float, results: list, lock: threading.Lock) -> None:
    rng = random.Random()
    conn = connect(url)
    while time.time() < end:
        raw = rng.choice(samples)
        if rng.random() < UNIQUE_SHARE:
            raw = f"X-Load-Test: {uuid.uuid4().hex}\r\n".encode() + raw
        body, content_type = multipart("mail.eml", raw)
        started = time.perf_counter()
        try:
            conn.request("POST", "/api/scan", body=body, headers={"Authorization": auth, "Content-Type": content_type})
            response = conn.getresponse()
            data = response.read()
            status = response.status
            result = json.loads(data) if status == 200 else {}
            cached, unavailable = result.get("cached"), result.get("history_status") == "unavailable"
        except (OSError, http.client.HTTPException, ValueError) as exc:
            status, cached, unavailable = type(exc).__name__, None, False
            conn.close()
            conn = connect(url)
        with lock:
            results.append(((time.perf_counter() - started) * 1000, status, cached, unavailable))
    conn.close()


def run_step(url, auth: str, samples: list[bytes], threads: int, seconds: int) -> dict:
    results: list = []
    lock = threading.Lock()
    started, end = time.time(), time.time() + seconds
    pool = [threading.Thread(target=worker, args=(url, auth, samples, end, results, lock)) for _ in range(threads)]
    for t in pool:
        t.start()
    for t in pool:
        t.join()
    duration = time.time() - started
    ok = [r for r in results if r[1] == 200]
    hits = [ms for ms, _, cached, _ in ok if cached]
    misses = [ms for ms, _, cached, _ in ok if cached is False]
    return {
        "threads": threads,
        "start": time.strftime("%H:%M:%SZ", time.gmtime(started)),
        "requests": len(results),
        "rps": len(results) / duration,
        "p50": percentile([r[0] for r in ok], 0.50),
        "p95": percentile([r[0] for r in ok], 0.95),
        "p99": percentile([r[0] for r in ok], 0.99),
        "errors": dict(Counter(str(r[1]) for r in results if r[1] != 200)),
        "unavailable": sum(r[3] for r in results),
        "cached": (len(hits), percentile(hits, 0.50), percentile(hits, 0.95)),
        "uncached": (len(misses), percentile(misses, 0.50), percentile(misses, 0.95)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("url", help="https://<distribution>.cloudfront.net")
    parser.add_argument("--steps", default="5,10,20,30,50", help="comma-separated thread counts")
    parser.add_argument("--step-seconds", type=int, default=60)
    parser.add_argument("--secret-id", help="Secrets Manager name of the Basic-auth secret (foundation output auth_secret_name)")
    parser.add_argument("--auth-env", action="store_true", help="read BASIC_AUTH_USER and BASIC_AUTH_PASSWORD from the environment")
    parser.add_argument("--region", default="eu-north-1")
    args = parser.parse_args(argv)
    steps = [int(s) for s in args.steps.split(",")]
    if max(steps) > MAX_THREADS:
        parser.error(f"at most {MAX_THREADS} threads")
    if not args.auth_env and not args.secret_id:
        parser.error("give --secret-id or --auth-env")
    url = urlsplit(args.url)
    auth, _ = env_auth() if args.auth_env else basic_auth(args.secret_id, args.region)
    samples = [p.read_bytes() for p in sorted(SAMPLES.iterdir())]

    print("threads | start | requests | req/s | p50 ms | p95 ms | p99 ms | errors | unavailable | cached n / p50 / p95 | uncached n / p50 / p95")
    for threads in steps:
        r = run_step(url, auth, samples, threads, args.step_seconds)
        print(
            f"{r['threads']} | {r['start']} | {r['requests']} | {r['rps']:.1f} | {r['p50']:.0f} | {r['p95']:.0f} | {r['p99']:.0f} | "
            f"{r['errors'] or 0} | {r['unavailable']} | {r['cached'][0]} / {r['cached'][1]:.0f} / {r['cached'][2]:.0f} | "
            f"{r['uncached'][0]} / {r['uncached'][1]:.0f} / {r['uncached'][2]:.0f}",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
