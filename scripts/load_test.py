"""Load test of a running API: scans only, in concurrency steps.

    python scripts/load_test.py http://localhost:8000 --steps 5,10,20,30,50
    python scripts/load_test.py http://localhost:8000 --steps 40 --step-seconds 600

Every worker thread keeps one connection (HTTPS for an https:// URL, plain HTTP for http://) and posts the synthetic
samples to /api/scan. 80 % of the scans are unique (a random X-Load-Test header changes the email's SHA-256: a cache
miss and a new history row), 20 % repeat a sample unchanged (cache hits after the first one). The unavailable column
counts results with history_status "unavailable", busy the answers that ask to try again: 503 with Retry-After (many
workers refreshing their sign-in at once) and 429 (one person has at most 16 open scans on an instance, and all the
workers are one person). The worker waits and goes on. At most 50 threads; only for your own deployment.

Every worker signs in for itself as PHISHDET_NAME with PHISHDET_PASSWORD (from the environment, as smoke_test.py),
before the step's time starts, and signs out after it. Use a person kept for load tests: with more than 20 sessions
Cognito ends the ones that person used least recently, their own browsers' among them.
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
from smoke_test import SAMPLES, cookie_header, credentials, multipart, refuse_temporary_password, take_cookies  # noqa: E402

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


def sign_in(url, who: bytes, cookies: dict[str, str]) -> None:
    for _ in range(20):  # more than 5 a second is more than one instance signs in
        conn = connect(url)
        conn.request("POST", "/api/session", body=who, headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        answer = response.read()
        conn.close()
        if response.status == 200:
            refuse_temporary_password(answer)
            take_cookies(cookies, response.headers.get_all("Set-Cookie") or [])
            return
        wait = response.headers.get("Retry-After")
        if not wait:  # any other answer, such as a wrong password's, stays the same
            break
        time.sleep(float(wait))
    sys.exit(f"the sign-in answered {response.status}")


def sign_out(url, cookies: dict[str, str]) -> None:
    conn = connect(url)
    conn.request("DELETE", "/api/session", headers={"Cookie": cookie_header(cookies)})
    conn.getresponse().read()
    conn.close()


def worker(url, cookies: dict[str, str], samples: list[bytes], end: float, results: list, lock: threading.Lock) -> None:
    rng = random.Random()
    conn = connect(url)
    while time.time() < end:
        raw = rng.choice(samples)
        if rng.random() < UNIQUE_SHARE:
            raw = f"X-Load-Test: {uuid.uuid4().hex}\r\n".encode() + raw
        body, content_type = multipart("mail.eml", raw)
        started = time.perf_counter()
        try:
            conn.request("POST", "/api/scan", body=body, headers={"Cookie": cookie_header(cookies), "Content-Type": content_type})
            response = conn.getresponse()
            data = response.read()
            status = response.status
            take_cookies(cookies, response.headers.get_all("Set-Cookie") or [])
            if status == 429 or (status == 503 and response.headers.get("Retry-After")):
                status = "busy"
                time.sleep(float(response.headers.get("Retry-After") or 1))
            result = json.loads(data) if status == 200 else {}
            cached, unavailable = result.get("cached"), result.get("history_status") == "unavailable"
        except (OSError, http.client.HTTPException, ValueError) as exc:
            status, cached, unavailable = type(exc).__name__, None, False
            conn.close()
            conn = connect(url)
        with lock:
            results.append(((time.perf_counter() - started) * 1000, status, cached, unavailable))
    conn.close()


def run_step(url, who: bytes, samples: list[bytes], threads: int, seconds: int) -> dict:
    results: list = []
    lock = threading.Lock()
    browsers: list[dict[str, str]] = [{} for _ in range(threads)]
    for cookies in browsers:
        sign_in(url, who, cookies)
    started, end = time.time(), time.time() + seconds
    pool = [threading.Thread(target=worker, args=(url, cookies, samples, end, results, lock)) for cookies in browsers]
    for t in pool:
        t.start()
    for t in pool:
        t.join()
    duration = time.time() - started
    for cookies in browsers:
        sign_out(url, cookies)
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
        "errors": dict(Counter(str(r[1]) for r in results if r[1] not in (200, "busy"))),
        "busy": sum(r[1] == "busy" for r in results),
        "unavailable": sum(r[3] for r in results),
        "cached": (len(hits), percentile(hits, 0.50), percentile(hits, 0.95)),
        "uncached": (len(misses), percentile(misses, 0.50), percentile(misses, 0.95)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("url", help="the API, e.g. http://localhost:8000")
    parser.add_argument("--steps", default="5,10,20,30,50", help="comma-separated thread counts")
    parser.add_argument("--step-seconds", type=int, default=60)
    args = parser.parse_args(argv)
    steps = [int(s) for s in args.steps.split(",")]
    if max(steps) > MAX_THREADS:
        parser.error(f"at most {MAX_THREADS} threads")
    url = urlsplit(args.url)
    who = credentials()
    samples = [p.read_bytes() for p in sorted(SAMPLES.iterdir())]

    print("threads | start | requests | req/s | p50 ms | p95 ms | p99 ms | errors | busy | unavailable | cached n / p50 / p95 | uncached n / p50 / p95")
    for threads in steps:
        r = run_step(url, who, samples, threads, args.step_seconds)
        print(
            f"{r['threads']} | {r['start']} | {r['requests']} | {r['rps']:.1f} | {r['p50']:.0f} | {r['p95']:.0f} | {r['p99']:.0f} | "
            f"{r['errors'] or 0} | {r['busy']} | {r['unavailable']} | {r['cached'][0]} / {r['cached'][1]:.0f} / {r['cached'][2]:.0f} | "
            f"{r['uncached'][0]} / {r['uncached'][1]:.0f} / {r['uncached'][2]:.0f}",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
