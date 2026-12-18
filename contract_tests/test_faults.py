"""The fault run: what a scan does while a dependency is down. scripts/contract.sh breaks the dependency (docker
compose pause/stop), runs one phase here with FAULT set, and repairs it; no test here touches docker.

    db_paused        history unavailable: the cautious raise, nothing cached, /api/history 503      (Java)
    db_down          the same with the database stopped                                             (both apps)
    cache_paused     a scan still answers with the same verdicts; under 5 s on Java, timed on legacy (both apps)
    cache_stopped    the same                                                                       (both apps)
    detector_stopped 503 JSON for a scan, /healthz still 200                                        (Java)
    slow_input       a quadratic-regex input is cut off with 503 at about 10 s; others keep answering (Java)
    graceful_stop    scans in flight while the API stops all complete                               (Java)
"""

from __future__ import annotations

import hashlib
import http.client
import os
import threading
import time

import pytest

from conftest import KIND, SAMPLES, TARGET, AUTH, request, scan_file, scan_text
from helpers import make_email

FAULT = os.environ.get("FAULT")
pytestmark = pytest.mark.skipif(not FAULT, reason="run by scripts/contract.sh with FAULT set")
JAVA_ONLY = pytest.mark.skipif(KIND != "java", reason="the detector is a separate service only behind the Java API")


def only(name):
    return pytest.mark.skipif(FAULT != name, reason=f"{name} phase only")


def _unique_urgent_mail() -> bytes:
    nonce = hashlib.sha256(f"{time.time_ns()}".encode()).hexdigest()[:12]
    return make_email(subject=f"Reply {nonce}", text=f"Please reply within 24 hours ({nonce}).\n")  # urgency only: 10


@pytest.mark.skipif(FAULT not in ("db_paused", "db_down"), reason="database phases only")
def test_database_down_gives_the_cautious_verdict_and_caches_nothing():
    raw = _unique_urgent_mail()
    response = scan_file(raw)
    body = response.json()
    print(f"scan with the database {FAULT.split('_')[1]}: {response.status} in {response.seconds:.2f} s")
    assert response.status == 200
    assert (body["history_status"], body["raised_from"], body["verdict"], body["raise_reason"]) == (
        "unavailable", "likely_legitimate", "suspicious", "history unavailable")  # fmt: skip
    assert response.seconds < 10
    again = scan_file(raw).json()
    assert again["cached"] is False and again["history_status"] == "unavailable"  # nothing from the outage was kept
    history = request("GET", "/api/history")
    assert (history.status, history.json()) == (503, {"error": "the scan history is unavailable"})
    body_only = scan_text("Hello team, the notes from today's meeting are below.")
    assert body_only.status == 200 and body_only.json()["history_status"] == "skipped"


@pytest.mark.skipif(FAULT not in ("cache_paused", "cache_stopped"), reason="cache phases only")
@pytest.mark.parametrize(("name", "verdict"), [("phishing_spoofed_bank.eml", "phishing"), ("legit_receipt.eml", "likely_legitimate"),
                                               ("phishing_lookalike_sender.eml", "phishing")])  # fmt: skip
def test_cache_down_gives_the_same_verdicts_quickly(name, verdict):
    response = scan_file((SAMPLES / name).read_bytes())
    print(f"{name} with the cache {FAULT.split('_')[1]}: {response.status} in {response.seconds:.2f} s")
    assert response.status == 200 and response.json()["verdict"] == verdict
    assert response.json()["history_status"] == "ok" and response.json()["cached"] is False
    if KIND == "java":  # the spec's bound (1 s Jedis timeouts, no retries); legacy's redis-py retries are only timed
        assert response.seconds < 5


@JAVA_ONLY
@only("detector_stopped")
def test_detector_stopped_gives_503_json_and_health_stays_up():
    response = scan_file((SAMPLES / "legit_receipt.eml").read_bytes())
    assert (response.status, response.json()) == (503, {"error": "the analysis service is unavailable"})
    assert request("GET", "/healthz", auth=None).status == 200
    assert request("GET", "/api/history").status == 200


def _quadratic_input() -> bytes:
    """README "Known issues": a long run of characters that the word-boundary patterns backtrack over."""
    return make_email(text="a" * 60_000 + "!\n")


@JAVA_ONLY
@only("slow_input")
def test_a_slow_input_is_cut_off_while_other_scans_keep_answering():
    results = []

    def normal():
        while not done.is_set():
            results.append(scan_file((SAMPLES / "legit_receipt.eml").read_bytes()).status)

    done = threading.Event()
    workers = [threading.Thread(target=normal) for _ in range(2)]
    for w in workers:
        w.start()
    slow = scan_file(_quadratic_input())
    done.set()
    for w in workers:
        w.join()
    print(f"slow input: {slow.status} in {slow.seconds:.1f} s; {len(results)} parallel scans, statuses {sorted(set(results))}")
    assert slow.status == 503 and 9 <= slow.seconds <= 13
    assert results and set(results) == {200}


@JAVA_ONLY
@only("graceful_stop")
def test_scans_in_flight_while_the_api_stops_all_complete():
    """scripts/contract.sh stops the API a few seconds after this starts. A request whose connection was refused never
    reached the API and doesn't count; one that was sent and then lost its connection is a failed in-flight request."""
    deadline = time.time() + float(os.environ.get("LOAD_SECONDS", "15"))
    lock, completed, failed, refused = threading.Lock(), [], [], []
    raw = (SAMPLES / "legit_receipt.eml").read_bytes()

    def worker():
        from conftest import multipart

        while time.time() < deadline:
            body, content_type = multipart([("email", raw, "mail.eml")])
            connection = http.client.HTTPConnection(TARGET.hostname, TARGET.port or 80, timeout=30)
            try:
                connection.connect()
            except OSError:
                with lock:
                    refused.append(1)
                time.sleep(0.2)
                continue
            try:
                connection.request("POST", "/api/scan", body, {"Content-Type": content_type, "Authorization": AUTH})
                status = connection.getresponse().status
                with lock:
                    (completed if status == 200 else failed).append(status)
            except (OSError, http.client.HTTPException) as exc:
                with lock:
                    failed.append(type(exc).__name__)
            finally:
                connection.close()

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(f"graceful stop: {len(completed)} completed, {len(failed)} failed in flight {sorted(set(map(str, failed)))}, "
          f"{len(refused)} refused after the stop")  # fmt: skip
    assert completed and refused and not failed
