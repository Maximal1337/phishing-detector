"""The fault run: what a scan does while a dependency is down. scripts/contract.sh breaks the dependency (docker
compose pause/stop), runs one phase here with FAULT set, and repairs it; no test here touches docker.

    db_warm          not a fault: fills each worker's database pool before db_paused               (legacy)
    db_paused        Java: history unavailable: the cautious raise, nothing cached, /api/history 503 (Java)
                     Flask: a scan hangs (difference 15), pinned with a 15 s client timeout        (legacy)
    db_down          history unavailable, as above, with the database stopped                       (both apps)
    db_unroutable    the same with DB_HOST=10.0.0.5, an address nothing answers on                  (Java)
    cache_paused     a scan still answers with the same verdicts, and the history still flags a domain; under 5 s
                     on Java, timed on legacy                                                       (both apps)
    cache_stopped    the same                                                                       (both apps)
    detector_stopped 503 JSON for a scan, /healthz still 200                                        (Java)
    slow_input       a header the library reads for minutes is cut off with 503 at about 10 s; others keep answering (Java)
    graceful_stop    scans in flight while the API stops all complete                               (Java)

Every request carries its own X-Request-Id. A phase writes RESULTS_DIR/events-<FAULT>.json: the failure events its
requests must have left in the log (event, request id); scripts/contract.sh then checks them with
check_logs.py --events.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import threading
import time

import pytest

from conftest import AUTH, KIND, RESULTS, SAMPLES, TARGET, assert_security_headers, request, scan_file, scan_text
from helpers import make_email
from scenarios import LOOKALIKE, shop_mail

FAULT = os.environ.get("FAULT")
pytestmark = pytest.mark.skipif(not FAULT, reason="run by scripts/contract.sh with FAULT set")
JAVA_ONLY = pytest.mark.skipif(KIND != "java", reason="the detector is a separate service only behind the Java API")
RUN = hashlib.sha256(str(time.time_ns()).encode()).hexdigest()[:8]  # fresh request ids and domains on every run
EXPECTED_EVENTS: list[dict] = []
_ids = iter(range(10_000))


def only(name):
    return pytest.mark.skipif(FAULT != name, reason=f"{name} phase only")


def new_id() -> str:
    return f"{FAULT}-{RUN}-{next(_ids)}"


def expect(event: str, request_id: str | None = None, message: str | None = None) -> None:
    """A line the log must hold after this phase: the event, with this request id, or with this text in its message."""
    line = {"event": event, "request_id": request_id, "message": message}
    EXPECTED_EVENTS.append({key: value for key, value in line.items() if value})


@pytest.fixture(scope="module", autouse=True)
def expected_events_file():
    yield
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"events-{FAULT}.json").write_text(json.dumps(EXPECTED_EVENTS, indent=1), encoding="utf-8")


def _unique_urgent_mail() -> bytes:
    nonce = hashlib.sha256(f"{time.time_ns()}".encode()).hexdigest()[:12]
    return make_email(subject=f"Reply {nonce}", text=f"Please reply within 24 hours ({nonce}).\n")  # urgency only: 10


def flagged(body: dict) -> bool:
    return "history.domain_flagged" in [i["id"] for i in body["indicators"]]


@only("db_warm")
def test_each_worker_has_a_pooled_database_connection():
    # Flask's workers open their pools on first use. Only a pooled connection hangs on a paused database; a worker
    # with none gives up after its pool's 3 s wait. Thirty fresh connections reach both of the two workers.
    for _ in range(30):
        assert request("GET", "/api/history?limit=1").status == 200


@pytest.mark.skipif(KIND != "legacy", reason="the Flask app's hang (difference 15); the Java API answers")
@only("db_paused")
def test_database_paused_a_flask_scan_hangs():
    """A pooled connection waits for the paused database with no socket or statement timeout. A scan that lands on a
    worker whose pool lost its connection answers in about 3 s instead, so up to three scans are tried."""
    outcomes = []
    for _ in range(3):
        try:
            response = scan_file(_unique_urgent_mail(), headers={"X-Request-Id": new_id()}, timeout=15)
        except TimeoutError:
            outcomes.append("no answer within 15 s")
            break
        outcomes.append(f"{response.status} in {response.seconds:.1f} s")
    print(f"scans with the database paused: {outcomes}")
    assert outcomes[-1] == "no answer within 15 s"


@pytest.mark.skipif(FAULT not in ("db_paused", "db_down", "db_unroutable") or (FAULT == "db_paused" and KIND != "java"),
                    reason="database phases only (db_paused: Java only)")  # fmt: skip
def test_database_down_gives_the_cautious_verdict_and_caches_nothing():
    raw = _unique_urgent_mail()
    first_id = new_id()
    response = scan_file(raw, headers={"X-Request-Id": first_id})
    body = response.json()
    print(f"scan with the database {FAULT.split('_')[1]}: {response.status} in {response.seconds:.2f} s")
    assert response.status == 200
    assert (body["history_status"], body["raised_from"], body["verdict"], body["raise_reason"]) == (
        "unavailable", "likely_legitimate", "suspicious", "history unavailable")  # fmt: skip
    assert response.seconds < 10
    again_id = new_id()
    again = scan_file(raw, headers={"X-Request-Id": again_id}).json()
    assert again["cached"] is False and again["history_status"] == "unavailable"  # nothing from the outage was kept
    history_id = new_id()
    history = request("GET", "/api/history", headers={"X-Request-Id": history_id})
    assert (history.status, history.json()) == (503, {"error": "the scan history is unavailable"})
    assert_security_headers(history, request_id=history_id)
    body_only_id = new_id()
    body_only = scan_text("Hello team, the notes from today's meeting are below.",
                          headers={"X-Request-Id": body_only_id})  # fmt: skip
    assert body_only.status == 200 and body_only.json()["history_status"] == "skipped"
    for request_id in (first_id, again_id):
        expect("history_read_failed", request_id)
        expect("history_write_failed", request_id)
    expect("history_read_failed", history_id)
    expect("history_write_failed", body_only_id)


CACHE_PHASES = pytest.mark.skipif(FAULT not in ("cache_paused", "cache_stopped"), reason="cache phases only")


def scan_with_the_cache_down(raw: bytes, label: str) -> dict:
    request_id = new_id()
    response = scan_file(raw, headers={"X-Request-Id": request_id}, timeout=60)  # legacy's redis-py retries are slow
    print(f"{label} with the cache {FAULT.split('_')[1]}: {response.status} in {response.seconds:.2f} s")
    assert response.status == 200
    if KIND == "java":  # the API's bound (1 s Jedis timeouts, no retries); legacy's redis-py retries are only timed
        assert response.seconds < 5
    expect("cache_failed", request_id)
    return response.json()


@CACHE_PHASES
@pytest.mark.parametrize(("name", "verdict"), [("phishing_spoofed_bank.eml", "phishing"), ("legit_receipt.eml", "likely_legitimate"),
                                               ("phishing_lookalike_sender.eml", "phishing")])  # fmt: skip
def test_cache_down_gives_the_same_verdicts_quickly(name, verdict):
    body = scan_with_the_cache_down((SAMPLES / name).read_bytes(), name)
    assert body["verdict"] == verdict and body["history_status"] == "ok" and body["cached"] is False


@CACHE_PHASES
def test_cache_down_the_history_still_flags_a_domain():
    # With no reputation mark to read, the flag must come from the database.
    domain = f"{FAULT.replace('_', '-')}-{RUN}.{LOOKALIKE}"
    assert not flagged(scan_with_the_cache_down(shop_mail("legit", 0, domain), "shop legit 0"))
    assert scan_with_the_cache_down(shop_mail("flag", 0, domain), "shop flag 0")["verdict"] == "phishing"
    later = scan_with_the_cache_down(shop_mail("legit", 1, domain), "shop legit 1")
    assert flagged(later) and later["history_status"] == "ok"


@JAVA_ONLY
@only("detector_stopped")
def test_detector_stopped_gives_503_json_and_health_stays_up():
    request_id = new_id()
    response = scan_file((SAMPLES / "legit_receipt.eml").read_bytes(), headers={"X-Request-Id": request_id})
    assert (response.status, response.json()) == (503, {"error": "the analysis service is unavailable"})
    assert_security_headers(response, request_id=request_id)
    assert request("GET", "/healthz", auth=None).status == 200
    assert request("GET", "/api/history").status == 200
    expect("detector_unavailable", request_id)


def _slow_input() -> bytes:
    """README "Known limitations before production": Python's own email package reads a long Content-Type in time that
    grows with the square of its length. Not shorter than this: a header of 200 to 300 KB fills the detector's memory
    before the 10 s are over, so its worker dies without the WORKER TIMEOUT line this phase looks for."""
    return b"From: alice@example.com\nContent-Type: text/plain" + b"; a=b" * 180_000 + b"\n\nhi\n"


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
    request_id = new_id()
    slow = scan_file(_slow_input(), headers={"X-Request-Id": request_id})
    done.set()
    for w in workers:
        w.join()
    print(f"slow input: {slow.status} in {slow.seconds:.1f} s; {len(results)} parallel scans, statuses {sorted(set(results))}")
    assert slow.status == 503 and 9 <= slow.seconds <= 13
    assert results and set(results) == {200}
    expect("detector_unavailable", request_id)
    # The detector's gunicorn killed the stuck worker (its 10 s timeout), so no analysis is left running. The API's
    # own 11 s read timeout alone would leave a 503 too, but not this line.
    expect("gunicorn", message="WORKER TIMEOUT")


@JAVA_ONLY
@only("graceful_stop")
def test_scans_in_flight_while_the_api_stops_all_complete():
    """scripts/contract.sh stops the API (SIGTERM) a few seconds after this starts, then runs check_graceful.py on the
    API's and the detector's logs. Every request carries its own X-Request-Id, which the API forwards to the detector.
    A request that reached the API (its request line, or the detector's line for its analysis) was in flight: its
    client must have its answer. A request that failed and left no line in either log didn't reach the app (a
    connection the kernel had queued when the listener closed, or one refused outright), so it doesn't count."""
    deadline = time.time() + float(os.environ.get("LOAD_SECONDS", "15"))
    lock, completed, failed, refused = threading.Lock(), [], [], []
    raw = (SAMPLES / "legit_receipt.eml").read_bytes()

    def worker(n: int):
        from conftest import multipart

        sent = 0
        while time.time() < deadline:
            request_id = f"gs-{n}-{sent}"
            sent += 1
            body, content_type = multipart([("email", raw, "mail.eml")])
            connection = http.client.HTTPConnection(TARGET.hostname, TARGET.port or 80, timeout=30)
            try:
                connection.connect()
            except OSError:
                with lock:
                    refused.append(request_id)
                time.sleep(0.2)
                continue
            try:
                connection.request("POST", "/api/scan", body,
                                   {"Content-Type": content_type, "Authorization": AUTH, "X-Request-Id": request_id})  # fmt: skip
                status = connection.getresponse().status
                with lock:
                    (completed if status == 200 else failed).append((request_id, str(status)))
            except (OSError, http.client.HTTPException) as exc:
                with lock:
                    failed.append((request_id, type(exc).__name__))
            finally:
                connection.close()

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "graceful.json").write_text(json.dumps({"completed": [r for r, _ in completed], "failed": failed}), encoding="utf-8")
    print(f"graceful stop: {len(completed)} completed, {len(failed)} failed, {len(refused)} refused after the stop "
          f"(check_graceful.py compares the failed ones with the API's and the detector's logs)")  # fmt: skip
    assert completed and refused
