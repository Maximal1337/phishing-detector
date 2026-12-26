"""The fault run: what a scan does while a dependency is down. scripts/contract.sh breaks the dependency (docker
compose pause/stop), runs one phase here with FAULT set, and repairs it; no test here touches docker.

    db_paused        history unavailable: the cautious raise, nothing cached, /api/history 503; signing in still works,
                     and the load balancer keeps the instance (/readyz 200)
    db_down          the same with the database stopped
    db_unroutable    the same with DB_HOST=10.0.0.5, an address nothing answers on
    db_repaired      the cookies of the outage read the history
    idp_before       Cognito still answers: signs two browsers in for the next phase
    idp_paused       who is signed in works on until the token is stale; the rest is a quick 503, or 429 for a sign-in
                     without a place, and no cookie is lost
    idp_repaired     the same cookies work again
    idp_unroutable   an instance that never had Cognito's keys, both addresses 10.0.0.5: 503, never signed out
    idp_and_db_paused both at once: a scan with the cautious verdict
    sign_in_flood    20 clients guess passwords: nobody who is signed in notices
    cache_paused     a scan still answers with the same verdicts within 5 s, and the history still flags a domain
    cache_stopped    the same
    detector_stopped 503 JSON for a scan, /healthz still 200
    slow_input       a header the library reads for minutes is cut off with 503 at about 10 s; others keep answering
    graceful_stop    scans in flight while the API stops all complete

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
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import pytest

from conftest import (ACCESS, CLEARED, OLGA, RESULTS, SAMPLES, TARGET, Browser, assert_security_headers, never_logged,
                      password_of, post_json, request, scan_file, scan_text, sign_in)  # fmt: skip
from helpers import make_email
from scenarios import LOOKALIKE, shop_mail

FAULT = os.environ.get("FAULT")
pytestmark = pytest.mark.skipif(not FAULT, reason="run by scripts/contract.sh with FAULT set")
RUN = hashlib.sha256(str(time.time_ns()).encode()).hexdigest()[:8]  # fresh request ids and domains on every run
EXPECTED_EVENTS: list[dict] = []
_ids = iter(range(10_000))


STALE = 31  # seconds after a sign-in at which its access token must be refreshed (ACCESS_TOKEN_MAX_AGE, compose.test.yml)
UNAVAILABLE = {"error": "the sign-in service is unavailable, try again in a minute"}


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


def keep(name: str, *browsers: Browser) -> None:
    """For the next phase, with the time: how old the tokens are decides what it may expect."""
    kept = {"at": time.time(), "cookies": [browser.cookies for browser in browsers]}
    (RESULTS / f"browsers-{name}.json").write_text(json.dumps(kept), encoding="utf-8")


def kept(name: str) -> list[Browser]:
    return [Browser(cookies) for cookies in _kept(name)["cookies"]]


def _kept(name: str) -> dict:
    return json.loads((RESULTS / f"browsers-{name}.json").read_text(encoding="utf-8"))


def flagged(body: dict) -> bool:
    return "history.domain_flagged" in [i["id"] for i in body["indicators"]]


@pytest.mark.skipif(FAULT not in ("db_paused", "db_down", "db_unroutable"), reason="database phases only")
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
    assert request("GET", "/readyz", browser=None).status == 200  # no other instance would have the database either
    for request_id in (first_id, again_id):
        expect("history_read_failed", request_id)
        expect("history_write_failed", request_id)
    expect("history_read_failed", history_id)
    expect("history_write_failed", body_only_id)


@pytest.mark.skipif(FAULT not in ("db_paused", "db_down", "db_unroutable"), reason="database phases only")
def test_signing_in_and_staying_signed_in_need_no_database():
    browser = sign_in(OLGA)
    time.sleep(STALE)
    refreshed = request("GET", "/api/session", browser=browser)
    assert refreshed.status == 200 and [text.partition("=")[0] for text in refreshed.set_cookies] == [ACCESS]
    assert request("GET", "/api/users", browser=browser).status == 200
    keep("db", browser)


@only("db_repaired")
def test_the_cookies_of_the_outage_read_the_history():
    assert request("GET", "/api/history", browser=kept("db")[0]).status == 200


CACHE_PHASES = pytest.mark.skipif(FAULT not in ("cache_paused", "cache_stopped"), reason="cache phases only")


def scan_with_the_cache_down(raw: bytes, label: str) -> dict:
    request_id = new_id()
    response = scan_file(raw, headers={"X-Request-Id": request_id}, timeout=60)
    print(f"{label} with the cache {FAULT.split('_')[1]}: {response.status} in {response.seconds:.2f} s")
    assert response.status == 200
    assert response.seconds < 5  # the API's bound: 1 s Jedis timeouts, no retries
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


@only("detector_stopped")
def test_detector_stopped_gives_503_json_and_health_stays_up():
    request_id = new_id()
    response = scan_file((SAMPLES / "legit_receipt.eml").read_bytes(), headers={"X-Request-Id": request_id})
    assert (response.status, response.json()) == (503, {"error": "the analysis service is unavailable"})
    assert_security_headers(response, request_id=request_id)
    assert request("GET", "/healthz", browser=None).status == 200
    assert request("GET", "/api/history").status == 200
    expect("detector_unavailable", request_id)


def _slow_input() -> bytes:
    """README "Known limitations before production": Python's own email package reads a long Content-Type in time that
    grows with the square of its length. Not shorter than this: a header of 200 to 300 KB fills the detector's memory
    before the 10 s are over, so its worker dies without the WORKER TIMEOUT line this phase looks for."""
    return b"From: alice@example.com\nContent-Type: text/plain" + b"; a=b" * 180_000 + b"\n\nhi\n"


# --- Cognito down, and a flood of sign-ins -------------------------------------------------------------------------------


class Health:
    """/healthz every 0.2 s while the block runs: each answer must come within a second."""

    def __enter__(self):
        self.done, self.slowest, self.count = threading.Event(), 0.0, 0
        self.thread = threading.Thread(target=self._ask)
        self.thread.start()
        return self

    def _ask(self):
        while True:  # at least once, however short the block is
            response = request("GET", "/healthz", browser=None)
            self.count += 1
            self.slowest = max(self.slowest, response.seconds if response.status == 200 else 999)
            if self.done.wait(0.2):
                break

    def __exit__(self, *failure):
        self.done.set()
        self.thread.join()
        print(f"/healthz {self.count} times, the slowest in {self.slowest:.2f} s")
        if failure == (None, None, None):
            assert self.count and self.slowest < 1


def try_to_sign_in(password: str, **options):
    return post_json("/api/session", {"name": OLGA, "password": password}, None, **options)


def together(count: int, call) -> list:
    with ThreadPoolExecutor(count) as pool:
        return [answer.result() for answer in [pool.submit(call, n) for n in range(count)]]


def assert_sign_in_is_unavailable():
    request_id = new_id()
    response = try_to_sign_in(password_of(OLGA), headers={"X-Request-Id": request_id})
    print(f"sign-in: {response.status} in {response.seconds:.2f} s")
    assert (response.status, response.json(), response.set_cookies) == (503, UNAVAILABLE, [])
    assert response.seconds < 3
    return request_id


@only("idp_before")
def test_two_browsers_sign_in():
    keep("idp", sign_in(OLGA), sign_in(OLGA))


@only("idp_paused")
def test_cognito_down_leaves_who_is_signed_in_alone():
    signed_in_at = _kept("idp")["at"]
    browser, leaving = kept("idp")
    cookies = dict(browser.cookies)
    mail = (SAMPLES / "legit_receipt.eml").read_bytes()
    answers = [scan_file(mail, browser=browser).status, request("GET", "/api/history", browser=browser).status]
    calls = [("GET", "/api/users", None), ("POST", "/api/users", {"login": f"never-{RUN}", "role": "employee"})]
    for method, path, body in calls:
        request_id = new_id()
        people = post_json(path, body, browser, method, {"X-Request-Id": request_id})
        assert (people.status, people.json(), browser.cookies) == (503, UNAVAILABLE, cookies) and people.seconds < 3
        expect("idp_unavailable", request_id)
    assert time.time() - signed_in_at < STALE - 1, "the tokens were stale already: this proves nothing"
    assert answers == [200, 200]

    expect("idp_unavailable", assert_sign_in_is_unavailable())
    request_id = new_id()
    left = request("DELETE", "/api/session", browser=leaving, headers={"X-Request-Id": request_id})
    assert left.status == 503 and left.set_cookies == CLEARED and left.header("Retry-After") is None
    assert left.json()["error"].startswith("this browser is signed out, but") and left.seconds < 3
    expect("idp_unavailable", request_id)

    with Health():
        guesses = together(20, lambda n: try_to_sign_in(f"a wrong password {n}", patient=False))
        assert {response.status for response in guesses} == {429, 503}  # two reach for Cognito, the others find no place
        time.sleep(max(0, signed_in_at + STALE + 4 - time.time()))
        stale = together(20, lambda n: request("GET", "/api/version", browser=browser.copy(), patient=False))
    assert {(response.status, len(response.set_cookies)) for response in stale} == {(503, 0)}
    request_id = new_id()
    alone = request("GET", "/api/version", browser=browser, headers={"X-Request-Id": request_id})
    assert (alone.status, alone.json(), browser.cookies) == (503, UNAVAILABLE, cookies)
    expect("idp_unavailable", request_id)


@only("idp_repaired")
def test_the_cookies_of_the_outage_work_again():
    assert request("GET", "/api/session", browser=kept("idp")[0]).status == 200
    sign_in(OLGA)


@only("idp_unroutable")
def test_an_instance_without_the_keys_signs_nobody_out():
    browser = kept("idp")[0]
    cookies = dict(browser.cookies)
    with Health():
        for _ in range(4):  # the third one within 30 s makes no fetch at all
            request_id = new_id()
            response = request("GET", "/api/version", browser=browser, headers={"X-Request-Id": request_id})
            assert (response.status, response.json(), browser.cookies) == (503, UNAVAILABLE, cookies)
            assert_security_headers(response, request_id=request_id)
        request_id = assert_sign_in_is_unavailable()
    expect("jwks_unavailable")
    expect("idp_unavailable", request_id)


@only("idp_and_db_paused")
def test_cognito_and_the_database_down():
    browser = kept("idp")[0]
    scan = scan_file(_unique_urgent_mail(), browser=browser)
    assert time.time() - _kept("idp")["at"] < STALE - 1, "the token was stale already: this proves nothing"
    assert scan.status == 200
    assert (scan.json()["history_status"], scan.json()["verdict"]) == ("unavailable", "suspicious")
    assert request("GET", "/api/history", browser=browser).json() == {"error": "the scan history is unavailable"}
    expect("idp_unavailable", assert_sign_in_is_unavailable())


@only("sign_in_flood")
def test_a_flood_of_sign_ins_stops_nobody_who_is_signed_in():
    browser, end = sign_in(OLGA), time.time() + 40  # through at least one refresh of the scanning person's token
    mail, scans, refreshes = (SAMPLES / "legit_receipt.eml").read_bytes(), [], 0
    never_logged(f"nobody-{RUN}")

    def guess(n: int) -> Counter:
        statuses = Counter()
        while time.time() < end:
            name = f"nobody-{RUN}-{n}@acme"  # nobody's: the real Cognito would lock a real one
            statuses[post_json("/api/session", {"name": name, "password": f"guess {n}"}, None, patient=False).status] += 1
            # At most 400 a second. Each takes a client port for a minute, and a fast machine ran out of its 28,000.
            time.sleep(0.05)
        return statuses

    with Health(), ThreadPoolExecutor(20) as pool:
        guesses = [pool.submit(guess, n) for n in range(20)]
        while time.time() < end:
            response = scan_file(mail, browser=browser, patient=False)
            scans.append(response.status)
            refreshes += bool(response.set_cookies)
            time.sleep(1)
    guessed = sum((g.result() for g in guesses), Counter())
    print(f"{sum(guessed.values())} guesses {dict(guessed)}; {len(scans)} scans {dict(Counter(scans))}, {refreshes} refreshes")
    assert set(scans) == {200} and refreshes and set(guessed) == {401, 429}


@only("slow_input")
def test_a_slow_input_is_cut_off_while_other_scans_keep_answering():
    results = []

    def normal():
        while not done.is_set():
            results.append(scan_file((SAMPLES / "legit_receipt.eml").read_bytes()).status)

    done = threading.Event()
    request_id = new_id()
    with ThreadPoolExecutor(2) as pool:
        try:
            workers = [pool.submit(normal) for _ in range(2)]
            slow = scan_file(_slow_input(), headers={"X-Request-Id": request_id})
        finally:
            done.set()
        for worker in workers:
            worker.result()
    print(f"slow input: {slow.status} in {slow.seconds:.1f} s; {len(results)} parallel scans, statuses {sorted(set(results))}")
    assert slow.status == 503 and 9 <= slow.seconds <= 13
    assert results and set(results) == {200}
    expect("detector_unavailable", request_id)
    # The detector's gunicorn killed the stuck worker (its 10 s timeout), so no analysis is left running. The API's
    # own 11 s read timeout alone would leave a 503 too, but not this line.
    expect("gunicorn", message="WORKER TIMEOUT")


@only("graceful_stop")
def test_scans_in_flight_while_the_api_stops_all_complete():
    """scripts/contract.sh stops the API (SIGTERM) 2 s after the first scan is answered (it waits for the line this test
    prints, so a runner that starts slowly still sends before the stop), then runs check_graceful.py on the API's and
    the detector's logs. Every request carries its own X-Request-Id, which the API forwards to the detector.
    A request that reached the API (its request line, or the detector's line for its analysis) was in flight: its
    client must have its answer. A request that failed and left no line in either log didn't reach the app (a
    connection the kernel had queued when the listener closed, or one refused outright), so it doesn't count."""
    lock, completed, failed, refused = threading.Lock(), [], [], []
    raw = (SAMPLES / "legit_receipt.eml").read_bytes()
    cookie = sign_in(OLGA).header()
    # While the token stays fresh; once a scan has been answered, only until connections have been refused for 2 s without
    # a break: the API is gone. A refusal before the first answer, or a single one, ends nothing.
    end, refused_since = time.time() + STALE - 5, None

    def worker(n: int):
        nonlocal refused_since
        from conftest import multipart

        sent = 0
        while time.time() < end and not (completed and time.time() - (refused_since or time.time()) > 2):
            request_id = f"gs-{n}-{sent}"
            sent += 1
            body, content_type = multipart([("email", raw, "mail.eml")])
            # 2 s to connect: once the API's container is gone, nothing refuses a connection any more, it just hangs.
            connection = http.client.HTTPConnection(TARGET.hostname, TARGET.port or 80, timeout=2)
            try:
                connection.connect()
            except OSError as exc:
                with lock:
                    refused.append((request_id, type(exc).__name__))
                    refused_since = refused_since or time.time()
                time.sleep(0.2)
                continue
            refused_since = None
            connection.sock.settimeout(30)
            try:
                connection.request("POST", "/api/scan", body,
                                   {"Content-Type": content_type, "Cookie": cookie, "X-Request-Id": request_id})  # fmt: skip
                answer = connection.getresponse()
                status, why = answer.status, _status_and_error(answer)
                with lock:
                    (completed if status == 200 else failed).append((request_id, why))
                    if status == 200 and len(completed) == 1:
                        print("\ngraceful stop: the first scan is answered", flush=True)
            except (OSError, http.client.HTTPException) as exc:
                with lock:
                    failed.append((request_id, type(exc).__name__))
            finally:
                connection.close()

    # Propagate unexpected client exceptions to pytest, even if other clients succeeded.
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(worker, range(8)))
    (RESULTS / "graceful.json").write_text(json.dumps({"completed": [r for r, _ in completed], "failed": failed}), encoding="utf-8")
    counts = f"{len(completed)} completed, {len(failed)} failed {_reasons(failed)}, {len(refused)} refused {_reasons(refused)}"
    print(f"graceful stop: {counts} (check_graceful.py compares the failed ones with the API's and the detector's logs)")
    stopped = refused_since is not None  # nothing has connected since: the clients were still scanning when the API stopped
    problem = "no scan was answered" if not completed else "the API was not stopped in time" if not stopped else None
    if problem:  # conftest.py shows where a test failed, never its message
        print(f"\n::error title=graceful stop::{problem}: {counts}")
    assert problem is None, f"{problem}: {counts}"


def _status_and_error(answer: http.client.HTTPResponse) -> str:
    """An answer in a few words: "200", or the status and the API's own error text. Nothing else of the body."""
    body = answer.read()
    try:
        return str(answer.status) if answer.status == 200 else f"{answer.status} {json.loads(body)['error']}"
    except (ValueError, KeyError, TypeError):  # not one of the API's own answers
        return str(answer.status)


def _reasons(requests: list[tuple[str, str]]) -> dict[str, int]:
    return dict(Counter(why for _, why in requests))
