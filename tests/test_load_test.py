"""scripts/load_test.py against a small server that stands still: its times must show it, and it must not blame itself."""

from __future__ import annotations

import random
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import load_test  # noqa: E402

from phishing_detector.parser import parse  # noqa: E402

PEOPLE = [{"first": {"access": "a"}, "now": {"access": "b"}}] * 3


@pytest.fixture
def server():
    """Answers everything with an empty 200, but not between the seconds `still` after the first request."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        still, started = (0.0, 0.0), None

        def do_GET(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            Handler.started = Handler.started or time.monotonic()
            passed = time.monotonic() - Handler.started
            if self.still[0] <= passed < self.still[1]:
                time.sleep(self.still[1] - passed)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        do_POST = do_GET

        def log_message(self, *args):
            pass

    class Quiet(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass  # a client that gave up

    running = Quiet(("127.0.0.1", 0), Handler)
    threading.Thread(target=running.serve_forever, daemon=True).start()
    running.handler, running.url = Handler, urlsplit(f"http://127.0.0.1:{running.server_port}")
    yield running
    running.shutdown()


def scans_between(begin: float, end: float, rate: float, seconds: float) -> int:
    samples = len(list(load_test.SAMPLES.iterdir()))
    plan = load_test.plan(rate, seconds, "1", samples, len(PEOPLE), load_test.RENEW)
    return sum(kind == "scan" and begin <= at < end for at, kind, *_ in plan)


@pytest.mark.parametrize("threads", [10, 200])
def test_a_server_that_stands_still_for_two_seconds_makes_all_scans_of_that_time_slow(server, monkeypatch, threads):
    monkeypatch.setattr(load_test, "THREADS", threads)
    server.handler.still = (1.0, 3.0)
    result = load_test.step(server.url, PEOPLE, 40, 4, 0, "1", load_test.RENEW)
    slow = round((1 - result["scans_in_1s"]) * result["scan"]["n"])
    # Whoever was to be served in its first second waited longer than 1 s, also when no thread was free to send the request.
    # A generator that counts from the sending would see one slow scan for each of its threads.
    planned = scans_between(1, 2, 40, 4)
    assert planned > 15 and slow >= planned - 6
    assert not result["passed"] and not result["failures"]


def test_without_a_free_thread_the_step_fails_and_the_generator_is_still_on_time(server, monkeypatch):
    monkeypatch.setattr(load_test, "GIVE_UP", 1)
    monkeypatch.setattr(load_test, "THREADS", 10)  # all of them wait: 10 answers a second at most, and 40 are planned
    server.handler.still = (0.0, 60.0)
    begin = time.monotonic()
    result = load_test.step(server.url, PEOPLE, 40, 3, 0, "1", load_test.RENEW)
    assert not result["passed"] and result["failed"] == 1 and result["scans_in_1s"] == 0
    assert result["sent_in_50ms"] > 0.8  # not on_time's 0.99: CI's machine may be busy
    assert time.monotonic() - begin < 10  # what nobody waits for any more isn't sent


def test_a_quick_server_passes_also_on_a_machine_that_has_just_started(server, monkeypatch):
    began, clock = time.monotonic(), time.monotonic
    monkeypatch.setattr(time, "monotonic", lambda: clock() - began)  # it counts from the machine's start
    result = load_test.step(server.url, PEOPLE, 40, 2, 0.5, "1", load_test.RENEW)
    assert not result["failures"] and result["passed"]
    assert result["actions"] == result["scan"]["n"] + result["history"]["n"] + result["page"]["n"] < 80


def test_the_plan_depends_on_the_seed_and_the_rate_only():
    first = load_test.plan(20, 100, "1", 15, 100, 0.52)
    assert first == load_test.plan(20, 100, "1", 15, 100, 0.52) != load_test.plan(20, 100, "2", 15, 100, 0.52)
    share = [sum(kind == name for _, kind, *_ in first) / len(first) for name in ("scan", "history", "page")]
    assert share == pytest.approx([8 / 11, 2 / 11, 1 / 11], abs=0.04) and len(first) == pytest.approx(2000, rel=0.1)


@pytest.mark.parametrize("sample", sorted(load_test.SAMPLES.iterdir()), ids=lambda path: path.name)
def test_the_detector_reads_each_mail_as_a_mail_and_not_as_pasted_text(sample):
    head, tail, _ = load_test.mail(sample.read_bytes(), 15_000, random.Random(1))
    mail = (head + b"0" * 32 + tail).split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--", 1)[0]  # without the form around it
    parsed = parse(mail)
    assert parsed.input_type == "email" and len(parsed.attachments) == 1


@pytest.mark.parametrize("size", load_test.SIZES)
def test_a_mail_has_its_size_and_a_place_for_a_header_that_makes_it_new(size):
    sample = (load_test.SAMPLES / "legit_receipt.eml").read_bytes()
    head, tail, content_type = load_test.mail(sample, size, random.Random(1))
    assert head.endswith(b"X-Load-Test: ") and content_type.startswith("multipart/form-data")
    assert len(head) + len(tail) == pytest.approx(size, abs=800)
