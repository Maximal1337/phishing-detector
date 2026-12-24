"""The short version of slow_clients.py for every CI run: 40 connections for 20 s, and what bounds one person's scans and a
silent client. scripts/contract.sh runs it with SLOW_CLIENTS=1, the way the fault phases have FAULT."""

from __future__ import annotations

import json
import os
import socket
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import slow_clients
from conftest import GUS, OLGA, TARGET, scan_text, sign_in

pytestmark = pytest.mark.skipif(not os.environ.get("SLOW_CLIENTS"), reason="run by scripts/contract.sh with SLOW_CLIENTS=1")


@pytest.mark.parametrize(("kind", "held"), [("nobody-form", 40), ("nobody-unread", 40), ("slow-form", 16)])
def test_a_normal_person_works_on_next_to_slow_clients(kind, held):
    result = slow_clients.run(kind, connections=40, seconds=20, warm_up=2, alone=8)
    print(json.dumps(result))
    assert result["broken"] == []
    assert result["attacker"]["held"] >= held, "the attack itself didn't happen"
    if kind == "nobody-unread":
        assert result["attacker"]["opened"] > 40, "the API gave up nobody who doesn't read, or the attacker didn't notice"


def silent_scan(browser, started: float) -> tuple[bytes, float]:
    """A scan of which only the head is sent: the answer, and when it came."""
    with socket.create_connection((TARGET.hostname, TARGET.port or 80), timeout=40) as sock:
        sock.sendall((f"POST /api/scan HTTP/1.1\r\nHost: {TARGET.netloc}\r\nCookie: {browser.header()}\r\n"
                      "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 1000\r\n\r\n").encode())
        return sock.recv(4096), time.monotonic() - started


def test_a_person_has_sixteen_open_scans_and_silent_clients_are_given_up():
    olga, gus = sign_in(OLGA), sign_in(GUS)
    started = time.monotonic()
    with ThreadPoolExecutor(17) as pool:
        silent = [pool.submit(silent_scan, olga, started) for _ in range(17)]
        assert scan_text("hello", browser=gus).status == 200, "another person's scan"
    answers = sorted((scan.result() for scan in silent), key=lambda answer: answer[1])
    print([(answer[9:12], round(seconds, 1)) for answer, seconds in answers])
    # The seventeenth is refused at once, fifteen after 10 s without their turn to read; the one that had it, after 15 s.
    assert [answer[9:12] for answer, _ in answers] == [b"429"] * 16 + [b"408"]
    for answer, _ in answers[:16]:
        assert b"too many scans at once; wait for one to finish" in answer and b"content-security-policy" in answer.lower()
    at = [seconds for _, seconds in answers]
    assert at[0] < 5 and 9 < at[1] <= at[15] < 14 < at[16] < 25
    assert scan_text("hello", browser=olga).status == 200, "the places are free again"
