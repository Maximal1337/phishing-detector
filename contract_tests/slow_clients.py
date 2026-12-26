"""Clients that send slowly, don't read, or send forms that are costly to parse, next to a normal person: what does that
person, and the load balancer's health check, notice? Only for your own deployment.

    python contract_tests/slow_clients.py slow-form --connections 500 --seconds 60

It runs in the container slow-clients of compose.test.yml after accounts.py (scripts/contract.sh): OLGA attacks (with
--accounts 2 IVAN too), GUS of another organisation is the normal person. It warms up for 30 s, measures the normal person
alone, then next to the attack, and prints one JSON line with both, the number of connections that the API held, and the
conditions that don't hold. test_slow_clients.py runs a short version in CI.

The attacks, each on its own connections. A connection that got its answer, or that the server has given up, is closed and
opened again, so that the API holds as many as it lets itself:

    nobody-form     nobody signed in; POST /api/scan promises 2 MB and sends a byte each half second, after its 401 too
    nobody-unread   nobody; asks for the page's script and never reads the answer; a byte each half second, which the API
                    doesn't read either, shows when it has closed the connection
    nobody-json     nobody; POST /api/session, a byte each 16 s
    nobody-headers  nobody; the request's headers byte by byte
    slow-form       signed in; the scan's form byte by byte
    big-form        signed in; a form of almost 1 MiB at once but for its end, then a byte each 5 s
    form-tail       signed in; a whole form of almost 1 MiB with a new mail each time (the cache knows an old one), then
                    bytes after its end that belong to no part, one each 5 s
    tiny-parts      signed in, at full speed: forms made of the smallest parts there are, again and again
    odd-headers     signed in, at full speed: forms whose parts have 8 KB of "=?" in their headers
"""

from __future__ import annotations

import argparse
import asyncio
import json
import multiprocessing
import re
import socket
import statistics
import sys
import threading
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from conftest import GUS, IVAN, OLGA, TARGET, Browser, password_of, post_json, request, scan_file, sign_in

BODY = 1024 * 1024 - 1  # the largest form that is read
FORM = "multipart/form-data; boundary=x"
START = 15  # the attack's first seconds, reported on their own: opening many connections costs time by itself
PROBE_EVERY = 0.5
# Seconds. The container's own check on ECS asks for /healthz each 10 s, waits 3 s for an answer and gives up after three
# failures (infra/service/tasks.tf). The load balancer's is milder: it asks for /readyz and waits 5 s (alb.tf).
CHECK_EVERY, CHECK_LIMIT = 10, 3
SIGN_IN_EVERY = 20  # seconds; the test stack's access tokens live for 30


def filled(part: bytes) -> bytes:
    """A form of almost 1 MiB made of this part alone."""
    end = b"--x--\r\n"
    return part * ((BODY - len(end)) // len(part)) + end


TINY_PARTS = filled(b"--x\r\n\r\n\r\n")
ODD_HEADERS = filled(b'--x\r\nContent-Disposition: form-data; a="' + b"=? " * 2710 + b'"\r\n\r\n\r\n')
# The bytes in a packet on a network with jumbo frames, which Fargate has too. In the API's own network they would be
# 64 KB: the kernel's buffer grows with them, the whole script fits into it, and the API never waits for the reader.
SEGMENT = 8961
SENDER = b"somebody-new@example.com"
FILE_HEAD = b'--x\r\nContent-Disposition: form-data; name="email"; filename="a.eml"\r\n\r\nFrom: ' + SENDER + b"\r\n\r\n"


def attack(kind: str, cookie: str, script: str) -> tuple[bytes, bytes, float]:
    """What a connection sends at once, what it then sends again and again, and the seconds between."""

    def post(path: str, content_type: str, length: int, body: bytes, cookie: str = "") -> bytes:
        head = [f"POST {path} HTTP/1.1", "Host: x", f"Content-Type: {content_type}", f"Content-Length: {length}"]
        return ("\r\n".join(head + ([f"Cookie: {cookie}"] if cookie else [])) + "\r\n\r\n").encode() + body

    urlencoded = "application/x-www-form-urlencoded"
    almost = FILE_HEAD + b"x" * (BODY - len(FILE_HEAD) - 100)
    whole = FILE_HEAD + b"x" * (BODY - len(FILE_HEAD) - 1000) + b"\r\n--x--\r\n"
    return {
        "nobody-form": (post("/api/scan", urlencoded, 2_000_000, b"text="), b"t", 0.5),
        "nobody-unread": (f"GET {script} HTTP/1.1\r\nHost: x\r\n\r\n".encode(), b"x", 0.5),
        "nobody-json": (post("/api/session", "application/json", 4000, b""), b" ", 16),
        "nobody-headers": (b"GET / HTTP/1.1\r\nHost: x\r\nX-A: ", b"a", 0.5),
        "slow-form": (post("/api/scan", FORM, 1_000_000, FILE_HEAD, cookie), b"t", 0.5),
        "big-form": (post("/api/scan", FORM, BODY, almost, cookie), b"x", 5),
        "form-tail": (post("/api/scan", FORM, BODY, whole, cookie), b"x", 5),
        "tiny-parts": (post("/api/scan", FORM, len(TINY_PARTS), TINY_PARTS, cookie), b"", 0),
        "odd-headers": (post("/api/scan", FORM, len(ODD_HEADERS), ODD_HEADERS, cookie), b"", 0),
    }[kind]


# --- the attacker, a process of its own -----------------------------------------------------------------------------------


async def attack_connection(kind: str, forms: list, who: int, ports: set[int], seen: Counter) -> None:
    loop = asyncio.get_running_loop()
    while True:
        first, more, every = forms[who]  # with the newest cookie
        if kind == "form-tail":
            first = first.replace(SENDER, uuid.uuid4().hex[:12].encode() + SENDER[12:], 1)
        sock, port = socket.socket(), None
        sock.setblocking(False)
        if kind == "nobody-unread":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2304)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, SEGMENT)
        try:
            await asyncio.wait_for(loop.sock_connect(sock, (TARGET.hostname, TARGET.port or 80)), 10)
            port = sock.getsockname()[1]
            ports.add(port)
            seen["opened"] += 1
            await loop.sock_sendall(sock, first)
            while kind == "nobody-unread":  # sending fails once the server's end is gone; its FIN would never be read
                await asyncio.sleep(every)
                await loop.sock_sendall(sock, more)
            while True:
                try:
                    await asyncio.wait_for(answered(loop, sock, seen), every or None)
                    if every and kind != "nobody-form":
                        break
                except TimeoutError:
                    pass  # no answer yet
                await loop.sock_sendall(sock, more or forms[who][0])
        except (OSError, EOFError, TimeoutError):
            pass
        ports.discard(port)
        sock.close()
        await asyncio.sleep(0.2)


async def answered(loop, sock: socket.socket, seen: Counter) -> None:
    """Reads what has come, and counts a status line."""
    data = await loop.sock_recv(sock, 65536)
    if not data:
        raise EOFError
    if status := re.match(rb"HTTP/1\.1 (\d{3})", data):
        seen[status[1].decode()] += 1


def held(ports: set[int]) -> int | None:
    """How many of the connections from these ports are open at the API's end: None outside of the API's own network."""
    count, listening = 0, False
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in Path(table).read_text(encoding="ascii").splitlines()[1:]:
            _, local, remote, state = line.split()[:4]
            if int(local.rsplit(":", 1)[1], 16) == (TARGET.port or 80):
                listening |= state == "0A"
                count += state == "01" and int(remote.rsplit(":", 1)[1], 16) in ports
    return count if listening else None


def attacker(kind: str, connections: int, names: list[str], script: str, start: float, stop, over, results) -> None:
    async def newest_cookies(forms: list) -> None:
        while True:
            await asyncio.sleep(SIGN_IN_EVERY)
            for who, name in enumerate(names):
                try:
                    forms[who] = attack(kind, (await asyncio.to_thread(sign_in, name)).header(), script)
                except Exception:  # noqa: BLE001 - next to an attack a sign-in may fail: the older cookie is used on
                    pass

    async def count_held(ports: set[int], counts: list) -> None:
        await asyncio.sleep(start)
        while True:
            counts.append(held(ports))
            await asyncio.sleep(0.5)

    async def main() -> None:
        forms = [attack(kind, "" if kind.startswith("nobody") else sign_in(name).header(), script) for name in names]
        ports, counts, seen = set(), [], Counter()
        results.put("ready")
        tasks = [asyncio.create_task(attack_connection(kind, forms, i % len(forms), ports, seen)) for i in range(connections)]
        tasks.append(asyncio.create_task(count_held(ports, counts)))
        if not kind.startswith("nobody"):
            tasks.append(asyncio.create_task(newest_cookies(forms)))
        await asyncio.to_thread(stop.wait)
        known = None not in counts
        results.put({**seen, "held": statistics.median(counts) if known else None, "held_least": min(counts) if known else None})
        over.wait()  # blocks the whole loop on purpose: nothing more is sent or read, and no connection is closed

    asyncio.run(main())


# --- the normal person and the health check --------------------------------------------------------------------------------


class Watch:
    """For some seconds: /healthz each half second, whether or not the one before was answered, and GUS, who signs in,
    scans a new mail, reads the history and signs out, again and again. Every record is (start, seconds, status)."""

    def __init__(self) -> None:
        self.health: list[tuple[float, float, object]] = []
        self.sign_ins: list[tuple[float, float, object]] = []
        self.scans: list[tuple[float, float, object]] = []
        self.histories: list[tuple[float, float, object]] = []

    def run(self, seconds: float) -> Watch:
        started, end = time.monotonic(), time.monotonic() + seconds
        person = threading.Thread(target=self._person, args=(started, end))
        person.start()
        with ThreadPoolExecutor(128) as pool:
            for i in range(int(seconds / PROBE_EVERY)):
                time.sleep(max(0.0, started + i * PROBE_EVERY - time.monotonic()))
                pool.submit(self._timed, self.health, started, lambda: request("GET", "/healthz", browser=None, timeout=60).status)
        person.join()
        self.health.sort()
        return self

    @staticmethod
    def _timed(records: list, started: float, call) -> None:
        at = time.monotonic()
        try:
            status = call()
        except Exception as error:  # noqa: BLE001 - whatever it is, the person got no answer
            status = type(error).__name__
        records.append((at - started, time.monotonic() - at, status))

    def _person(self, started: float, end: float) -> None:
        while time.monotonic() < end:
            browsers = []

            def signs_in() -> int:
                browser = Browser()
                answer = post_json("/api/session", {"name": GUS, "password": password_of(GUS)}, browser, patient=False, timeout=60)
                if answer.status == 200:
                    browsers.append(browser)
                return answer.status

            def scans(browser) -> object:
                mail = f"From: Bob <bob@{uuid.uuid4().hex[:12]}.example>\r\nSubject: hello\r\n\r\nSee you at noon.\r\n"
                answer = scan_file(mail.encode(), browser=browser, timeout=60)
                return "history unavailable" if answer.status == 200 and answer.json()["history_status"] != "ok" else answer.status

            self._timed(self.sign_ins, started, signs_in)
            if browsers:
                self._timed(self.scans, started, lambda: scans(browsers[0]))
                self._timed(self.histories, started, lambda: request("GET", "/api/history", browser=browsers[0], timeout=60).status)
                self._timed([], started, lambda: request("DELETE", "/api/session", browser=browsers[0], timeout=60).status)
            time.sleep(0.5)

    def summary(self, since: float = 0, until: float = float("inf")) -> dict:
        def row(records: list) -> dict:
            asked = [(seconds, status) for at, seconds, status in records if since <= at < until]
            ordered = sorted(seconds for seconds, _ in asked) or [0.0]
            return {"n": len(asked), "median": round(statistics.median(ordered), 3), "max": round(ordered[-1], 2),
                    "p95": round(ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))], 3),
                    "bad": dict(Counter(str(status) for _, status in asked if status != 200))}

        return {"health": row(self.health), "sign_in": row(self.sign_ins), "scan": row(self.scans), "history": row(self.histories)}

    def failed_checks_in_a_row(self) -> int:
        """The most health checks in a row that would have failed, whenever the first one came. Three need a run of 30 s."""
        step, most = int(CHECK_EVERY / PROBE_EVERY), 0
        for first in range(step):
            run = 0
            for _, seconds, status in self.health[first::step]:
                run = run + 1 if seconds > CHECK_LIMIT or status != 200 else 0
                most = max(most, run)
        return most


def broken_conditions(kind: str, alone: dict, after_start: dict, failed_checks: int) -> list[str]:
    """What a normal person and the load balancer must not notice, from the attack's 15th second on. A median may be three
    times the one without the attack, next to a costly form five times; up to 0.3 s nobody notices either. In a run too
    short for 60 checks one pause of the machine is more than 5 % of them."""
    health, broken = after_start["health"], []
    if (health["n"] >= 60 and health["p95"] > 1) or health["max"] > 5 or health["bad"]:
        broken.append(f"/healthz: 95 % within {health['p95']} s, the slowest {health['max']} s, {health['bad'] or 'all 200'}")
    if failed_checks > 2:
        broken.append(f"{failed_checks} health checks in a row would fail")
    costly = kind in ("tiny-parts", "odd-headers")
    for what in ("sign_in", "scan"):
        row = after_start[what]
        slow = row["median"] > max(0.3, (5 if costly else 3) * alone[what]["median"]) or (costly and row["median"] >= 2)
        if row["bad"] or not row["n"] or slow:
            broken.append(f"{what}: {row['n']} answers, {row['bad'] or 'all 200'}, median {row['median']} s,"
                          f" alone {alone[what]['median']} s")
    return broken


def run(kind: str, connections: int, seconds: float, warm_up: float = 30, alone: float = 60, silent: float = 0,
        accounts: int = 1) -> dict:
    page = request("GET", "/", browser=None).body.decode()
    script = re.search(r'/assets/[^"]+\.js', page)[0]
    Watch().run(warm_up)
    before = Watch().run(alone).summary()
    start = min(START, seconds / 4)
    spawn = multiprocessing.get_context("spawn")
    stop, over, results = spawn.Event(), spawn.Event(), spawn.Queue()
    names = [OLGA, IVAN][:accounts]
    process = spawn.Process(target=attacker, args=(kind, connections, names, script, start, stop, over, results), daemon=True)
    process.start()
    results.get(timeout=60)  # the attacker has signed in and begins
    watch = Watch().run(seconds)
    stop.set()
    seen = results.get(timeout=60)
    if silent:  # the attacker keeps its connections open, sends nothing and reads nothing
        print("silent", flush=True)
        time.sleep(silent)
    over.set()
    process.kill()  # its loop is blocked: nothing left to end in order
    process.join()
    failed, during = watch.failed_checks_in_a_row(), watch.summary(start)
    return {"attack": kind, "connections": connections, "accounts": accounts, "attacker": seen, "alone": before,
            "whole_run": watch.summary(), "first_seconds": watch.summary(until=start), "failed_checks_in_a_row": failed,
            "during": during, "broken": broken_conditions(kind, before, during, failed)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("attack", help="one of the names above")
    parser.add_argument("--connections", type=int, default=16)
    parser.add_argument("--seconds", type=float, default=60)
    parser.add_argument("--warm-up", type=float, default=30)
    parser.add_argument("--alone", type=float, default=60, help="seconds of the measurement without the attack")
    parser.add_argument("--silent", type=float, default=0, help="seconds that the attacker then keeps its connections, silent")
    parser.add_argument("--accounts", type=int, choices=(1, 2), default=1, help="how many people the attacker is signed in as")
    args = parser.parse_args()
    result = run(args.attack, args.connections, args.seconds, args.warm_up, args.alone, args.silent, args.accounts)
    print(json.dumps(result), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
