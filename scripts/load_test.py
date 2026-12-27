"""Load test of a running API with ordinary people: one step at a fixed rate, one line of JSON.

    python scripts/load_test.py http://api:8000 people.json --sign-in 100
    python scripts/load_test.py http://api:8000 people.json --rate 10.1 --seconds 150 --skip 30 --seed 1

An ordinary person works with the page for an hour: checks 8 mails, looks at the history twice and opens the page once.
That is 11 actions or 15 requests, so one action a second stands for 327 people at work in the same hour.

The moments (Poisson), the kinds of action, the mails' sizes and the people are drawn before the step from the seed. Up to
200 threads send at these moments, whether or not earlier answers have come, and every time counts from the planned
moment: an API that stands still makes all the requests of that time slow, not only one. When all the threads wait for the
API, that wait counts too. "sent_in_50ms" is about the generator alone: whether it handed its actions out in time. Each
mail is new, so no answer comes from the cache. RENEW of the actions carry the person's first access cookie, older than
5 minutes, and make the API renew the sign-in: with 11 actions an hour at random moments so many come more than 5 minutes
after the last renewal.

A step has passed (exit 0, else 1) when 95 % of the scans were answered whole within 1 s and at most 0.5 % of the actions
failed. Failed is every status but 200, a history that is "unavailable", and no whole answer within 10 s.

--sign-in makes that many analysts, once, as the admin PHISHDET_NAME with the temporary PHISHDET_PASSWORD, and keeps their
cookies in the file. They last 8 hours. Signing in is not part of the load. Only for your own deployment.
"""

from __future__ import annotations

import argparse
import email
import http.client
import json
import os
import random
import secrets
import sys
import threading
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from smoke_test import JSON, SAMPLES, cookie_header, credentials, multipart, request, take_cookies  # noqa: E402

KINDS = {"scan": 8, "history": 2, "page": 1}  # an hour of one person
SIZES = {15_000: 60, 100_000: 30, 800_000: 10}  # bytes of a mail, and its share in percent
RENEW = 0.52
THREADS, GIVE_UP, IDLE = 200, 10, 60  # seconds: no answer; a connection is kept, as the load balancer does (its limit)
MARK = b"0" * 32
local = threading.local()  # each thread's connection, and when it was used last
NEVER = float("-inf")


def mail(sample: bytes, size: int, rng: random.Random) -> tuple[bytes, bytes, str]:
    """A sample's sender, subject and text, with an HTML part and an attachment of random bytes up to the size: the form
    before and after the place of a random header, and its content type. A sample that is only a text gets a sender: without
    one the detector takes the whole mail, the attachment too, for pasted text and reads all of it."""
    old, new = email.message_from_bytes(sample, policy=SMTP), EmailMessage(policy=SMTP)
    for name in ("Authentication-Results", "From", "Reply-To", "To", "Subject", "Date"):
        if old[name]:
            new[name] = old[name]
    if not old["From"]:
        new["From"] = "someone@example.org"
    part = old.get_body(("plain", "html"))
    text = part.get_content() if part else sample.decode()
    new.set_content(text)
    new.add_alternative("<html><body>" + "".join(f"<p>{line}</p>" for line in text.splitlines()) + "</body></html>", subtype="html")
    rest = (size - len(new.as_bytes())) * 57 // 78  # base64: lines of 78 bytes for 57
    new.add_attachment(rng.randbytes(rest), maintype="application", subtype="pdf", filename="report.pdf")
    body, content_type = multipart("mail.eml", b"X-Load-Test: " + MARK + b"\r\n" + new.as_bytes())
    head, _, tail = body.partition(MARK)
    return head, tail, content_type


def plan(rate: float, seconds: float, seed: str, samples: int, people: int, renew: float) -> list[tuple]:
    """(moment, kind, size, number of the sample, number of the person, with the first cookie), for every action."""
    rng, at, actions = random.Random(f"{seed} {rate}"), 0.0, []
    while (at := at + rng.expovariate(rate)) < seconds:
        actions.append((at, rng.choices(list(KINDS), KINDS.values())[0], rng.choices(list(SIZES), SIZES.values())[0],
                        rng.randrange(samples), rng.randrange(people), rng.random() < renew))
    return actions


def ask(url, person: dict, cookies: dict, method: str, path: str, body=None, headers: dict | None = None) -> bytes:
    """One request on this thread's connection; raises when the answer isn't a whole 200."""
    if time.monotonic() - getattr(local, "used", NEVER) > IDLE:
        local.connection = http.client.HTTPConnection(url.hostname, url.port or 80, timeout=GIVE_UP)
    local.used = NEVER  # a connection that breaks isn't used again
    local.connection.request(method, path, body, {"Cookie": cookie_header(cookies), **(headers or {})})
    answer = local.connection.getresponse()
    data = answer.read()
    local.used = time.monotonic()
    if answer.status != 200:
        raise ValueError(f"{answer.status} {json.loads(data).get('error') if data[:1] == b'{' else ''}")
    if renewed := answer.headers.get_all("Set-Cookie"):
        take_cookies(cookies, renewed)
        person["now"] = dict(cookies)
    return data


def act(url, person: dict, kind: str, form: tuple, stale: bool) -> None:
    cookies = dict(person["first" if stale else "now"])
    if kind == "scan":
        head, tail, content_type = form
        body = [head, uuid.uuid4().hex.encode(), tail]
        headers = {"Content-Type": content_type, "Content-Length": str(sum(map(len, body)))}
        if json.loads(ask(url, person, cookies, "POST", "/api/scan", body, headers)).get("history_status") == "unavailable":
            raise ValueError("200 history unavailable")
    elif kind == "history":
        ask(url, person, cookies, "GET", "/api/history?limit=100")
    else:  # the page, its script and its styles, then what it asks for
        page = ask(url, person, cookies, "GET", "/").decode()
        assets = [part.split('"')[0] for part in page.split('"/assets/')[1:]]
        for path in [f"/assets/{name}" for name in assets if name.endswith((".js", ".css"))] + ["/api/session", "/api/version"]:
            ask(url, person, cookies, "GET", path)


def step(url, people: list[dict], rate: float, seconds: float, skip: float, seed: str, renew: float) -> dict:
    rng = random.Random(seed)
    forms = {(size, i): mail(p.read_bytes(), size, rng) for size in SIZES for i, p in enumerate(sorted(SAMPLES.iterdir()))}
    actions, sent, done = plan(rate, seconds, seed, len(forms) // len(SIZES), len(people), renew), [], []
    begin, clock = time.time(), time.monotonic() + 0.5

    def one(late: float, at: float, kind: str, size: int, sample: int, person: int, stale: bool) -> None:
        error = None
        try:
            if time.monotonic() - clock - at < GIVE_UP:  # else no thread was free for so long: nobody waits any more
                act(url, people[person], kind, forms[size, sample], stale)
        except (OSError, http.client.HTTPException, ValueError) as problem:
            local.used = NEVER
            error = str(problem) if type(problem) is ValueError else type(problem).__name__
        took = time.monotonic() - clock - at
        error = error or ("no answer in time" if took >= GIVE_UP else None)
        done.append((at, f"scan of {size}" if kind == "scan" else kind, took, late, error))

    with ThreadPoolExecutor(THREADS) as pool:
        for action in actions:
            time.sleep(max(0.0, clock + action[0] - time.monotonic()))
            sent.append(pool.submit(one, time.monotonic() - clock - action[0], *action))
    for action in sent:
        action.result()  # a mistake in this script must not look like fewer actions
    counted = [row for row in done if row[0] >= skip]
    scans = [error is None and took <= 1 for _, kind, took, _, error in counted if kind.startswith("scan")]
    failures = Counter(error for *_, error in counted if error)
    result = {"rate": rate, "seconds": seconds, "skip": skip, "seed": seed, "renew": renew, "begin": round(begin),
              "actions": len(counted), "scans_in_1s": round(sum(scans) / max(1, len(scans)), 4),
              "failed": round(failures.total() / max(1, len(counted)), 4), "failures": failures,
              "sent_in_50ms": round(sum(row[3] <= 0.05 for row in counted) / max(1, len(counted)), 4)}
    for kind in (*KINDS, *(f"scan of {size}" for size in SIZES)):
        times = sorted(row[2] for row in counted if row[1].startswith(kind)) or [0.0]
        result[kind] = {"n": len(times), "p50": round(times[len(times) // 2], 3), "p95": round(times[int(len(times) * 0.95)], 3)}
    return {**result, "on_time": result["sent_in_50ms"] >= 0.99, "passed": result["scans_in_1s"] >= 0.95 and result["failed"] <= 0.005}


def sign_in(base: str, count: int) -> list[dict]:
    def asked(path: str, cookies: dict, data: dict) -> dict:
        for _ in range(30):
            status, body = request(base + path, cookies, json.dumps(data).encode(), JSON)
            if status not in (429, 503):  # the sign-in is busy: at most five a second
                break
            time.sleep(1)
        return json.loads(body) if status in (200, 201) else sys.exit(f"{path} answered {status}")

    admin, people, who = {}, [], json.loads(credentials())
    asked("/api/session", admin, {**who, "new_password": secrets.token_urlsafe(18)})
    for i in range(count):
        made = asked("/api/users", admin, {"login": f"load-{i:03}", "role": "analyst"})
        cookies, name = {}, f"load-{i:03}@{who['name'].split('@')[1]}"
        asked("/api/session", cookies, {"name": name, "password": made["temporary_password"], "new_password": secrets.token_urlsafe(18)})
        people.append({"first": cookies, "now": dict(cookies)})
    return people


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("url", help="the API, e.g. http://api:8000")
    parser.add_argument("people", type=Path, help="the file with the people's cookies; a step keeps the newest ones there")
    parser.add_argument("--sign-in", type=int, metavar="COUNT")
    for name, value in (("--rate", 4.0), ("--seconds", 150.0), ("--skip", 30.0), ("--renew", RENEW)):
        parser.add_argument(name, type=float, default=value)
    parser.add_argument("--seed", default="0")
    args = parser.parse_args()
    if args.sign_in:
        people, passed = sign_in(args.url.rstrip("/"), args.sign_in), True
    else:
        people = json.loads(args.people.read_text())
        result = step(urlsplit(args.url), people, args.rate, args.seconds, args.skip, args.seed, args.renew)
        passed = result["passed"]
        print(json.dumps(result), flush=True)
    os.umask(0o077)
    args.people.write_text(json.dumps(people))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
