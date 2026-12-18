"""The scripted scan sequence the differential run replays against each app, from an empty database and cache.

It covers the samples (as files, then repeats for cache hits), the domain-reputation sequences of
tests/test_webapp.py (legitimate, forged and DMARC-proven phishing from one shop, so the history signal turns on and
off), a sender domain with non-ASCII letters (the history key is the raw lower-cased domain), LF and CRLF pastes, a
body-only paste, and an email that crashes the rules today (a bracketed URL, kept for parity until the hardening task).
"""

from __future__ import annotations

from dataclasses import dataclass

from conftest import SAMPLES
from helpers import make_email

SHOP = "shop.example.net"
UNICODE_SHOP = "bücher.example"


@dataclass(frozen=True)
class Step:
    name: str
    field: str  # "email" (a file part) or "text"
    data: bytes


def shop_mail(kind: str, n: int = 0, domain: str = SHOP) -> bytes:
    """legit: a plain mail from the shop; flag: phishing that passed DMARC for it; forged: phishing without proof."""
    if kind == "legit":
        return make_email(from_=f"Shop <news{n}@{domain}>", subject=f"Order {n}", text=f"Hello, order {n} has shipped.\n")
    auth = [f"mx.example.org; spf=pass; dmarc=pass header.from={domain}"] if kind == "flag" else None
    text = f"Dear customer, verify your account within 24 hours or it will be suspended: http://192.0.2.{10 + n}/login\n"
    return make_email(from_=f"Shop <billing{n}@{domain}>", auth=auth, text=text)


def unicode_shop_mail(kind: str, n: int = 0) -> bytes:
    """The same mails from a domain with a non-ASCII letter, written as raw UTF-8 headers (RFC 6532)."""
    auth = f"Authentication-Results: mx.example.org; spf=pass; dmarc=pass header.from={UNICODE_SHOP}\r\n" if kind == "flag" else ""
    if kind == "legit":
        body = f"Hello, order {n} has shipped.\r\n"
    else:
        body = f"Dear customer, verify your account within 24 hours or it will be suspended: http://192.0.2.{30 + n}/login\r\n"
    return (f"{auth}From: Shop <news{n}@{UNICODE_SHOP}>\r\nTo: bob@example.org\r\nSubject: Order {n}\r\n"
            f"Date: Thu, 05 Nov 2026 10:00:00 +0000\r\nMessage-ID: <u{n}{kind}@example.com>\r\nMIME-Version: 1.0\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{body}").encode("utf-8")  # fmt: skip


def sequence() -> list[Step]:
    samples = sorted(SAMPLES.iterdir())
    steps = [Step(f"sample {p.name}", "email", p.read_bytes()) for p in samples]
    steps += [Step(f"repeat {name}", "email", (SAMPLES / name).read_bytes()) for name in ("legit_receipt.eml", "phishing_spoofed_bank.eml")]
    shop = [
        ("legit 0", shop_mail("legit")), ("forged 0", shop_mail("forged")), ("legit 1", shop_mail("legit", 1)),
        ("flag 0", shop_mail("flag")), ("legit 2", shop_mail("legit", 2)), ("flag 0 again", shop_mail("flag")),
        ("flag 3", shop_mail("flag", 3)), ("legit 0 again", shop_mail("legit")),
        ("urgency only", make_email(text="Please reply within 24 hours.\n")),
    ]  # fmt: skip
    steps += [Step(f"shop {name}", "email", raw) for name, raw in shop]
    steps += [
        Step("unicode shop legit 0", "email", unicode_shop_mail("legit")),
        Step("unicode shop flag 0", "email", unicode_shop_mail("flag")),
        Step("unicode shop legit 1", "email", unicode_shop_mail("legit", 1)),
        Step("paste LF", "text", b"From: Alice <alice@example.com>\nSubject: Notes\n\nHello,\nthe notes are below.\n"),
        Step("paste CRLF", "text", b"From: Alice <alice@example.com>\r\nSubject: Notes\r\n\r\nHello,\r\nthe notes are below.\r\n"),
        Step("paste body only", "text", (SAMPLES / "plain_phishing.txt").read_bytes()),
        Step("paste non-ASCII", "text", "Grüße aus Köln: bitte bestätigen Sie Ihr Konto heute.\r\n".encode("utf-8")),
        Step("bracketed URL", "email", make_email(text="Please log in at http://[bad/login today.\n")),
        Step("repeat legit_receipt.eml after all", "email", (SAMPLES / "legit_receipt.eml").read_bytes()),
    ]
    return steps
