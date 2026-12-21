"""The scripted scan sequence the differential run replays against the API, from an empty database and cache, and
that contract_tests/oracle.py answers as the API must.

It covers the samples (as files, then repeats for cache hits), the domain-reputation sequences (legitimate, forged and
DMARC-passing phishing from one domain: an ordinary shop, which is never flagged, then a lookalike, which is), the
same from domains with non-ASCII letters (the history key is the raw lower-cased domain), LF and CRLF pastes, a
body-only paste, and an email nested too deeply for Python's email parser, which the API answers with a 500.
"""

from __future__ import annotations

from dataclasses import dataclass

from conftest import SAMPLES
from helpers import make_email, nested_email

SHOP = "shop.example.net"
LOOKALIKE = "shop.examp1ebank.test"  # every phishing mail from it flags it
UNICODE_SHOP = "bücher.example"
UNICODE_LOOKALIKE = "bücher.examp1ebank.test"  # a plain mail from it is phishing already: 35, and 20 for punycode

# The steps the history flags, all of them: a lookalike's mails after the first one that counts against it ("forged 0",
# and "legit 0" of the unicode one). The shops are never here: a DMARC pass in an uploaded file flags nothing.
FLAGGED_STEPS = {
    *(f"lookalike {name}" for name in ("legit 1", "flag 0", "legit 2", "flag 0 again", "flag 3", "legit 0 again")),
    *(f"unicode lookalike {name}" for name in ("flag 0", "legit 1")),
}


@dataclass(frozen=True)
class Step:
    name: str
    field: str  # "email" (a file part) or "text"
    data: bytes


def shop_mail(kind: str, n: int = 0, domain: str = SHOP) -> bytes:
    """legit: a plain mail from the shop; flag: phishing with a DMARC pass for it; forged: phishing without one."""
    if kind == "legit":
        return make_email(from_=f"Shop <news{n}@{domain}>", subject=f"Order {n}", text=f"Hello, order {n} has shipped.\n")
    auth = [f"mx.example.org; spf=pass; dmarc=pass header.from={domain}"] if kind == "flag" else None
    text = f"Dear customer, verify your account within 24 hours or it will be suspended: http://192.0.2.{10 + n}/login\n"
    return make_email(from_=f"Shop <billing{n}@{domain}>", auth=auth, text=text)


def unicode_shop_mail(kind: str, n: int = 0, domain: str = UNICODE_SHOP) -> bytes:
    """The same mails from a domain with a non-ASCII letter, written as raw UTF-8 headers (RFC 6532)."""
    auth = f"Authentication-Results: mx.example.org; spf=pass; dmarc=pass header.from={domain}\r\n" if kind == "flag" else ""
    if kind == "legit":
        body = f"Hello, order {n} has shipped.\r\n"
    else:
        body = f"Dear customer, verify your account within 24 hours or it will be suspended: http://192.0.2.{30 + n}/login\r\n"
    return (f"{auth}From: Shop <news{n}@{domain}>\r\nTo: bob@example.org\r\nSubject: Order {n}\r\n"
            f"Date: Thu, 05 Nov 2026 10:00:00 +0000\r\nMessage-ID: <u{n}{kind}@example.com>\r\nMIME-Version: 1.0\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{body}").encode("utf-8")  # fmt: skip


def sequence() -> list[Step]:
    samples = sorted(SAMPLES.iterdir())
    steps = [Step(f"sample {p.name}", "email", p.read_bytes()) for p in samples]
    steps += [Step(f"repeat {name}", "email", (SAMPLES / name).read_bytes()) for name in ("legit_receipt.eml", "phishing_spoofed_bank.eml")]
    for shop, domain in (("shop", SHOP), ("lookalike", LOOKALIKE)):
        mails = [
            ("legit 0", shop_mail("legit", 0, domain)), ("forged 0", shop_mail("forged", 0, domain)),
            ("legit 1", shop_mail("legit", 1, domain)), ("flag 0", shop_mail("flag", 0, domain)),
            ("legit 2", shop_mail("legit", 2, domain)), ("flag 0 again", shop_mail("flag", 0, domain)),
            ("flag 3", shop_mail("flag", 3, domain)), ("legit 0 again", shop_mail("legit", 0, domain)),
        ]  # fmt: skip
        steps += [Step(f"{shop} {name}", "email", raw) for name, raw in mails]
    for shop, domain in (("unicode shop", UNICODE_SHOP), ("unicode lookalike", UNICODE_LOOKALIKE)):
        mails = [("legit 0", "legit", 0), ("flag 0", "flag", 0), ("legit 1", "legit", 1)]
        steps += [Step(f"{shop} {name}", "email", unicode_shop_mail(kind, n, domain)) for name, kind, n in mails]
    steps += [
        Step("urgency only", "email", make_email(text="Please reply within 24 hours.\n")),
        Step("paste LF", "text", b"From: Alice <alice@example.com>\nSubject: Notes\n\nHello,\nthe notes are below.\n"),
        Step("paste CRLF", "text", b"From: Alice <alice@example.com>\r\nSubject: Notes\r\n\r\nHello,\r\nthe notes are below.\r\n"),
        Step("paste body only", "text", (SAMPLES / "plain_phishing.txt").read_bytes()),
        Step("paste non-ASCII", "text", "Grüße aus Köln: bitte bestätigen Sie Ihr Konto heute.\r\n".encode("utf-8")),
        Step("nested too deeply", "email", nested_email()),
        Step("repeat legit_receipt.eml after all", "email", (SAMPLES / "legit_receipt.eml").read_bytes()),
    ]
    return steps
