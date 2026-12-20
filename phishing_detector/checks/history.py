"""History of earlier scans: was this sender domain flagged before?

Poisoning-safe: an earlier phishing verdict counts against a domain only if
the domain itself is a lookalike. An uploaded file doesn't prove who sent it,
also when it says that DMARC passed. Otherwise anyone could put
"From: examplebank.test" on a phishing mail and make the real bank's later
mail look suspicious.
"""

from __future__ import annotations

from typing import Protocol

from ..models import Finding, Result
from .common import defang_domain

SIGNALS = ("history.domain_flagged",)
TRUSTED_SIGNALS = ("sender.lookalike_domain",)
FLAG_SCORE = 50  # scoring.PHISHING_AT, which can't be imported here (scoring imports this module)


def is_trusted_flag(row: dict) -> bool:
    """A scan that counts against its sender domain in later scans.

    The score is checked besides the verdict: while the history can't be read, the verdict is raised to phishing from
    30 points on. A scan that was itself flagged by the history doesn't count, or one flag would keep making new ones.
    """
    ids = {signal["id"] for signal in row["signals"]}
    return (
        row["verdict"] == "phishing"
        and bool(row["sender_domain"])
        and row["score"] >= FLAG_SCORE
        and not ids.isdisjoint(TRUSTED_SIGNALS)
        and "history.domain_flagged" not in ids
    )


class HistoryStore(Protocol):
    def count_trusted_flags(self, sender_domain: str, exclude_sha256: str) -> int:
        """Earlier scans of other emails from this domain that is_trusted_flag accepts."""
        ...


class InMemoryHistory:
    """The same rule as the database store, for tests."""

    def __init__(self) -> None:
        self.rows: list[dict] = []

    def record(self, result: Result) -> None:
        self.rows.append(
            {
                "email_sha256": result.email_sha256,
                "sender_domain": result.sender_domain,
                "verdict": result.verdict,
                "score": result.score,
                "signals": result.signals(),
            }
        )

    def count_trusted_flags(self, sender_domain: str, exclude_sha256: str) -> int:
        return sum(
            1
            for row in self.rows
            if row["sender_domain"] == sender_domain and row["email_sha256"] != exclude_sha256 and is_trusted_flag(row)
        )


def check(sender_domain: str, email_sha256: str, store: HistoryStore) -> list[Finding]:
    count = store.count_trusted_flags(sender_domain, email_sha256)
    if not count:
        return []
    return [
        Finding(
            "history.domain_flagged",
            "Mail from this sender domain was flagged as phishing in earlier scans",
            (f"{count} earlier phishing scan(s) from {defang_domain(sender_domain)}",),
        )
    ]
