"""History of earlier scans and the poisoning rule: only a lookalike domain is flagged, never an ordinary one."""

import pytest
from helpers import make_email

from phishing_detector import analyze
from phishing_detector.checks.history import FLAG_SCORE, InMemoryHistory, is_trusted_flag
from phishing_detector.scoring import HISTORY_UNAVAILABLE_NOTE, NO_HISTORY_NOTE, PHISHING_AT, SUSPICIOUS_AT, WEIGHTS

PHISHING_TEXT = "Urgent: your account has been suspended. Verify your account at http://203.0.113.5/login now.\n"
NORMAL_TEXT = "Hello,\nyour monthly statement is ready in online banking.\n"
LOOKALIKE = "examp1ebank.test"


def _mail(from_domain, dmarc, text, subject="Monthly statement for November", name="Example Bank"):
    auth = [f"mx.example.org; spf={dmarc}; dmarc={dmarc} header.from={from_domain}"]
    return make_email(from_=f"{name} <alerts@{from_domain}>", auth=auth, text=text, subject=subject)


def _scan_and_record(store, raw):
    result = analyze(raw, history=store)
    store.record(result)
    return result


def _flagged(result):
    return "history.domain_flagged" in {i.id for i in result.indicators}


@pytest.mark.parametrize(
    ("change", "flags"),
    [({}, True), ({"verdict": "suspicious"}, False), ({"sender_domain": None}, False), ({"sender_domain": ""}, False)],
)
def test_only_a_phishing_scan_with_a_sender_domain_is_a_flag(change, flags):
    signals = [{"id": "sender.lookalike_domain", "weight": 35}]
    row = {"verdict": "phishing", "sender_domain": LOOKALIKE, "score": 80, "signals": signals}
    assert is_trusted_flag(row | change) is flags


def test_spoofed_flag_does_not_poison_the_real_domain():
    store = InMemoryHistory()
    spoofed = _scan_and_record(store, _mail("examplebank.test", "fail", PHISHING_TEXT))
    assert spoofed.verdict == "phishing"
    assert "auth.dmarc_fail" in {i.id for i in spoofed.indicators}

    genuine = analyze(_mail("examplebank.test", "pass", NORMAL_TEXT), history=store)
    assert not _flagged(genuine)
    assert genuine.verdict == "likely_legitimate"


@pytest.mark.parametrize("domain", ["examplebank.test", "freemail.example"])
def test_a_dmarc_pass_in_the_file_does_not_flag_the_domain(domain):
    # The header can be typed into the file (a bank's domain), or be real but prove only a shared mail service.
    store, normal = InMemoryHistory(), _mail(domain, "pass", NORMAL_TEXT)
    before = analyze(normal, history=store)
    first = _scan_and_record(store, _mail(domain, "pass", PHISHING_TEXT))
    assert first.verdict == "phishing" and "auth.dmarc_pass" in {i.id for i in first.indicators}
    assert analyze(normal, history=store) == before


@pytest.mark.parametrize("dmarc", ["none", "pass"])
def test_flag_on_a_lookalike_domain_counts(dmarc):
    store = InMemoryHistory()
    first = _scan_and_record(store, _mail(LOOKALIKE, dmarc, PHISHING_TEXT))
    assert "sender.lookalike_domain" in {i.id for i in first.indicators}

    later = analyze(_mail(LOOKALIKE, dmarc, NORMAL_TEXT, subject="Another note"), history=store)
    flag = next(i for i in later.indicators if i.id == "history.domain_flagged")
    assert flag.evidence == ("1 earlier phishing scan(s) from examp1ebank[.]test",)


def test_the_same_email_does_not_count_against_itself():
    store = InMemoryHistory()
    raw = _mail(LOOKALIKE, "pass", PHISHING_TEXT)
    _scan_and_record(store, raw)
    assert not _flagged(analyze(raw, history=store))
    assert _flagged(analyze(_mail(LOOKALIKE, "pass", NORMAL_TEXT), history=store))  # another email is flagged


def test_a_flagged_scan_makes_no_new_flag():
    store = InMemoryHistory()
    _scan_and_record(store, _mail(LOOKALIKE, "none", PHISHING_TEXT))
    later = _scan_and_record(store, _mail(LOOKALIKE, "none", NORMAL_TEXT, name="Anna"))
    assert (later.verdict, later.score) == ("phishing", 55) and _flagged(later)  # 35, and 20 for the flag
    del store.rows[0]  # the first scan is removed from the history
    assert not _flagged(analyze(_mail(LOOKALIKE, "none", NORMAL_TEXT, subject="Another note"), history=store))


@pytest.mark.parametrize(("text", "score", "flags"), [(NORMAL_TEXT, 35, False), (PHISHING_TEXT, 100, True)])
def test_a_verdict_raised_by_an_outage_is_no_flag(text, score, flags):
    store = InMemoryHistory()
    during = analyze(_mail(LOOKALIKE, "none", text, name="Anna"), history=_Broken())
    assert (during.verdict, during.score, during.history_status) == ("phishing", score, "unavailable")
    store.record(during)
    assert _flagged(analyze(_mail(LOOKALIKE, "none", NORMAL_TEXT, subject="Another note"), history=store)) is flags


def test_the_flag_score_is_the_phishing_threshold():
    assert FLAG_SCORE == PHISHING_AT


def test_without_history_the_check_is_skipped_with_a_note():
    result = analyze(_mail("examplebank.test", "pass", NORMAL_TEXT))
    assert NO_HISTORY_NOTE in result.notes


def test_a_failing_store_does_not_stop_the_scan():
    class Broken:
        def count_trusted_flags(self, sender_domain, exclude_sha256):
            raise ConnectionError("database unavailable")

    result = analyze(_mail("examplebank.test", "fail", PHISHING_TEXT), history=Broken())
    assert result.verdict == "phishing"
    assert HISTORY_UNAVAILABLE_NOTE in result.notes


def test_body_only_input_skips_history():
    store = InMemoryHistory()
    result = analyze(PHISHING_TEXT.encode(), history=store)
    assert result.input_type == "body_only"
    assert not _flagged(result)
    assert NO_HISTORY_NOTE not in result.notes


class _Broken:
    def count_trusted_flags(self, sender_domain, exclude_sha256):
        raise ConnectionError("database unavailable")


def test_history_status():
    assert analyze(_mail("examplebank.test", "pass", NORMAL_TEXT), history=InMemoryHistory()).history_status == "ok"
    assert analyze(_mail("examplebank.test", "pass", NORMAL_TEXT), history=_Broken()).history_status == "unavailable"
    assert analyze(_mail("examplebank.test", "pass", NORMAL_TEXT)).history_status == "skipped"  # no store
    assert analyze(NORMAL_TEXT.encode(), history=_Broken()).history_status == "skipped"  # body only


def test_unavailable_history_raises_the_verdict_when_a_flag_could_have_changed_it():
    # Urgency only: below "suspicious" on its own, but a history flag would push it over.
    urgency, flag = WEIGHTS["wording.urgency"], WEIGHTS["history.domain_flagged"]
    assert urgency < SUSPICIOUS_AT <= urgency + flag
    raw = _mail("examplebank.test", "pass", "Hello,\nplease reply urgently about the meeting room.\n")
    assert analyze(raw, history=InMemoryHistory()).verdict == "likely_legitimate"
    result = analyze(raw, history=_Broken())
    assert (result.score, result.verdict) == (urgency, "suspicious")
    assert (result.raised_from, result.raise_reason) == ("likely_legitimate", "history unavailable")


def test_unavailable_history_keeps_the_verdict_when_a_flag_could_not_change_it():
    calm = analyze(_mail("examplebank.test", "pass", NORMAL_TEXT), history=_Broken())  # 0 + 20 < 25
    assert (calm.verdict, calm.raised_from) == ("likely_legitimate", None)
    already = analyze(_mail("examplebank.test", "fail", PHISHING_TEXT), history=_Broken())
    assert (already.verdict, already.raised_from) == ("phishing", None)
