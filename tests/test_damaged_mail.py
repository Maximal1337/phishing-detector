"""Mail with a damaged or unusual header: it must not crash the scan, and it must not hide anything either.

Every damaged mail here gets the findings of the same mail without the damaged piece. The body is phishing in
base64, so a body that goes unread shows up at once as missing findings.
"""

from base64 import encodebytes

import pytest
from helpers import nested_email

from phishing_detector.parser import _without_comments, parse
from phishing_detector.scoring import analyze, analyze_static

TEXT = b"Your account is suspended. Verify your password at http://192.0.2.7/login immediately.\n"
BODY = encodebytes(TEXT)
OPEN = "(" * 1_000
CLOSED = "(" * 1_000 + "x" + ")" * 1_000


def _mail(content_type="text/plain", *, encoding="base64", from_="Alice <alice@example.com>", extra=""):
    headers = f"From: {from_}\nTo: bob@example.org\nSubject: Notes\n{extra}"
    return f"{headers}Content-Type: {content_type}\nContent-Transfer-Encoding: {encoding}\n\n".encode() + BODY


def _multipart(content_type="multipart/mixed; boundary=b", part="text/plain", boundary="b"):
    headers = f"From: alice@example.com\nSubject: Notes\nContent-Type: {content_type}\n\n--{boundary}\n"
    return f"{headers}Content-Type: {part}\nContent-Transfer-Encoding: base64\n\n".encode() + BODY + f"\n--{boundary}--\n".encode()


def _found(raw):
    static = analyze_static(raw)
    return static.sender_domain, static.findings, static.notes


def test_the_clean_mails_are_phishing():
    for raw in (_mail(), _mail("text/html"), _multipart()):
        assert analyze(raw).score == 80


LONG_NUMBER = "1" * 5_000  # Python refuses to read a number of over 4,300 digits
DAMAGED = {
    "a parameter without a value": (_mail("text/plain; charset*"), _mail()),
    "the same in a part": (_multipart(part="text/plain; charset*"), _multipart()),
    "the same in Content-Disposition": (_mail(extra="Content-Disposition: inline; x*\n"), _mail()),
    "an unusable charset of the boundary": (_multipart("multipart/mixed; boundary*=undefined''b"), _multipart()),
    "a long section number": (_mail(f"text/plain; x*{LONG_NUMBER}=b"), _mail()),
    "a long section number of the boundary": (_multipart(f"multipart/mixed; boundary*{LONG_NUMBER}=b"), _multipart()),
    "a comment after the type": (_mail("text/plain (x)"), _mail()),
    "a comment before the type": (_mail("(x) text/plain"), _mail()),
    "a word after the type": (_mail("text/html x"), _mail("text/html")),
    "spaces around the slash": (_mail("text / html"), _mail("text/html")),
    "open brackets before a boundary with a bracket": (_multipart(f'multipart/mixed {OPEN}; boundary="b)"', boundary="b)"), _multipart()),
    "no semicolon": (_mail("text/plain charset=utf-8"), _mail()),
    "a comment before a multipart type": (_multipart("(x) multipart/mixed; boundary=b"), _multipart()),
    "spaces around a multipart's slash": (_multipart("multipart / mixed; boundary=b"), _multipart()),
    "no semicolon before the boundary": (_multipart("multipart/mixed boundary=b"), _multipart()),
    "a new line instead of the semicolon": (_multipart("multipart/mixed\n boundary=b"), _multipart()),
    "a lone quote before the boundary": (_multipart('multipart/mixed; "; boundary=b'), _multipart()),
}
for _name, _brackets in (("open", OPEN), ("closed", CLOSED)):
    DAMAGED |= {
        f"{_name} brackets after text/plain": (_mail(f"text/plain {_brackets}"), _mail()),
        f"{_name} brackets after text/html": (_mail(f"text/html {_brackets}"), _mail("text/html")),
        f"{_name} brackets before the boundary": (_multipart(f"multipart/mixed {_brackets}; boundary=b"), _multipart()),
        f"{_name} brackets after the boundary": (_multipart(f"multipart/mixed; boundary=b {_brackets}"), _multipart()),
        f"{_name} brackets with a quote inside": (_multipart(f"multipart/mixed; boundary=b {_brackets.replace('x', chr(34))}"), _multipart()),
        f"{_name} brackets and a lone quote": (_multipart(f'multipart/mixed; {_brackets}; "; boundary=b'), _multipart()),
        f"{_name} brackets in the encoding": (_mail(encoding=f"base64 {_brackets}"), _mail()),
        f"a comment and {_name} brackets in the encoding": (_mail(encoding=f"base64 (c) {_brackets}"), _mail()),
        f"{_name} brackets in From": (_mail(from_=f"Alice <alice@example.com> {_brackets}"), _mail()),
    }


@pytest.mark.parametrize("damaged", DAMAGED)
def test_a_damaged_header_changes_nothing(damaged):
    raw, clean = DAMAGED[damaged]
    assert _found(raw) == _found(clean)


def test_an_unusual_header_the_library_reads_is_left_alone():
    # Written the usual way, the first would lose its boundary, and the second would turn the text into an attachment.
    assert _found(_multipart('multipart/mixed; ("); boundary="b"')) == _found(_multipart())
    assert _found(_mail('"name=x')) == _found(_mail())


def test_brackets_in_return_path():
    mail = _mail(extra="Return-Path: <bounce@mailer.example.net>\n")
    assert "sender.return_path_mismatch" in {f.id for f in _found(mail)[1]}
    assert _found(_mail(extra=f"Return-Path: <bounce@mailer.example.net> {CLOSED}\n")) == _found(mail)


@pytest.mark.parametrize("header", ["To", "X-Original-To"])
def test_brackets_do_not_hide_the_recipient(header):
    def mail(comment):
        return f"From: alice@example.com\n{header}: bob@example.org {comment}\n\nhttp://portal.example.net/p/bob@example.org\n".encode()

    assert "links.recipient_in_url" in {f.id for f in _found(mail(""))[1]}
    assert _found(mail(CLOSED)) == _found(mail(""))


# The sender's domain used to get lost here, without a crash.
@pytest.mark.parametrize("brackets", ["(" * 600, "(" * 600 + "x" + ")" * 600], ids=["open", "closed"])
@pytest.mark.parametrize(
    ("sender", "signal"),
    [
        ("Al <a@examp1ebank.test>", "sender.lookalike_domain"),
        ("a@examp1ebank.test", "sender.lookalike_domain"),
        ('"x\\"" <a@examp1ebank.test>', "sender.lookalike_domain"),  # the escaped quote doesn't end the name
        ("=?utf-8?b?RXhhbXBsZUJhbms=?= <a@mailer.example.net>", "sender.brand_mismatch"),  # ExampleBank
    ],
)
def test_brackets_do_not_hide_the_sender(sender, signal, brackets):
    clean = _found(f"From: {sender}\n\nhi\n".encode())
    assert [f.id for f in clean[1]] == [signal]
    assert _found(f"From: {sender} {brackets}\n\nhi\n".encode()) == clean
    assert _found(f"From: {brackets} {sender}\n\nhi\n".encode()) == clean


@pytest.mark.parametrize("charset", ["undefined", "idna", "a\0b"])
def test_an_attachment_in_a_charset_that_cannot_decode_it(charset):
    def mail(name):
        headers = "From: alice@example.com\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\nhi\n--b\n"
        part = f"Content-Type: text/plain; charset={name}\nContent-Disposition: attachment; filename=invoice.exe\n\n"
        return f"{headers}{part}".encode() + b"\xff\xfe\xfd\n--b--\n"

    assert _found(mail(charset)) == _found(mail("utf-8"))
    (attachment,) = parse(mail(charset)).attachments
    assert attachment.encoded_size == 3


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("a (b) c", "a  c"),
        ("a (b (c) d) e", "a  e"),
        ("a (b c", "a b c"),  # not closed: only the bracket goes
        ("((((a (b)", "a "),
        ('"a (b)" (c)', '"a (b)" '),  # a bracket in quotes is text
        ('"a\\" (b)" (c)', '"a\\" (b)" '),  # an escaped quote doesn't end them
        ('x (") y', "x  y"),  # a quote that isn't closed protects nothing
        ('x "; y', "x ; y"),
        ('x ((; boundary="b)"', 'x ; boundary="b)"'),
        ("a) b", "a) b"),
    ],
)
def test_comments_are_removed(header, expected):
    assert _without_comments(header) == expected


def test_mail_nested_too_deeply_is_an_error_not_a_verdict():
    # Python's email parser gives up (RecursionError). Judging the raw text instead would call real phishing clean.
    with pytest.raises(RecursionError):
        analyze(nested_email())
