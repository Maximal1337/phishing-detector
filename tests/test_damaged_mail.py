"""Mail with a damaged or unusual header: it must not crash the scan, and it must not hide anything either.

Every damaged mail here gets the findings of the same mail without the damaged piece. The body is phishing in
base64, so a body that goes unread shows up at once as missing findings.
"""

from base64 import encodebytes

import pytest
from helpers import nested_email

from phishing_detector.headers import without_comments
from phishing_detector.parser import parse
from phishing_detector.scoring import analyze, analyze_static

TEXT = b"Your account is suspended. Verify your password at http://192.0.2.7/login immediately.\n"
BODY = encodebytes(TEXT)
OPEN = "(" * 1_000
CLOSED = "(" * 1_000 + "x" + ")" * 1_000


def _mail(content_type="text/plain", *, encoding="base64", from_="Alice <alice@example.com>", extra="", body=BODY):
    headers = f"From: {from_}\nTo: bob@example.org\nSubject: Notes\n{extra}"
    return f"{headers}Content-Type: {content_type}\nContent-Transfer-Encoding: {encoding}\n\n".encode() + body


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
    "capitals and a word after the type": (_mail("TEXT/HTML x"), _mail("text/html")),
    "a slash and a semicolon in a comment": (_mail("(a/b;c) text/html"), _mail("text/html")),
    "a slash in a comment after a multipart type": (_multipart("multipart/mixed (a/b); boundary=b"), _multipart()),
    "a quote in a comment": (_multipart('multipart/mixed (5" x); boundary="b"; x*'), _multipart()),
    "a comment in the boundary": (_multipart("multipart/mixed; boundary=b(c)x; y*"), _multipart()),
    "an unusable charset of the quoted boundary": (_multipart("multipart/mixed; boundary*=\"undefined''b\""), _multipart()),
    "a boundary in two sections": (_multipart("multipart/mixed; boundary*0=a; boundary*1=b; x*", boundary="ab"), _multipart()),
    "a section number and open brackets": (_multipart(f"multipart/mixed; boundary*1111=b {OPEN}"), _multipart()),
    "a parameter without a value and open brackets": (_mail(f"text/plain; charset*{OPEN}"), _mail()),
    "the same with two stars": (_mail(f"text/plain; charset**{OPEN}"), _mail()),
    "open brackets between two words": (_mail(encoding=f"base64{OPEN}x"), _mail()),
    "a lone quote between two words": (_mail(encoding=f'{CLOSED}base64"x'), _mail()),
    "a type in quotes": (_multipart('"multipart/mixed"; boundary=b'), _multipart()),
    "both halves in quotes and open brackets": (_mail(f'"text"/"html" {OPEN}'), _mail("text/html")),
    "a semicolon before the type and open brackets": (_mail(f"; text/html {OPEN}"), _mail("text/html")),
    "an empty boundary before the boundary": (_multipart("multipart/mixed(\\))boundary; boundary=b("), _multipart()),
    # To the library these two are text/plain, with the brackets and without them.
    "two slashes and open brackets": (_mail(f"application/x(c)/y {OPEN}"), _mail()),
    "a semicolon before an image and open brackets": (_mail(f"(c); image/png {OPEN}"), _mail()),
    # One open bracket doesn't crash the library, but it takes all after it for a comment.
    "one open bracket before the boundary": (_multipart("multipart/mixed (; boundary=b"), _multipart()),
    "one open bracket before the sender": (_mail(from_="( Alice <alice@example.com>"), _mail()),
    "one open bracket after the encoding": (_mail(encoding="base64(x"), _mail()),
    "one open bracket after the boundary": (_multipart("multipart/mixed; boundary=b(x"), _multipart()),
    "one open bracket before a name": (_mail("text/plain; (; name=x"), _mail()),  # with the name it would be an attachment
}
# A boundary without quotes, though it has a sign that needs them.
for _boundary in ("----=_Part_1", "a/b", "a:b", "a?b", "a'b", "a*b", "a@b", "a,b", "a=="):
    DAMAGED |= {
        f"the boundary {_boundary}": (_multipart(f"multipart/mixed; boundary={_boundary}", boundary=_boundary), _multipart()),
        f"the boundary {_boundary} after a quoted string": (
            _multipart(f'multipart/related; type="text/html"; boundary={_boundary}; x=y', boundary=_boundary),
            _multipart(),
        ),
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
    assert _found(_mail("application/x/y")) == _found(_mail())  # two slashes are text/plain to the library
    assert _found(_mail("multipart/mixed (a/b); boundary=none")) == _found(_mail())  # the same, and there are no parts
    assert _found(_multipart("multipart/mixed; boundary=b,")) == _found(_multipart())
    assert _found(_multipart("multipart/mixed; boundary=a=b,", boundary="a=b")) == _found(_multipart())
    quoted = 'multipart/mixed; x="; boundary=a=b"; boundary=b'
    assert _found(_multipart(quoted)) == _found(_multipart())


@pytest.mark.parametrize(
    "content_type",
    [f'multipart/mixed (5" x) {"(" * 600}; boundary="b"', 'multipart/mixed; boundary="a*12345"; x*', "; Multipart/mixed; x*"],
)
def test_a_multipart_whose_parts_stay_hidden_is_an_error_not_a_verdict(content_type):
    boundary = "b" if '"b"' in content_type else "a*12345"
    with pytest.raises((RecursionError, IndexError)):
        analyze(_multipart(content_type, boundary=boundary))


def test_a_header_the_library_reads_never_becomes_an_error():
    # The type stands in quotes. Written the usual way it would be text/html with brackets that crash the library.
    analyze(_mail(f'"text/html {CLOSED}"'))


def test_a_quote_between_two_comments_is_read_as_the_library_reads_it():
    assert _found(_mail(encoding=f'{CLOSED}"{CLOSED} base64 (")')) == _found(_mail(encoding='(x)"(x) base64 (")'))


def test_a_type_with_a_slash_in_a_comment_is_still_html():
    form = encodebytes(b'<form><input type="password"></form>')
    assert "links.password_form" in {f.id for f in _found(_mail("text/html", body=form))[1]}
    assert _found(_mail("text/html (a/b)", body=form)) == _found(_mail("text/html", body=form))


def test_an_unusual_type_keeps_its_charset():
    body = encodebytes(TEXT.decode().encode("utf-16"))
    assert _found(_mail("text / html; charset=utf-16", body=body)) == _found(_mail("text/html; charset=utf-16", body=body))
    body = encodebytes("ver\u200bify\n".encode())
    clean = _found(_mail("text/plain; charset=utf-8", body=body))
    assert clean[1] and _found(_mail("text/plain charset=utf-8", body=body)) == clean


@pytest.mark.parametrize("second", ["application/", "image/@"])
def test_a_type_without_its_second_half_does_not_stop_the_scan(second):
    part = f'--b\nContent-Type: {second}; x="text/plain"\n\nhi\n--b--\n'.encode()
    assert analyze(_multipart().replace(b"--b--\n", part)).score == 80


@pytest.mark.parametrize("disposition", ['attachment (; filename="invoice.exe"', "attachment; filename=invoice.exe(x"])
def test_an_open_bracket_does_not_hide_the_name_of_an_attachment(disposition):
    def mail(value):
        part = f"--b\nContent-Type: application/octet-stream\nContent-Disposition: {value}\n\nMZ\n--b--\n"
        return f"From: alice@example.com\nContent-Type: multipart/mixed; boundary=b\n\n{part}".encode()

    clean = {f.id for f in _found(mail("attachment; filename=invoice.exe"))[1]}
    assert clean and {f.id for f in _found(mail(disposition))[1]} == clean


@pytest.mark.parametrize("extra", ["", "Content-Disposition: attachment\n"], ids=["named", "attachment"])
@pytest.mark.parametrize(
    "damaged",
    ['"text/html"; name="a.pdf.exe"', '"text/html"; name=a.pdf.exe', f"text/html name=a.pdf.exe {OPEN}", "text/html name=a.pdf.exe; x*"],
    ids=["quotes", "quotes, a bare name", "open brackets", "a parameter without a value"],
)
def test_a_damaged_type_does_not_hide_the_name_of_an_attachment(damaged, extra):
    clean = _found(_mail("text/html; name=a.pdf.exe", extra=extra))
    assert "attach.double_extension" in {f.id for f in clean[1]}
    assert _found(_mail(damaged, extra=extra)) == clean


def test_an_attachment_called_a_multipart_is_still_compared_with_its_name():
    # Two slashes: the library alone calls it text/plain, and no parts are found.
    attached = "Content-Disposition: attachment; filename=a.pdf.exe\n"
    clean = _found(_mail(extra=attached))
    assert "attach.type_mismatch" in {f.id for f in clean[1]}
    assert _found(_mail("multipart/mixed boundary=a/b", extra=attached)) == clean


@pytest.mark.parametrize(
    "content_type",
    ["(x) message/rfc822", "message / rfc822", '"message/rfc822"', "(x) message/rfc822; name=a.eml", f"; message/rfc822 {OPEN}"],
    ids=["a comment", "spaces", "quotes", "a name", "a semicolon and open brackets"],
)
def test_a_forwarded_mail_is_read(content_type):
    clean = _found(_mail("message/rfc822", encoding="7bit", body=_mail()))
    assert clean[1]
    assert _found(_mail(content_type, encoding="7bit", body=_mail())) == clean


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


def test_brackets_glued_to_the_sender_do_not_change_the_domain():
    assert _found(b"From: a@examp1ebank.test" + b"(" * 600 + b" Bank\n\nhi\n")[0] == "examp1ebank.test"
    assert _found(b"From: ( a@examp1ebank.test\n\nhi\n")[0] == "examp1ebank.test"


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
        ("a (b) c", "a   c"),
        ("a (b (c) d) e", "a   e"),
        ("a(b)c", "a c"),  # the words on both sides don't grow together
        ("a (b \\) c) d", "a   d"),  # an escaped bracket doesn't end a comment
        ('a (5" b) c', "a   c"),  # a quote in a comment is text
        ("a (b c", "a  b c"),  # not closed: only the bracket goes
        ("((((a (b)", "    a  "),
        ('"a (b)" (c)', '"a (b)"  '),  # a bracket in quotes is text
        ('"a\\" (b)" (c)', '"a\\" (b)"  '),  # an escaped quote doesn't end them
        ('x "; y', "x  ; y"),  # a quote that isn't closed protects nothing
        ('x ((; boundary="b)"', 'x   ; boundary="b)"'),
        ("a) b", "a) b"),
    ],
)
def test_comments_are_removed(header, expected):
    assert without_comments(header) == expected


def test_mail_nested_too_deeply_is_an_error_not_a_verdict():
    # Python's email parser gives up (RecursionError). Judging the raw text instead would call real phishing clean.
    with pytest.raises(RecursionError):
        analyze(nested_email())
