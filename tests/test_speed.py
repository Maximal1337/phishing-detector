"""A mail of 200 KB must not keep the detector busy: most shapes here used to take it from 6 seconds to many minutes; the
Content-Type ones guard the cleaning of that header. The quick versions must also find exactly what the slow ones found,
so the slow ones are kept here."""

import random
import re
import time

import pytest
from helpers import nested_email

from phishing_detector.checks import common, links, sender, wording
from phishing_detector.checks.common import edit_distance, imitated_brand_domain, normalize_host
from phishing_detector.headers import _BARE_BOUNDARY, POLICY, _usual_type
from phishing_detector.parser import MAX_LINKS, MAX_RECIPIENTS, _HtmlScan, parse
from phishing_detector.scoring import analyze_static

SIZE = 200_000
LIMIT = 5  # seconds of CPU


def _mail(body="hi", *, headers="", content_type="text/plain; charset=utf-8"):
    return f"From: Alice <alice@example.com>\nSubject: Notes\n{headers}Content-Type: {content_type}\n\n{body}\n".encode()


def _fill(piece):
    return piece * (SIZE // len(piece.encode()))


def _punycode(number):
    """A label of almost 1,024 characters (Python refuses a longer one at once), another one for each number."""
    return "".join(chr(0x4E00 + number + i) for i in range(500)).encode("punycode").decode()


ADDRESSES = ", ".join(f"user{i}@example.org" for i in range(4_000))
SHAPES = {
    "a long query": _mail("http://example.com/?" + _fill("a")),
    "a long path in the evidence": _mail("http://192.0.2.7/" + _fill("a.")),
    "a long sender name": f'From: "{_fill("a")}" <alice@example.com>\n\nhi\n'.encode(),
    "blank lines before a greeting": _mail(_fill(" \n")),
    "a Proofpoint link": _mail("https://urldefense.com" + _fill("/v3/__a")),
    "open elements": _mail(_fill("<b>a"), content_type="text/html"),
    "closing tags without an element": _mail("<b>" * 30_000 + "</i>" * 25_000, content_type="text/html"),
    "List-Unsubscribe": _mail(headers=f"List-Unsubscribe: {_fill('<http://')}\n"),
    "a long host label": _mail("http://" + _fill("a") + ".test/"),
    # Different letters: encoding the same one again and again is quick.
    "a long non-ASCII host label": _mail("http://" + "".join(chr(0x4E00 + i % 20_000) for i in range(SIZE // 3)) + ".test/"),
    "short non-ASCII host labels": _mail("http://" + _fill("\ufdfa.") + "я" * 63 + ".test/"),
    "links with long xn-- labels": _mail("".join(f"http://xn--{_punycode(i)}.test/\n" for i in range(MAX_LINKS))),
    "a long host and many redirects": _mail("http://" + "a." * 40_000 + "example.com/?" + "url=http://example.com&" * 5_000),
    "recipients and tokens": _mail("http://example.com/" + "QUFBQUFBQUFBQUFB." * 7_000, headers=f"To: {ADDRESSES}\n"),
    "brackets in Content-Type": _mail(content_type="text/plain " + _fill("(")),
    "brackets in a multipart's Content-Type": _mail("--b\n\nhi\n--b--", content_type="(x) multipart/mixed; boundary=b " + _fill("(")),
    "a Content-Type without a type name": _mail(content_type="/" + _fill("a")),
    "parts with the same unusual type": _mail(
        _fill("--b\nContent-Type: (x) text / html\n\nhi\n") + "--b--", content_type="multipart/mixed; boundary=b"
    ),
    "a word after the type and many parameters": _mail(_fill("hi "), content_type="text/plain x" + "; a=b" * 10_000),
    "spaces after a parameter's charset": _mail(content_type="/; a*=" + _fill(" ") + "x"),
}


@pytest.mark.parametrize("shape", SHAPES)
def test_a_200_kb_mail_is_analyzed_in_seconds(shape):
    assert len(SHAPES[shape]) > 150_000
    started = time.process_time()
    analyze_static(SHAPES[shape])
    assert time.process_time() - started < LIMIT


@pytest.mark.parametrize("piece", ["(x)", '("', "(a", "(\\", '"', '"" ', "*= ", "*", ";boundary=", ' boundary="', "a,", "a/b "])
def test_a_200_kb_header_is_cleaned_in_seconds(piece):
    header = f"multipart/mixed (; boundary=a{_fill(piece)}#"
    started = time.process_time()
    _usual_type(_BARE_BOUNDARY.sub(r'\1"\2"', header))
    assert time.process_time() - started < LIMIT


def test_a_host_that_stays_as_written_is_tried_once():
    # IDNA refuses the empty label at the end, after about 1 ms for the rest. The checks ask for each host twice in a row.
    hosts = [f"{chr(0x4E00 + i)}.{'\ufdfa.' * 12}.example.com" for i in range(100)]
    normalize_host.cache_clear()
    analyze_static(_mail("http://example.com/?" + "".join(f"url=http://{host}&" for host in hosts)))
    assert normalize_host.cache_info().misses < len(hosts) + 10


def test_headers_are_not_kept_in_memory():
    read = POLICY.header_fetch_parse
    assert read("Subject", "hi")._parse_tree is None  # the biggest part of a header
    parse(_mail())
    assert read.cache_info().currsize == 0
    with pytest.raises(RecursionError):
        parse(nested_email())
    assert read.cache_info().currsize == 0


def test_pasted_text_keeps_at_most_200_different_links():
    pasted = parse("".join(f"www.a{i}.test\nwww.a{i}.test\n" for i in range(10_000)).encode())
    assert pasted.input_type == "body_only"
    assert [link.href for link in pasted.links] == [f"http://www.a{i}.test" for i in range(MAX_LINKS)]


def test_forged_recipients_do_not_push_out_the_real_one():
    forged = ", ".join(f"f{i}@example.net" for i in range(MAX_RECIPIENTS))
    raw = _mail("http://portal.example.com/p/bob@example.org", headers=f"Delivered-To: {forged}\nTo: bob@example.org\n")
    assert "bob@example.org" in parse(raw).to_addresses
    assert "links.recipient_in_url" in {f.id for f in analyze_static(raw).findings}
    raw = _mail("http://portal.example.com/p/bob@example.org", headers=f"To: {forged}\nDelivered-To: bob@example.org\n")
    assert "links.recipient_in_url" in {f.id for f in analyze_static(raw).findings}
    many = ", ".join(f"f{i}@example.net" for i in range(MAX_RECIPIENTS + 100))
    assert len(parse(_mail(headers=f"To: {many}\n")).to_addresses) == MAX_RECIPIENTS


# --- the same results as the slow versions -------------------------------------------------------------------------

COUNT = 200_000


def _texts(pieces, longest=12, count=COUNT):
    """Random strings of these pieces, always the same ones."""
    rng = random.Random(20261220)
    return ("".join(rng.choices(pieces, k=rng.randrange(1, longest))) for _ in range(count))


ADDRESS_PIECES = ["a", "b.", ".", "-", "+", "_", "@", "@", "%40", "%40", "example", ".org", " ", "/", "é", "\n"]


def test_address_patterns_find_the_same():
    email = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
    in_name = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
    address = re.compile(r"[\w.+-]+(?:@|%40)[\w-]+(?:\.[\w-]+)+", re.IGNORECASE)
    found = 0
    for text in _texts(ADDRESS_PIECES):
        old, new = email.search(text), links._EMAIL.search(text)
        assert (old and old[0]) == (new and new[0]), text
        old, new = in_name.search(text), sender._ADDRESS_IN_NAME.search(text)
        assert (old and old[1]) == (new and new[1]), text
        assert common.redact_addresses(text) == address.sub("[address]", text), text
        found += bool(old)
    assert found > COUNT / 100


def test_greeting_finds_the_same():
    pattern = r"^\s*hello (?:user|customer)\b"
    old = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    (new,) = [p for p in wording._COMPILED["wording.generic_greeting"][1] if "hello" in p.pattern]
    found = 0
    for text in _texts(["hello user", "Hello customer", "hello ", "users", "a", " ", "\t", "\n", "\r\n", "\u2028", "\xa0", "\x0b"]):
        phrases = [wording._phrase(m) for m in old.finditer(text)]
        assert [wording._phrase(m) for m in new.finditer(text)] == phrases, text
        found += bool(phrases)
    assert found > COUNT / 100


def test_proofpoint_links_unwrap_the_same(monkeypatch):
    # The bytes part is compared as it is written: random text is hardly ever valid base64.
    monkeypatch.setattr(links.base64, "urlsafe_b64decode", lambda text: f"<{text}>".encode())
    pattern = re.compile(r"/v3/__(?P<url>.+?)__;(?P<bytes>[^!]*)!")
    found = 0
    for text in _texts(["/v3/__", "/v3/__", "__;", "__;", "_", ";", "!", "!", "*", "**A", "Jg", "http://a.test", "/"]):
        match = pattern.search(text)
        # The same link with nothing around it, so that both ways of finding its two parts are compared.
        alone = f"/v3/__{match['url']}__;{match['bytes']}!" if match else ""
        assert links._proofpoint_v3(text) == links._proofpoint_v3(alone), text
        assert bool(links._proofpoint_v3(text)) == bool(match), text
        found += bool(match)
    assert found > COUNT / 100


class _SlowHtmlScan(_HtmlScan):
    """Looks through all open elements on every closing tag and every piece of text."""

    def handle_endtag(self, tag):
        opened = list(self._open)
        super().handle_endtag(tag)
        for i in range(len(opened) - 1, -1, -1):
            if opened[i][0] == tag:
                del opened[i:]
                break
        assert self._open == opened

    def handle_data(self, data):
        hidden = self.hidden_chars
        super().handle_data(data)
        if not self._skip and data.strip():
            assert (self.hidden_chars > hidden) == any(hides for _, hides in self._open)


def test_html_counters_agree_with_the_open_elements():
    hidden = 0
    for text in _texts(["<p>", "<div hidden>", "<b style='display:none'>", "</p>", "</div>", "</b>", "</i>", "<br>", "a", " ", "<script>", "</script>"]):
        scan = _SlowHtmlScan()
        scan.feed(text)
        scan.close()
        hidden += scan.hidden_chars > 0
    assert hidden > COUNT / 100


def test_long_labels_keep_their_host():
    def old(host):
        host = host.strip().strip(".").lower()
        try:
            return host.encode("idna").decode("ascii")
        except UnicodeError:
            return host

    # A decomposed Hangul syllable, a soft hyphen, sz (two letters in IDNA), the four dots, and plain letters.
    pieces = ["\u1112\u1161\u11ab" * 12, "e\u0301" * 15, "\u00ad" * 70, "ß", "я", "a" * 20, "b", "-", ".", "\u3002", "\uff0e", "\uff61", "\U0001f110"]
    encoded = 0
    count = COUNT // 10  # IDNA is slow; 200,000 hosts agreed as well, in a minute
    for host in _texts(pieces, longest=8, count=count):
        assert normalize_host(host) == old(host), host
        encoded += normalize_host(host).startswith("xn--")
    assert encoded > count / 100
    for hyphens in (70, 300):  # invisible, and IDNA doesn't count them
        assert imitated_brand_domain("pay" + "\u00ad" * hyphens + "pa1.test") == "paypal.com"


def test_the_length_check_never_hides_a_close_label():
    rng = random.Random(20261220)
    for _ in range(20_000):
        a, b = ("".join(rng.choices("ab", k=rng.randrange(0, 8))) for _ in range(2))
        assert edit_distance(a, b) >= abs(len(a) - len(b))
