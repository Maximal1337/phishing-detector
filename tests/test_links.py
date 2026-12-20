from urllib.parse import quote

import pytest
from helpers import parsed_email

from phishing_detector.checks import links, sender
from phishing_detector.parser import parse

# Test-only lists, so the tests use reserved names (RFC 2606) instead of real shorteners or TLDs.
TEST_LISTS = dict(shorteners=frozenset({"short.test"}), risky_tlds=frozenset({"invalid"}))


def _found(text=None, html=None):
    parsed = parsed_email(text=text, html=html)
    return {f.id: f for f in links.check(parsed, [], **TEST_LISTS)}


def _anchor(href, text="Open"):
    return f'<p><a href="{href}">{text}</a></p>'


@pytest.mark.parametrize(
    ("signal", "hit", "miss"),
    [
        ("links.ip_host", "http://203.0.113.5/login", "https://www.example.org/login"),
        ("links.lookalike_domain", "http://examp1ebank.test/login", "https://examplebank.test/login"),
        ("links.brand_in_subdomain", "http://examplebank.test.secure-login.example.net/", "https://login.examplebank.test/"),
        ("links.userinfo", "http://examplebank.test@198.51.100.9/verify", "https://examplebank.test/verify"),
        ("links.nonstandard_port", "http://login.example.net:8080/", "https://login.example.net:443/"),
        ("links.shortener", "https://short.test/a1b2", "https://example.org/a1b2"),
        ("links.risky_tld", "http://examplebank-login.invalid/", "http://examplebank-login.example/"),
        ("links.punycode", "http://xn--exmplebank-0qi.test/", "http://example.com/"),  # Cyrillic "а"
    ],
)
def test_url_signals_hit_and_miss(signal, hit, miss):
    assert signal in _found(text=f"Please visit {hit} today.")
    assert signal not in _found(text=f"Please visit {miss} today.")


def test_link_text_showing_another_domain():
    found = _found(html=_anchor("http://198.51.100.7/login", "https://examplebank.test/login"))
    assert found["links.text_href_mismatch"].evidence == ("text shows examplebank[.]test, link goes to 198[.]51[.]100[.]7",)
    assert "links.text_href_mismatch" not in _found(html=_anchor("https://examplebank.test/login", "www.examplebank.test"))
    assert "links.text_href_mismatch" not in _found(html=_anchor("http://198.51.100.7/login", "Click here"))


def test_script_and_data_urls():
    assert "links.script_scheme" in _found(html=_anchor("javascript:alert(1)"))
    assert "links.script_scheme" in _found(html=_anchor("data:text/html;base64,PGgxPmhpPC9oMT4="))
    assert "links.script_scheme" not in _found(html=_anchor("mailto:help@example.com"))


def test_password_field_in_html():
    form = '<form action="https://example.net/p"><input type="password" name="pw"></form>'
    assert "links.password_form" in _found(html=form)
    assert "links.password_form" not in _found(html='<form><input type="text" name="q"></form>')


def test_each_signal_counts_once_with_at_most_three_examples():
    text = " ".join(f"http://203.0.113.{n}/x" for n in range(1, 8))
    found = _found(text=text)
    assert list(found) == ["links.ip_host"]
    assert len(found["links.ip_host"].evidence) == 3


def test_evidence_is_defanged():
    found = _found(text="Go to http://examp1ebank.test/login?user=me now")
    evidence = found["links.lookalike_domain"].evidence[0]
    assert evidence == "examp1ebank[.]test looks like examplebank[.]test"
    ip = _found(text="http://203.0.113.5/a.php")["links.ip_host"].evidence[0]
    assert ip == "hxxp://203[.]0[.]113[.]5/a[.]php"


def test_links_in_body_only_text_are_checked_too():
    parsed = parse(b"Verify now: http://203.0.113.5/login\n")
    assert parsed.input_type == "body_only"
    assert [f.id for f in links.check(parsed, [], **TEST_LISTS)] == ["links.ip_host"]


def test_ordinary_links_raise_nothing():
    html = _anchor("https://www.example.org/news/1", "Read more") + _anchor("https://example.org/unsubscribe", "Unsubscribe")
    assert _found(html=html) == {}


# --- signals added for modern phishing (reserved names; test-only hosting list) ---

TEST_HOSTING = [("pages.test", ""), ("forms.example.com", "/forms")]


def _modern(text=None, html=None, from_="Alice <alice@example.com>", subject="Quarterly planning notes", to="bob@example.org"):
    parsed = parsed_email(text=text, html=html, from_=from_, subject=subject, to=to)
    return {f.id: f for f in links.check(parsed, [], hosting=TEST_HOSTING, **TEST_LISTS)}


def test_brand_in_the_path_of_another_domain():
    assert "links.brand_in_path" in _modern(text="See http://files.example.net/examplebank/login now")
    assert "links.brand_in_path" not in _modern(text="See https://examplebank.test/examplebank/login now")
    assert "links.brand_in_path" not in _modern(text="See http://files.example.net/reports/2026 now")


def test_brand_named_but_no_link_to_it():
    found = _modern(text="Your ExampleBank account needs attention: http://portal.example.net/start")
    assert found["links.brand_link_mismatch"].evidence == ("names examplebank, links go elsewhere",)
    assert "links.brand_link_mismatch" not in _modern(text="Your ExampleBank account: https://examplebank.test/start")
    assert "links.brand_link_mismatch" not in _modern(text="Your ExampleBank statement is ready.")  # no links at all
    assert "links.brand_link_mismatch" not in _modern(text="News: http://portal.example.net/", from_="E <a@examplebank.test>")


def test_recipient_address_in_a_link():
    plain = _modern(text="Log in: http://portal.example.net/login?user=bob@example.org")
    assert plain["links.recipient_in_url"].evidence == ("link to portal[.]example[.]net",)  # host only, never the address
    encoded = "Ym9iQGV4YW1wbGUub3Jn"  # base64 of the recipient's address
    assert "links.recipient_in_url" in _modern(text=f"Log in: http://portal.example.net/start#{encoded}")
    assert "links.recipient_in_url" in _modern(text="Log in: http://portal.example.net/p?e=bob%40example.org")
    assert "links.recipient_in_url" not in _modern(text="Log in: http://portal.example.net/login?lang=en")


def test_recipient_address_in_subscription_links_is_not_a_signal():
    for label in ("Unsubscribe", "Opt out", "Update your preferences", "Manage subscription"):
        html = _anchor("https://news.example.org/u/a1?email=bob%40example.org", label)
        assert "links.recipient_in_url" not in _modern(html=html)
    listed = "https://news.example.org/u/a1?email=bob%40example.org"
    parsed = parsed_email(text=f"Leave the list: {listed}", to="bob@example.org", list_unsubscribe=f"<{listed}>")
    assert "links.recipient_in_url" not in {f.id for f in links.check(parsed, [], hosting=TEST_HOSTING, **TEST_LISTS)}
    # The URL is the sender's choice: neither its path nor its query excludes it.
    assert "links.recipient_in_url" in _modern(html=_anchor("http://portal.example.net/unsubscribe/?u=bob@example.org", "Verify account"))
    assert "links.recipient_in_url" in _modern(text="http://portal.example.net/unsubscribe?user=bob@example.org")
    assert "links.recipient_in_url" in _modern(text="http://portal.example.net/login?next=unsubscribe&user=bob@example.org")


def _safelinks(url):
    return "https://eur01.safelinks.protection.outlook.com/?url=" + quote(url, safe="") + "&data=05%7C02%7Cbob%40example.org%7C0"


def _proofpoint_v2(url):
    return "https://urldefense.proofpoint.com/v2/url?u=" + quote(url, safe="").replace("%", "-").replace("/", "_") + "&d=DwMF&c=x"


def test_unwraps_link_protection_statically():
    target = "https://www.example.org/docs?a=1&b=2"
    assert links.unwrap(_safelinks(target)) == target
    assert links.unwrap(_proofpoint_v2(target)) == target
    # Proofpoint v3: "*" marks replaced characters, stored base64-encoded after "__;".
    v3 = "https://urldefense.com/v3/__https://www.example.org/docs?a=1*b=2__;Jg!!x!y$"
    assert links.unwrap(v3) == target
    assert links.unwrap(_safelinks(_proofpoint_v2(target))) == target  # nested
    assert links.unwrap("https://www.example.org/?url=https%3A%2F%2Fexample.net") == "https://www.example.org/?url=https%3A%2F%2Fexample.net"


@pytest.mark.parametrize("wrap", [_safelinks, _proofpoint_v2])
def test_checks_run_on_the_wrapped_link(wrap):
    phishing = {
        "links.ip_host": "http://192.0.2.10/login",
        "links.lookalike_domain": "https://examp1ebank.test/login",
        "links.abused_hosting": "https://secure-login.pages.test/",
    }
    for signal, url in phishing.items():
        assert signal in _modern(text=f"See {wrap(url)}"), signal
    clean = _modern(text=f"See {wrap('https://www.example.org/docs')}")
    assert not clean, clean  # no redirect, no address, nothing else
    assert "links.redirect_param" in _modern(text="See https://click.example.net/?url=https%3A%2F%2Fwww.example.org%2Fdocs")


def test_redirect_parameters_and_amp():
    found = _modern(text="Open http://www.example.com/url?q=http://evil.example.net/login&sa=D")
    assert found["links.redirect_param"].evidence == ("www[.]example[.]com forwards to evil[.]example[.]net",)
    assert "links.redirect_param" in _modern(text="Open https://track.example.org/c?redirect=https%3A%2F%2Fevil.example.net%2F")
    assert "links.redirect_param" in _modern(text="Open https://example-com.cdn.ampproject.org/c/s/evil.example.net/")
    # A tracker that forwards to its own site, and a search link, are not redirects to elsewhere.
    assert "links.redirect_param" not in _modern(text="Open https://click.example.org/t?url=https://www.example.org/article")
    assert "links.redirect_param" not in _modern(text="Open https://search.example.com/find?q=http://example.net/")


def test_abused_hosting_and_form_services():
    assert _modern(text="Open https://secure-login.pages.test/")["links.abused_hosting"].evidence == ("secure-login[.]pages[.]test",)
    assert "links.abused_hosting" in _modern(text="Open https://forms.example.com/forms/d/e/abc/viewform")
    assert "links.abused_hosting" in _modern(text="Open https://gateway.example.net/ipfs/bafybeigdyrzt5")
    assert "links.abused_hosting" not in _modern(text="Open https://forms.example.com/calendar")
    assert "links.abused_hosting" not in _modern(text="Open https://www.example.org/")


def test_call_to_action_link_text():
    assert _modern(html=_anchor("https://portal.example.net/", "Sign in now"))["links.cta_text"].evidence == ('"sign in"',)
    assert "links.cta_text" in _modern(html=_anchor("https://portal.example.net/", "View shared document"))
    assert "links.cta_text" in _modern(html=_anchor("https://portal.example.net/", "Verify your account"))
    assert "links.cta_text" not in _modern(html=_anchor("https://portal.example.net/", "Read the full article"))
    long_text = "Sign in to the conference wiki to find the slides from every talk of the day"
    assert "links.cta_text" not in _modern(html=_anchor("https://portal.example.net/", long_text))


def test_github_pages_is_github_not_a_lookalike():
    parsed = parsed_email(text="The GitHub docs: https://project.github.io/guide", to="bob@example.org")
    ids = {f.id for f in links.check(parsed, [])}  # the shipped brand list
    assert not ids & {"links.lookalike_domain", "links.brand_link_mismatch"}
    assert "links.abused_hosting" in ids  # still free hosting, with its own small weight


def test_evidence_never_shows_an_address_but_the_signal_stays():
    for url in ("http://192.0.2.10/login?user=bob@example.org", "http://192.0.2.10/p/bob%40example.org#x"):
        found = _modern(text=f"Log in: {url}")
        assert "links.recipient_in_url" in found
        evidence = " ".join(found["links.ip_host"].evidence)
        assert "[address]" in evidence and "bob" not in evidence
    trick = _modern(text="Log in: http://examplebank.test@192.0.2.10/login")["links.userinfo"].evidence[0]
    assert "examplebank[.]test[@]192" in trick  # the userinfo trick itself stays visible


# --- URLs that urlsplit refuses ---


def _link(url, source):
    return _found(text=f"See {url} today.") if source == "text" else _found(html=_anchor(url))


@pytest.mark.parametrize(
    ("source", "broken", "clean"),
    [
        ("text", "http://192.0.2.7[1]", "http://192.0.2.7"),
        ("text", "http://192.0.2.7\uff1a", "http://192.0.2.7"),  # a full-width colon
        ("text", "http://example.com\uff0fMail\uff1ainfo@example.org", "http://example.com"),  # punctuation, not a user name
        ("text", "http://[2001:db8::1]", "http://[2001:db8::1]/"),
        ("text", "http://admin@[2001:db8::1]", "http://admin@[2001:db8::1]/"),
        ("text", "http://[2001:db8::1][1]", "http://[2001:db8::1]/"),
        ("text", "(http://192.0.2.7)[1]", "http://192.0.2.7"),  # punctuation in front of the cut goes too
        ("text", "http://192.0.2.7,[1]", "http://192.0.2.7"),
        ("text", "(http://192.0.2.7)\uff1ax", "http://192.0.2.7"),
        ("text", "(http://example.com)[1]", "http://example.com"),
        ("text", "http://192.0.2[.]7/login", "http://192.0.2.7/login"),  # written so that nobody clicks on it
        ("text", "[http://example.com](http://192.0.2.7/login)", "http://192.0.2.7/login"),  # Markdown: two links
        ("text", "http://example.com[http://192.0.2.7/login]", "http://192.0.2.7/login"),
        ("text", "[http://example.com](mailto:info@example.org)", "http://example.com"),
        ("html", "http://[2001:db8::1][1]", "http://[2001:db8::1]/"),
        # The user name's "@", the path and the parameters survive the repair.
        ("html", "http://a@192.0.2.7[1]/", "http://a@192.0.2.7/"),
        ("html", "http://a[b@192.0.2.7/?url=http://portal.example.net/", "http://a@192.0.2.7/?url=http://portal.example.net/"),
        ("text", "http://192.0.2.7[1]/?url=http://portal.example.net/", "http://192.0.2.7/?url=http://portal.example.net/"),
        ("text", "http://192.0.2.7[1]?x=a@example.org", "http://192.0.2.7?x=a@example.org"),
        ("html", "http://a[b@192.0.2.7/", "http://a@192.0.2.7/"),
        ("html", "http:/\n/a[b@192.0.2.7/", "http://a@192.0.2.7/"),  # browsers drop the line break
        ("html", "http://a\uff1ab@[2001:db8::1]/", "http://a@[2001:db8::1]/"),
        ("html", "http://192.0.2.7:8080\ufe55/x", "http://192.0.2.7:8080/x"),  # a small colon; the port stays
        ("html", "javascript://[x", "javascript:alert(1)"),
    ],
)
def test_a_broken_url_is_judged_like_the_clean_one(source, broken, clean):
    expected = set(_link(clean, source))
    assert set(_link(broken, source)) == expected
    if source == "html" and broken.startswith("http://"):  # the same inside a link-protection wrapper
        for wrap in (_safelinks, _proofpoint_v2):
            assert set(_link(wrap(broken), source)) == expected
    assert expected or "example.com" in clean


@pytest.mark.parametrize(
    ("source", "url", "signal", "shown"),
    [
        ("text", "http://192.0.2.7/x[1]", "links.ip_host", "hxxp://192[.]0[.]2[.]7/x[1"),
        ("text", "http://[2001:db8::1]/x", "links.ip_host", "hxxp://[2001:db8::1]/x"),
        ("text", "http://a@192.0.2.7\uff1a", "links.userinfo", "hxxp://a[@]192[.]0[.]2[.]7"),
        ("html", "javascript:alert(1)", "links.script_scheme", "javascript:alert(1)"),
    ],
)
def test_the_evidence_shows_the_link(source, url, signal, shown):
    assert _link(url, source)[signal].evidence == (shown,)


@pytest.mark.parametrize("broken", ["(http://examplebank.test)[1]", "http://examplebank[.]test/login"])
def test_a_brand_is_no_lookalike_of_itself_after_the_repair(broken):
    assert "links.lookalike_domain" not in _link(broken, "text")


def test_links_that_were_never_broken_stay_as_they_are():
    # A bracket after the host, an address in a parameter, and a wrapper around something that is no http link.
    assert _link("http://example.com/](http://192.0.2.7/login)", "text") == {}
    assert _link("http://example.com/?url=http://[2001:db8::1]", "text") == {}
    assert set(_found(html=_anchor(_safelinks("ht\ttps://[x]/"), "Sign in"))) == {"links.cta_text", "links.recipient_in_url"}
    folded = "https://urldefense.com/v3/__http://192.0.2.7/\na__;!!x!y$"
    assert links.unwrap(folded) == folded


@pytest.mark.parametrize("url", ["http://[bad/login", "http://[[url]]", "http://[UNSUB]"])
@pytest.mark.parametrize("source", ["text", "html"])
def test_a_url_without_a_usable_host_is_skipped(url, source):
    assert _link(url, source) == {}
    parsed = parse(b"From: a@example.com\n\n" + f"{url} http://192.0.2.7/".encode())
    assert [f.id for f in links.check(parsed, [], **TEST_LISTS)] == ["links.ip_host"]  # the rest of the mail still counts


def test_every_look_alike_of_a_delimiter_ends_the_host():
    signs = [chr(c) for c in range(0x80, 0x110000) if links._splits_a_host(chr(c))]
    assert len(signs) == 19
    for sign in signs:
        assert "links.ip_host" in _found(text=f"See http://192.0.2.7{sign} today."), hex(ord(sign))


def test_punycode_with_numbers_too_big_to_decode():
    host = "xn--999999999999999999a.test"
    assert set(_found(text=f"See http://{host}/ today.")) == {"links.punycode"}
    parsed = parsed_email(from_=f"Alice <alice@{host}>")
    assert [f.id for f in sender.check(parsed, [])] == ["sender.punycode"]
