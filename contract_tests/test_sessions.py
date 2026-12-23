"""Signing in and out over HTTP, with the API, its second instance (api-b) and the stand-in for Cognito.

Most of it asks whether what ended is really over: a copy of the cookies, made before, is tried once the access token
must be refreshed (ACCESS_TOKEN_MAX_AGE, 30 s in compose.test.yml). All the changes are made first, then the tests
wait once.

    SESSIONS=all       everything but the restart; leaves a browser's cookies for the next phase
    SESSIONS=restarted scripts/contract.sh has made both instances again: the same cookies still work
"""

from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import pytest

from accounts import first_sign_in, make_person, new_password
from conftest import (ACCESS, CLEARED, OLGA, REFRESH, RESULTS, SAMPLES, Browser, assert_security_headers, never_logged,
                      password_of, post_json, request, scan_file, sign_in)  # fmt: skip
from scenarios import shop_mail

PHASE = os.environ.get("SESSIONS")
pytestmark = pytest.mark.skipif(not PHASE, reason="run by scripts/contract.sh with SESSIONS set")
everything = pytest.mark.skipif(PHASE != "all", reason="not in this phase")
API_B = urlsplit(os.environ.get("TARGET_B_URL", "http://api-b:8000"))
WINDOW = 35  # the access token's 30 s, and a little more
KEPT = RESULTS / "browser.json"
EVENTS = RESULTS / "events-sessions.json"
RUN = uuid.uuid4().hex[:8]


def me(browser: Browser, **options):
    return request("GET", "/api/session", browser=browser, **options)


def expect_line(request_id: str, **fields) -> None:
    """check_logs.py --events: the `request` line of this request has these fields."""
    lines = json.loads(EVENTS.read_text()) if EVENTS.exists() else []
    EVENTS.write_text(json.dumps([*lines, {"event": "request", "request_id": request_id, **fields}]))


def change_password(browser: Browser, current: str, chosen: str):
    return post_json("/api/session/password", {"current": current, "new": chosen}, browser, method="PUT")


# --- one sign-in -------------------------------------------------------------------------------------------------------


@everything
def test_the_cookies_and_who_i_am():
    browser = Browser()
    ids = {"X-Request-Id": f"sign-in-{RUN}"}
    response = post_json("/api/session", {"name": " OLGA@Acme ", "password": password_of(OLGA)}, browser, headers=ids)
    assert response.status == 200 and response.set_cookies == [
        f"{name}={browser.cookies[name]}; Path=/; Secure; HttpOnly; SameSite=Strict" for name in (ACCESS, REFRESH)]  # fmt: skip
    person = response.json()["user"]
    assert person == {"id": person["id"], "login": "olga", "organisation": "acme", "role": "admin"}
    assert str(uuid.UUID(person["id"])) == person["id"]
    assert_security_headers(response, request_id=f"sign-in-{RUN}")
    others = {name: value for name, value in response.headers.items() if name != "set-cookie"}
    assert "eyJ" not in response.body.decode() + str(others)  # how every token begins
    assert me(browser).json() == response.json()
    scan = scan_file((SAMPLES / "legit_receipt.eml").read_bytes(), browser=browser, headers={"X-Request-Id": f"scan-{RUN}"})
    assert scan.status == 200
    ends = request("DELETE", "/api/session", browser=browser, headers={"X-Request-Id": f"sign-out-{RUN}"})
    assert (ends.status, ends.json(), ends.set_cookies) == (200, {"status": "signed out"}, CLEARED)
    for what in ("sign-in", "scan", "sign-out"):
        expect_line(f"{what}-{RUN}", org="acme", user_sub=person["id"])


@everything
@pytest.mark.parametrize("name", [OLGA, f"nobody-{RUN}@acme", f"olga@nowhere-{RUN}", "olga", ""])
def test_a_wrong_password_and_an_unknown_name_look_the_same(name):
    if RUN in name:
        never_logged(name.split("@")[RUN in name.split("@")[1]])
    response = post_json("/api/session", {"name": name, "password": "not the password"}, None)
    assert (response.status, response.json()) == (
        401, {"error": "wrong name or password; after 5 wrong passwords an account is locked for up to 15 minutes"})  # fmt: skip
    assert not response.set_cookies and response.header("WWW-Authenticate") is None


@everything
def test_only_a_small_json_body_from_this_site():
    data = {"name": OLGA, "password": password_of(OLGA)}
    assert post_json("/api/session", data, None, headers={"Content-Type": "text/plain"}).status == 415
    assert post_json("/api/session", data, None, headers={"Sec-Fetch-Site": "cross-site"}).status == 403
    assert post_json("/api/session", {**data, "padding": "x" * 4096}, None).status == 413
    assert post_json("/api/session", [data], None).status == 400


# --- what ends, and when -----------------------------------------------------------------------------------------------


@dataclass
class Case:
    """A person signed in twice; what happened to the first browser, and copies of both browsers' cookies from before."""

    name: str
    password: str
    admin: Browser
    first: Browser = field(init=False)
    copies: list[Browser] = field(init=False)
    later: list = field(init=False)

    def __post_init__(self):
        self.first = sign_in(self.name, self.password)
        self.copies = [self.first.copy(), sign_in(self.name, self.password)]

    def changed_by_the_admin(self, method: str, rest: str = "", **change) -> dict:
        """An admin's call on this person's account, and what its log line must say."""
        user_id, request_id = me(self.first).json()["user"]["id"], f"account-{uuid.uuid4().hex}"
        response = post_json(f"/api/users/{user_id}{rest}", change, self.admin, method, {"X-Request-Id": request_id})
        assert response.status == 200, (response.status, response.json())
        expect_line(request_id, org="acme", user_sub=me(self.admin).json()["user"]["id"], target_user_sub=user_id, **change)
        return response.json()


def sign_out(case: Case) -> None:
    response = request("DELETE", "/api/session", browser=case.first)
    assert (response.status, response.set_cookies) == (200, CLEARED)


def own_change(case: Case) -> None:
    chosen = new_password()
    response = change_password(case.first, case.password, chosen)
    assert (response.status, response.json(), response.set_cookies) == (200, {"status": "password changed"}, CLEARED)
    old = post_json("/api/session", {"name": case.name, "password": case.password}, None)
    assert old.status == 401
    sign_in(case.name, chosen)


def wrong_current_password(case: Case) -> None:
    response = change_password(case.first, "not the password", new_password())
    assert (response.status, response.json()) == (401, {"error": "the current password is wrong, sign in again"})
    assert response.set_cookies == CLEARED


def disabled(case: Case) -> None:
    case.changed_by_the_admin("PATCH", disabled=True)
    assert post_json("/api/session", {"name": case.name, "password": case.password}, None).status == 401
    case.changed_by_the_admin("PATCH", disabled=False)
    sign_in(case.name, case.password)  # and still no earlier session comes back


def reset(case: Case) -> None:
    temporary = case.changed_by_the_admin("POST", "/password")["temporary_password"]
    assert post_json("/api/session", {"name": case.name, "password": case.password}, None).status == 401
    first_sign_in(case.name, temporary, "employee")


def no_admin_any_more(case: Case) -> None:
    case.changed_by_the_admin("PATCH", role="employee")
    read = request("GET", "/api/users", browser=case.first)
    assert read.status == 200  # the old token still reads, until it is stale
    write = post_json("/api/users", {"login": f"never-{RUN}", "role": "admin"}, case.first)
    assert (write.status, write.json(), write.set_cookies) == (401, {"error": "authentication required"}, CLEARED)
    assert me(sign_in(case.name, case.password)).json()["user"]["role"] == "employee"


CASES = {"sign_out": sign_out, "own_change": own_change, "wrong_current_password": wrong_current_password,
         "disabled": disabled, "reset": reset, "no_admin_any_more": no_admin_any_more}  # fmt: skip
LOGINS = dict(zip(CASES, ("igor", "ingrid", "gleb", "yuri", "oksana", "tanya"), strict=True))


@pytest.fixture(scope="module")
def cases() -> dict[str, Case]:
    """Every case, after its change and the wait; `later` holds what the two copies then get, from api-b."""
    made, admin = {}, sign_in(OLGA)
    for what, change in CASES.items():
        name = f"{LOGINS[what]}@acme"
        password = make_person(admin, name, "admin" if what == "no_admin_any_more" else "employee")
        case = made[what] = Case(name, password, admin)
        change(case)
        for copy in case.copies:  # the change is not seen before the access token must be refreshed
            assert me(copy.copy()).status == 200, what
    time.sleep(WINDOW)
    for case in made.values():
        case.later = [me(copy, target=API_B) for copy in case.copies]
    return made


@everything
@pytest.mark.parametrize("what", [what for what in CASES if what != "sign_out"])
def test_every_copy_of_the_cookies_ends(cases, what):
    for response in cases[what].later:
        assert (response.status, response.json()) == (401, {"error": "authentication required"})
        assert response.set_cookies == CLEARED


@everything
def test_a_sign_out_ends_only_that_browser(cases):
    ended, other = cases["sign_out"].later
    assert (ended.status, ended.set_cookies) == (401, CLEARED)
    assert other.status == 200 and [text.partition("=")[0] for text in other.set_cookies] == [ACCESS]  # refreshed
    assert me(cases["sign_out"].copies[1]).status == 200


# --- two instances -----------------------------------------------------------------------------------------------------


@everything
def test_the_second_instance_shares_the_sign_in_the_history_and_the_cache():
    browser = sign_in(OLGA)
    assert me(browser, target=API_B).json() == me(browser).json()
    domain = f"shared-{RUN}.examp1ebank.test"  # a lookalike: its phishing mail flags the domain
    flag = shop_mail("flag", 0, domain)
    assert scan_file(flag, browser=browser).json()["cached"] is False
    rows = request("GET", "/api/history?limit=1", browser=browser, target=API_B).json()["scans"]
    assert rows[0]["sender_domain"] == domain
    assert scan_file(flag, browser=browser, target=API_B).json()["cached"] is True
    later = scan_file(shop_mail("legit", 1, domain), browser=browser, target=API_B).json()
    assert "history.domain_flagged" in [i["id"] for i in later["indicators"]]
    KEPT.write_text(json.dumps(browser.cookies))


@pytest.mark.skipif(PHASE != "restarted", reason="not in this phase")
def test_the_same_cookies_work_after_both_instances_were_made_again():
    browser = Browser(json.loads(KEPT.read_text()))
    assert me(browser).status == 200
    assert me(browser, target=API_B).status == 200
