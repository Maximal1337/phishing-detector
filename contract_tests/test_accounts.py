"""What each role may do and see, over HTTP: acme with an admin, an analyst and an employee, and globex next to it.
What a change ends is in test_sessions.py."""

from __future__ import annotations

import uuid

import pytest

from conftest import (AMY, GUS, IVAN, OLGA, assert_error_body, never_logged, post_json, record_fixture, request, scan_file,
                      sign_in)  # fmt: skip
from scenarios import shop_mail

RUN = uuid.uuid4().hex[:8]
SOMEBODY = str(uuid.uuid4())
TAKEN = "this name is taken; if you have just added this person, reset their password"


@pytest.fixture(scope="module")
def browsers() -> dict:
    return {name: sign_in(name) for name in (OLGA, IVAN, AMY, GUS)}


def people(browser) -> dict[str, dict]:
    """The list of accounts, by login."""
    response = request("GET", "/api/users", browser=browser)
    assert response.status == 200 and response.json()["truncated"] is False
    return {user["login"]: user for user in response.json()["users"]}


def changes(browser, user_id: str) -> list:
    """The answers to every change of one person's account."""
    return [post_json(f"/api/users/{user_id}", {"role": "admin"}, browser, method="PATCH"),
            post_json(f"/api/users/{user_id}", {"disabled": True}, browser, method="PATCH"),
            request("POST", f"/api/users/{user_id}/password", browser=browser)]  # fmt: skip


def test_the_list_holds_the_own_organisation(browsers):
    mine = people(browsers[OLGA])
    record_fixture("users", {"users": list(mine.values()), "truncated": False})  # before the tests below make people
    assert list(mine) == sorted(mine) and {"olga", "ivan", "amy"} <= set(mine)
    assert mine["amy"] == {"id": mine["amy"]["id"], "login": "amy", "role": "employee", "disabled": False, "must_change_password": False}
    assert (mine["ivan"]["role"], mine["olga"]["role"]) == ("analyst", "admin")
    theirs = people(browsers[GUS])
    assert "gus" in theirs and not {user["id"] for user in mine.values()} & {user["id"] for user in theirs.values()}


def test_only_an_admin_gets_at_the_accounts(browsers):
    amy = people(browsers[OLGA])["amy"]["id"]
    for browser, status, error in ((None, 401, "authentication required"), (browsers[AMY], 403, "not allowed"),
                                   (browsers[IVAN], 403, "not allowed")):  # fmt: skip
        create = post_json("/api/users", {"login": f"never-{RUN}", "role": "admin"}, browser)
        for response in [request("GET", "/api/users", browser=browser), create, *changes(browser, amy)]:
            assert (response.status, response.json()) == (status, {"error": error})


def test_an_admin_reaches_nobody_of_another_organisation(browsers):
    before = people(browsers[OLGA])
    for user_id in (before["amy"]["id"], SOMEBODY, before["amy"]["id"].upper(), "x", "x%22"):
        for response in changes(browsers[GUS], user_id):
            assert_error_body(response, 404)
            assert response.json() == {"error": "not found"}
    assert people(browsers[OLGA]) == before


def test_both_organisations_may_have_the_same_login(browsers):
    login = f"twin-{RUN}"
    never_logged(login)
    made = {}
    for admin, organisation in ((OLGA, "acme"), (GUS, "globex")):
        response = post_json("/api/users", {"login": f" {login.upper()} ", "role": "Employee", "organisation": "acme"}, browsers[admin])
        assert response.status == 201 and response.header("Cache-Control") == "no-store"
        never_logged(response.json()["temporary_password"])
        user = made[organisation] = response.json()["user"]
        assert user == {"id": user["id"], "login": login, "organisation": organisation, "role": "employee"}
        assert people(browsers[admin])[login]["must_change_password"] is True
        again = post_json("/api/users", {"login": login, "role": "admin"}, browsers[admin])
        assert (again.status, again.json()) == (409, {"error": TAKEN})
    assert made["acme"]["id"] != made["globex"]["id"]


def test_nobody_changes_their_own_account_here(browsers):
    olga = people(browsers[OLGA])["olga"]["id"]
    for response in changes(browsers[OLGA], olga):
        assert (response.status, response.json()) == (409, {"error": "you can't change your own account here"})
    for login, role in ((f"never:{RUN}", "admin"), (f"never-{RUN}", "owner")):
        assert_error_body(post_json("/api/users", {"login": login, "role": role}, browsers[OLGA]), 400)


def test_each_role_sees_its_part_of_the_history(browsers):
    scanned = {name: f"{name.split('@')[0]}-{RUN}.examp1ebank.test" for name in browsers}
    for name, domain in scanned.items():
        response = scan_file(shop_mail("flag", 0, domain), browser=browsers[name])
        assert (response.status, response.json()["verdict"]) == (200, "phishing")

    def rows(name: str) -> dict[str, str]:
        found = request("GET", "/api/history?limit=100", browser=browsers[name]).json()["scans"]
        return {row["sender_domain"]: row["scanned_by"] for row in found if row["sender_domain"] in scanned.values()}

    of_acme = {scanned[name]: name.split("@")[0] for name in (OLGA, IVAN, AMY)}
    assert rows(OLGA) == rows(IVAN) == of_acme
    assert rows(AMY) == {scanned[AMY]: "amy"}
    assert rows(GUS) == {scanned[GUS]: "gus"}
    # A colleague's phishing mail counts for everybody in acme, and for nobody in globex.
    for name, flagged in ((AMY, True), (GUS, False)):
        body = scan_file(shop_mail("legit", 1, scanned[IVAN]), browser=browsers[name]).json()
        assert ("history.domain_flagged" in [i["id"] for i in body["indicators"]]) is flagged, name
