"""The people of a run. The first-admin job has made each organisation's first admin with a temporary password
(compose.test.yml). This signs each of them in with it and an own password, made up here, in the same call, as the
sign-in page does; then acme's admin makes an analyst and an employee, who do the same. The names and passwords go into
RESULTS_DIR/accounts.json, for the phases that follow.

scripts/contract.sh runs it once after every start of the stand-in for Cognito, which keeps people only in memory.
"""

from __future__ import annotations

import json
import secrets
import sys

from conftest import ACCESS, AMY, GUS, IVAN, OLGA, REFRESH, RESULTS, Browser, never_logged, post_json, request, sign_in

TEMPORARY = "ci-only-first-password"  # ORG_ADMIN_PASSWORD in compose.test.yml


def new_password() -> str:
    """Never the same, and with a colon, a space and letters that are not ASCII: a password is any text."""
    return f"{secrets.token_urlsafe(18)}: pässwörd €"


def first_sign_in(name: str, temporary: str, role: str) -> str:
    """Signs in with the temporary password and an own one, which it returns."""
    browser, own = Browser(), new_password()
    never_logged(name.split("@")[0], temporary, own)
    typed = {"name": name, "password": temporary}
    first = post_json("/api/session", typed, browser)
    assert (first.status, first.json()) == (200, {"new_password_required": True}) and not browser.cookies, first.status
    chosen = post_json("/api/session", {**typed, "new_password": own}, browser)
    assert chosen.status == 200 and set(browser.cookies) == {ACCESS, REFRESH}, chosen.status
    assert chosen.json()["user"]["role"] == role
    assert post_json("/api/session", typed, None).status == 401, "the temporary password still works"
    assert request("DELETE", "/api/session", browser=browser).status == 200
    return own


def make_person(admin: Browser, name: str, role: str) -> str:
    """Somebody new in the admin's organisation, who has chosen a password already; returns it."""
    made = post_json("/api/users", {"login": name.split("@")[0], "role": role}, admin)
    assert made.status == 201, (made.status, made.json().get("error"))
    return first_sign_in(name, made.json()["temporary_password"], role)


def main() -> int:
    accounts = {name: first_sign_in(name, TEMPORARY, "admin") for name in (OLGA, GUS)}
    admin = sign_in(OLGA, accounts[OLGA])
    accounts |= {name: make_person(admin, name, role) for name, role in ((IVAN, "analyst"), (AMY, "employee"))}
    (RESULTS / "accounts.json").write_text(json.dumps(accounts), encoding="utf-8")
    print(f"{len(accounts)} people have chosen their own passwords")
    return 0


if __name__ == "__main__":
    sys.exit(main())
