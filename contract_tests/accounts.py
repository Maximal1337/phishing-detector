"""The people of a run. The first-admin job has made each organisation's first admin with a temporary password
(compose.test.yml); this signs each of them in with it and an own password, made up here, in the same call, as the
sign-in page does. Their names and passwords go into RESULTS_DIR/accounts.json, for the phases that follow.

scripts/contract.sh runs it once after every start of the stand-in for Cognito, which keeps people only in memory.
"""

from __future__ import annotations

import json
import secrets
import sys

from conftest import ACCESS, GUS, OLGA, REFRESH, RESULTS, Browser, post_json, request

TEMPORARY = "ci-only-first-password"  # ORG_ADMIN_PASSWORD in compose.test.yml


def new_password() -> str:
    """Never the same, and with a colon, a space and letters that are not ASCII: a password is any text."""
    return f"{secrets.token_urlsafe(18)}: pässwörd €"


def main() -> int:
    accounts = {}
    for name in (OLGA, GUS):
        browser, own = Browser(), new_password()
        sign_in = {"name": name, "password": TEMPORARY}
        first = post_json("/api/session", sign_in, browser)
        assert (first.status, first.json()) == (200, {"new_password_required": True}) and not browser.cookies, first.status
        chosen = post_json("/api/session", {**sign_in, "new_password": own}, browser)
        assert chosen.status == 200 and set(browser.cookies) == {ACCESS, REFRESH}, chosen.status
        assert chosen.json()["user"]["role"] == "admin"
        assert post_json("/api/session", sign_in, None).status == 401, "the temporary password still works"
        assert request("DELETE", "/api/session", browser=browser).status == 200
        accounts[name] = own
    (RESULTS / "accounts.json").write_text(json.dumps(accounts), encoding="utf-8")
    print(f"{len(accounts)} people have chosen their own passwords")
    return 0


if __name__ == "__main__":
    sys.exit(main())
