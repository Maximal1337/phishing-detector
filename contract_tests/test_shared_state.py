"""The shared-state run, the cut-over proof: today's Flask app and the Java API on one Flyway-migrated
database and one Valkey (compose.test.yml services legacy-shared and api), as during a rolling switch from one to the
other. scripts/contract.sh starts them; nothing here touches docker.

    SHARED=1  LEGACY_URL=http://legacy-shared:8000  JAVA_URL=http://api:8000
    SHARED_DATABASE_URL  the shared database as its owner (for Python's own migrate())

Checked: a trusted flag scanned through one app flags the domain's later mail in the other, both ways; a static entry
written by one app is a cache hit in the other, both ways; each app lists the other's rows; and Python's migrate() finds
nothing to change on the schema Flyway made.
"""

from __future__ import annotations

import hashlib
import os
import time
from urllib.parse import urlsplit

import pytest

import conftest
from conftest import multipart
from scenarios import shop_mail

pytestmark = pytest.mark.skipif(not os.environ.get("SHARED"), reason="run by scripts/contract.sh with SHARED set")

LEGACY = urlsplit(os.environ.get("LEGACY_URL", "http://legacy-shared:8000"))
JAVA = urlsplit(os.environ.get("JAVA_URL", "http://api:8000"))
RUN = hashlib.sha256(str(time.time_ns()).encode()).hexdigest()[:8]  # fresh domains and mails on every run


def scan(target, raw: bytes) -> dict:
    conftest.TARGET = target  # request() reads the target from conftest
    body, content_type = multipart([("email", raw, "mail.eml")])
    response = conftest.request("POST", "/api/scan", body, {"Content-Type": content_type})
    assert response.status == 200, (target.hostname, response.status)
    return response.json()


def history(target) -> list[dict]:
    conftest.TARGET = target
    response = conftest.request("GET", "/api/history?limit=100")
    assert response.status == 200
    return response.json()["scans"]


def flagged(body: dict) -> bool:
    return "history.domain_flagged" in [i["id"] for i in body["indicators"]]


@pytest.mark.parametrize(("writer", "reader"), [(LEGACY, JAVA), (JAVA, LEGACY)], ids=["flask flags, java reads", "java flags, flask reads"])
def test_a_trusted_flag_from_one_app_flags_the_domain_in_the_other(writer, reader):
    domain = f"shop-{writer.hostname}-{RUN}.example"
    assert not flagged(scan(reader, shop_mail("legit", 1, domain)))
    assert scan(writer, shop_mail("flag", 0, domain))["verdict"] == "phishing"
    later = scan(reader, shop_mail("legit", 2, domain))
    assert flagged(later) and later["history_status"] == "ok"


@pytest.mark.parametrize(("writer", "reader"), [(LEGACY, JAVA), (JAVA, LEGACY)], ids=["flask writes", "java writes"])
def test_a_static_entry_from_one_app_is_a_hit_in_the_other(writer, reader):
    raw = shop_mail("legit", 3, f"static-{writer.hostname}-{RUN}.example")
    first = scan(writer, raw)
    second = scan(reader, raw)
    assert (first["cached"], second["cached"]) == (False, True)
    assert {k: v for k, v in first.items() if k != "cached"} == {k: v for k, v in second.items() if k != "cached"}


def test_each_app_lists_the_other_apps_rows():
    from_legacy = scan(LEGACY, shop_mail("legit", 4, f"rows-{RUN}.example"))["email_sha256"]
    from_java = scan(JAVA, shop_mail("legit", 5, f"rows-{RUN}.example"))["email_sha256"]
    for target in (LEGACY, JAVA):
        shas = [row["email_sha256"] for row in history(target)]
        assert shas[:2] == [from_java, from_legacy]  # newest first, whoever wrote them
    assert history(LEGACY)[:2] == history(JAVA)[:2]  # the same rows, the same JSON (scanned_at formatted alike)


def test_pythons_migrate_finds_nothing_to_change_on_the_flyway_schema():
    import psycopg

    from webapp.storage import migrate

    with psycopg.connect(os.environ["SHARED_DATABASE_URL"], connect_timeout=5) as connection:
        assert migrate(connection) == []
