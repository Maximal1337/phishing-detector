"""scripts/check_release_age.py: reading the three lock formats, the age decision and its exit code (no network: the
registry lookups are replaced), and the detector's lock against main's."""

from __future__ import annotations

import http.client
import importlib.util
import io
import json
import re
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("check_release_age", ROOT / "scripts" / "check_release_age.py")
age = importlib.util.module_from_spec(spec)
spec.loader.exec_module(age)


def test_pip_lock_lines():
    text = "# comment\nflask==3.1.3 \\\n    --hash=sha256:aa\npytest==9.2.0 \\\n    --hash=sha256:bb\n"
    assert age.pip_lock(text) == [("flask", "3.1.3"), ("pytest", "9.2.0")]
    marked = 'colorama==0.4.6 ; sys_platform == "win32" \\\n    --hash=sha256:cc\n'  # a Windows-only line
    assert age.pip_lock(marked) == [("colorama", "0.4.6")]


def test_npm_lock_releases_and_problems():
    data = {
        "packages": {
            "": {"name": "app"},
            "node_modules/react": {"version": "19.3.1", "resolved": "https://registry.npmjs.org/react/-/react-19.3.1.tgz", "integrity": "sha512-x"},
            "node_modules/@scope/pkg": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz", "integrity": "sha512-y"},
            "node_modules/a/node_modules/b": {"version": "2.0.0", "inBundle": True},  # comes inside a's tarball
            "node_modules/git-dep": {"version": "0.1.0", "resolved": "git+https://example.com/x.git", "integrity": ""},
            "node_modules/linked": {"link": True, "resolved": "../linked"},
        }
    }
    releases, problems = age.npm_lock(data)
    assert releases == [("@scope/pkg", "1.0.0"), ("git-dep", "0.1.0"), ("react", "19.3.1")]
    assert any("git-dep: resolved from git+" in p for p in problems) and any("git-dep: no sha512" in p for p in problems)
    assert any("linked: a link" in p for p in problems)


def test_gradle_lock_lines():
    text = "# Gradle lock\norg.flywaydb:flyway-core:12.11.0=compileClasspath,runtimeClasspath\nredis.clients:jedis:8.0.2=runtimeClasspath\nempty=\n"
    assert age.gradle_lock(text) == [("org.flywaydb", "flyway-core", "12.11.0"), ("redis.clients", "jedis", "8.0.2")]


def _entries(text: str) -> dict[str, str]:
    """Each `name==version` entry of a pip lock with its hash lines, keyed by name."""
    found = {}
    for block in re.split(r"\n(?=[A-Za-z0-9])", text):
        if not block.startswith("#") and "==" in block:
            found[block.split("==")[0]] = block.strip()
    return found


def test_the_detector_lock_copies_mains_entries_verbatim():
    detector = _entries((ROOT / "detector_service" / "requirements.lock").read_text(encoding="utf-8"))
    main = _entries((ROOT / "requirements.lock").read_text(encoding="utf-8"))
    assert set(detector) == {"blinker", "click", "flask", "gunicorn", "itsdangerous", "jinja2", "markupsafe", "werkzeug"}
    for name, entry in detector.items():
        assert entry == main[name], name


# --- the age decision and the exit code ------------------------------------------------------------------------------

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)  # fixed, so the case at the limit can't drift
LOCKS = {
    "requirements.lock": ("pypi_date", "pkg==1.0 \\\n    --hash=sha256:aa\n"),
    "package-lock.json": ("npm_date", json.dumps({"packages": {"": {}, "node_modules/pkg": {
        "version": "1.0.0", "resolved": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz", "integrity": "sha512-x"}}})),
    "gradle.lockfile": ("maven_date", "org.example:pkg:1.0=runtimeClasspath\nempty=\n"),
}  # fmt: skip


def _run(tmp_path, monkeypatch, name, date_of):
    lookup, text = LOCKS[name]
    monkeypatch.setattr(age, lookup, date_of)
    lock = tmp_path / name
    lock.write_text(text, encoding="utf-8")
    return age.main([str(lock)], now=NOW)


@pytest.mark.parametrize("name", LOCKS)
def test_a_release_one_hour_short_of_7_days_fails(tmp_path, monkeypatch, capsys, name):
    assert _run(tmp_path, monkeypatch, name, lambda *_: NOW - timedelta(days=6, hours=23)) == 1
    assert "younger than 7 days: 1" in capsys.readouterr().out


@pytest.mark.parametrize("name", LOCKS)
def test_a_release_of_exactly_7_days_passes(tmp_path, monkeypatch, capsys, name):
    assert _run(tmp_path, monkeypatch, name, lambda *_: NOW - timedelta(days=7)) == 0
    assert "1 releases in 1 locks" in capsys.readouterr().out


@pytest.mark.parametrize("name", LOCKS)
def test_a_failed_date_lookup_fails(tmp_path, monkeypatch, capsys, name):
    def lookup(*_):
        raise LookupError("no such release")

    assert _run(tmp_path, monkeypatch, name, lookup) == 1
    assert "no release date: 1" in capsys.readouterr().out


def test_an_unknown_lock_name_fails(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(age, "pypi_date", lambda *_: NOW - timedelta(days=30))
    lock = tmp_path / "package.json"  # a manifest, not a lock: it used to be read as a pip lock with 0 releases
    lock.write_text('{"dependencies": {"react": "19.3.1"}}', encoding="utf-8")
    assert age.main([str(lock)], now=NOW) == 1
    assert "not a known lock" in capsys.readouterr().out


def test_a_lock_without_releases_fails(tmp_path, capsys):
    lock = tmp_path / "requirements.lock"
    lock.write_text("# Generated by scripts/lock_requirements.py; nothing below\n", encoding="utf-8")
    assert age.main([str(lock)], now=NOW) == 1
    assert "no releases found" in capsys.readouterr().out


class _Answer(io.BytesIO):
    """What urlopen returns: a body to read, and headers. `broken`: the connection drops in the middle of the body."""

    headers: dict[str, str] = {}

    def __init__(self, body: bytes, broken: bool = False):
        super().__init__(body)
        self.broken = broken

    def read(self, *args):
        if self.broken:
            raise http.client.IncompleteRead(b"{")
        return super().read(*args)


def _registry(monkeypatch, *answers) -> list[str]:
    """urlopen gives these answers in turn (an exception is raised); returns the list of the URLs asked."""
    asked, left = [], list(answers)

    def urlopen(request, timeout):
        asked.append(request.full_url)
        answer = left.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(age.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(age.time, "sleep", lambda seconds: None)
    return asked


def _refused(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://example.com/", code, "refused", {}, None)


RESET = urllib.error.URLError(ConnectionResetError(104, "Connection reset by peer"))


@pytest.mark.parametrize(
    "first, second",
    [(RESET, _Answer(b"", broken=True)), (TimeoutError("timed out"), ConnectionResetError()), (_refused(429), _refused(503))],
)
def test_two_failed_attempts_are_followed_by_a_third(monkeypatch, first, second):
    asked = _registry(monkeypatch, first, second, _Answer(b'{"a": 1}'))
    assert age._json("https://example.com/") == {"a": 1}
    assert len(asked) == 3


def test_a_third_failed_attempt_is_an_error(monkeypatch):
    asked = _registry(monkeypatch, RESET, RESET, RESET, _Answer(b"{}"))
    with pytest.raises(urllib.error.URLError, match="reset by peer"):
        age._json("https://example.com/")
    assert len(asked) == 3


@pytest.mark.parametrize("code", [403, 404])
def test_the_registrys_own_no_is_not_asked_again(monkeypatch, code):
    asked = _registry(monkeypatch, _refused(code), _Answer(b"{}"))
    with pytest.raises(urllib.error.HTTPError):
        age._json("https://example.com/")
    assert len(asked) == 1


def test_maven_dates_come_from_central_only(monkeypatch):
    asked = []

    def get(url, method="GET", accept=""):
        asked.append(url)
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

    monkeypatch.setattr(age, "_get", get)
    with pytest.raises(LookupError, match="not on Maven Central"):
        age.maven_date("org.example", "pkg", "1.0")
    assert asked == ["https://repo1.maven.org/maven2/org/example/pkg/1.0/pkg-1.0.pom"]
