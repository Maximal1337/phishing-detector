"""The 7-day rule, checked against the registries themselves: every pinned release in the given lock files must be
at least 7 days old. Standard library only, like scripts/lock_requirements.py.

    python scripts/check_release_age.py requirements.lock requirements-dev.lock detector_service/requirements.lock \
        frontend/package-lock.json backend/gradle.lockfile backend/buildscript-gradle.lockfile

Lock formats and where the date comes from:
  *.lock (pip, `name==version` with hashes)   PyPI JSON API: the earliest upload of the release's files
  package-lock.json (npm, lockfileVersion 3)  the npm registry document: time[version]; also checks that every
                                              package resolves from registry.npmjs.org with an integrity hash
  *gradle.lockfile (Gradle dependency locks)  Maven Central, then the Gradle Plugin Portal: Last-Modified of the POM

Prints one line per release, then the releases younger than the limit; exits 1 if there is any, or if a date can't
be found. Base images follow their own rule (the newest digest of a tag that is at least 7 days old, README).
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

AGENT = "phishdet-check-release-age"
NPM_REGISTRY = "https://registry.npmjs.org/"
MAVEN_REPOSITORIES = ("https://repo1.maven.org/maven2/", "https://plugins.gradle.org/m2/")


# --- parsing (no network) -------------------------------------------------------------------------------------------


def pip_lock(text: str) -> list[tuple[str, str]]:
    """(name, version) of every `name==version` line of a pip lock."""
    return [(m.group(1).lower(), m.group(2)) for m in re.finditer(r"^([A-Za-z0-9_.-]+)==([^\s\\;]+)", text, re.M)]


def npm_lock(data: dict) -> tuple[list[tuple[str, str]], list[str]]:
    """(name, version) of every installed package of an npm lockfile v3, and the problems found: a package that
    doesn't resolve from the npm registry, or one without an integrity hash. Packages bundled inside another package's
    tarball (`inBundle`) come with that package and its hash, so they are dated through it."""
    releases, problems = [], []
    for key, entry in sorted(data.get("packages", {}).items()):
        if not key or entry.get("inBundle"):  # "" is the project itself
            continue
        if entry.get("link"):
            problems.append(f"{key}: a link, not a registry package")
            continue
        name = entry.get("name") or key.rsplit("node_modules/", 1)[-1]
        resolved, integrity = entry.get("resolved", ""), entry.get("integrity", "")
        if not resolved.startswith(NPM_REGISTRY):
            problems.append(f"{key}: resolved from {resolved or 'nowhere'}")
        if not integrity.startswith("sha512-"):
            problems.append(f"{key}: no sha512 integrity")
        releases.append((name, entry["version"]))
    return sorted(set(releases)), problems


def gradle_lock(text: str) -> list[tuple[str, str, str]]:
    """(group, artifact, version) of every locked module; `empty=` and comment lines are skipped."""
    found = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        coordinates = line.split("=", 1)[0]
        group, artifact, version = coordinates.split(":")
        found.append((group, artifact, version))
    return sorted(set(found))


# --- registries ------------------------------------------------------------------------------------------------------


def _get(url: str, method: str = "GET", accept: str = "application/json"):
    request = urllib.request.Request(url, method=method, headers={"User-Agent": AGENT, "Accept": accept, "Accept-Encoding": "gzip"})
    return urllib.request.urlopen(request, timeout=60)


def _json(url: str):
    with _get(url) as response:
        body = response.read()
        if response.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        return json.loads(body)


def pypi_date(name: str, version: str) -> datetime:
    files = [f for f in _json(f"https://pypi.org/pypi/{name}/{version}/json")["urls"] if not f.get("yanked")]
    return min(datetime.fromisoformat(f["upload_time_iso_8601"].replace("Z", "+00:00")) for f in files)


_NPM_DOCUMENTS: dict[str, dict] = {}


def npm_date(name: str, version: str) -> datetime:
    if name not in _NPM_DOCUMENTS:
        _NPM_DOCUMENTS[name] = _json(NPM_REGISTRY + urllib.parse.quote(name, safe="@"))
    return datetime.fromisoformat(_NPM_DOCUMENTS[name]["time"][version].replace("Z", "+00:00"))


def maven_date(group: str, artifact: str, version: str) -> datetime:
    path = f"{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom"
    for repository in MAVEN_REPOSITORIES:
        try:
            with _get(repository + path, method="HEAD", accept="*/*") as response:
                return parsedate_to_datetime(response.headers["Last-Modified"])
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
    raise LookupError(f"{group}:{artifact}:{version} is in neither Maven Central nor the Gradle Plugin Portal")


# --- the check -------------------------------------------------------------------------------------------------------


def releases_of(path: Path) -> tuple[list[tuple[str, object]], list[str]]:
    """[(label, date function)] for every release in one lock file, and the lock's own problems."""
    text = path.read_text(encoding="utf-8")
    if path.name == "package-lock.json":
        found, problems = npm_lock(json.loads(text))
        return [(f"npm {n}@{v}", lambda n=n, v=v: npm_date(n, v)) for n, v in found], problems
    if path.name.endswith("gradle.lockfile"):
        return [(f"maven {g}:{a}:{v}", lambda g=g, a=a, v=v: maven_date(g, a, v)) for g, a, v in gradle_lock(text)], []
    return [(f"pypi {n}=={v}", lambda n=n, v=v: pypi_date(n, v)) for n, v in pip_lock(text)], []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("locks", nargs="+", type=Path)
    parser.add_argument("--min-days", type=int, default=7)
    args = parser.parse_args(argv)
    now = datetime.now(timezone.utc)
    limit = timedelta(days=args.min_days)
    too_new, failed, problems, count = [], [], [], 0
    for lock in args.locks:
        releases, lock_problems = releases_of(lock)
        problems += [f"{lock}: {p}" for p in lock_problems]
        for label, date_of in releases:
            count += 1
            try:
                released = date_of()
            except Exception as exc:  # no date means the rule can't be shown to hold
                failed.append(f"{label} ({type(exc).__name__}: {exc})")
                continue
            age = now - released
            print(f"{lock}: {label} released {released:%Y-%m-%d} ({age.days} days)")
            if age < limit:
                too_new.append(f"{label} released {released:%Y-%m-%d}")
    print(f"{count} releases in {len(args.locks)} locks")
    for title, items in (("younger than %d days" % args.min_days, too_new), ("no release date", failed), ("lock problems", problems)):
        if items:
            print(f"{title}: {len(items)}")
            for item in items:
                print(f"  {item}")
    return 1 if too_new or failed or problems else 0


if __name__ == "__main__":
    sys.exit(main())
