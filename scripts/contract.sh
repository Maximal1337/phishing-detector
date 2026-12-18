#!/usr/bin/env bash
# The parity proof of phase 1, run from Git Bash on Windows, bash on macOS or Linux, or CI's integration job.
# This script is the only caller of docker for these runs: it starts, breaks, resets and stops the test stacks
# (compose.test.yml, project phishdet-test) and runs one pytest phase at a time in the runner container. No test
# module calls docker, and no container mounts the Docker socket.
#
#   scripts/contract.sh pytest     the Python suites (tests/) in the runner image, PostgreSQL tests included
#   scripts/contract.sh legacy     contract suite, differential (cache / no cache), faults, smoke and logs: Flask
#   scripts/contract.sh java       the same against the Spring Boot API, then legacy against Java (M3)
#   scripts/contract.sh all        pytest, legacy, java
#   scripts/contract.sh down       remove the test stacks and their volume
#
# Exits non-zero at the first failing step; the stacks are removed on exit either way (down -v: tmpfs data and the
# runner's results volume only).
set -euo pipefail
export MSYS_NO_PATHCONV=1  # Git Bash: pass container paths to docker unchanged

cd "$(dirname "$0")/.."
ROOT="$(pwd -W 2>/dev/null || pwd)"
COMPOSE=(docker compose -p phishdet-test -f "$ROOT/compose.test.yml")

say() { printf '\n== %s\n' "$*"; }

down() { "${COMPOSE[@]}" --profile tools down -v --timeout 10 >/dev/null 2>&1 || true; }

# One pytest phase in the runner. Extra -e options first, then pytest arguments.
runner() {
    local env=()
    while [[ $# -gt 0 && $1 == -e ]]; do env+=("$1" "$2"); shift 2; done
    "${COMPOSE[@]}" run --rm -T ${env[@]+"${env[@]}"} runner python -m pytest -q -rs -p no:cacheprovider "$@"
}

# Empty a stack's database and cache: a stop drops their tmpfs, a start initialises them again; the app restarts
# with them (the legacy app migrates at start).
reset_legacy() {
    "${COMPOSE[@]}" stop legacy db-legacy cache-legacy >/dev/null
    "${COMPOSE[@]}" up -d --wait legacy >/dev/null
}

check_logs() {  # $1: service
    "${COMPOSE[@]}" logs --no-log-prefix "$1" | "${COMPOSE[@]}" run --rm -T runner python contract_tests/check_logs.py "$1"
}

build() {
    say "build images"
    "${COMPOSE[@]}" --profile tools build "$@"
}

cmd_pytest() {
    build runner
    "${COMPOSE[@]}" up -d --wait db-legacy
    say "python suites (tests/), PostgreSQL tests against db-legacy"
    "${COMPOSE[@]}" run --rm -T runner python -m pytest -q -rs -p no:cacheprovider
}

cmd_legacy() {
    build legacy runner
    LEGACY=(-e TARGET_URL=http://legacy:8000 -e TARGET_KIND=legacy)
    "${COMPOSE[@]}" up -d --wait legacy

    say "contract suite against legacy"
    runner "${LEGACY[@]}" contract_tests/test_contract.py

    say "differential: legacy twice with Valkey, and without CACHE_URL"
    for label in legacy-cache legacy-cache-again; do
        reset_legacy
        runner "${LEGACY[@]}" -e DIFF_PHASE=record -e DIFF_LABEL=$label contract_tests/test_differential.py -s
    done
    LEGACY_CACHE_URL= reset_legacy_nocache
    runner "${LEGACY[@]}" -e DIFF_PHASE=record -e DIFF_LABEL=legacy-nocache contract_tests/test_differential.py -s
    runner -e DIFF_PHASE=compare -e DIFF_A=legacy-cache -e DIFF_B=legacy-cache-again contract_tests/test_differential.py -s
    runner -e DIFF_PHASE=verdicts -e DIFF_A=legacy-cache -e DIFF_B=legacy-nocache contract_tests/test_differential.py -s
    reset_legacy  # back to the cache

    say "faults against legacy"
    # The database stopped, not paused: with it paused, the legacy app's pooled connections wait with no socket or
    # statement timeout (a scan didn't answer within 30 s); the Java API bounds that case (FAULT=db_paused).
    "${COMPOSE[@]}" stop db-legacy >/dev/null
    runner "${LEGACY[@]}" -e FAULT=db_down contract_tests/test_faults.py -s
    "${COMPOSE[@]}" start db-legacy >/dev/null
    reset_legacy  # the legacy app migrates only at start
    "${COMPOSE[@]}" pause cache-legacy >/dev/null
    runner "${LEGACY[@]}" -e FAULT=cache_paused contract_tests/test_faults.py -s
    "${COMPOSE[@]}" unpause cache-legacy >/dev/null
    "${COMPOSE[@]}" stop cache-legacy >/dev/null
    runner "${LEGACY[@]}" -e FAULT=cache_stopped contract_tests/test_faults.py -s
    "${COMPOSE[@]}" start cache-legacy >/dev/null

    say "smoke_test.py --auth-env against legacy"
    reset_legacy
    "${COMPOSE[@]}" run --rm -T runner python scripts/smoke_test.py http://legacy:8000 --auth-env

    say "log lines of legacy"
    check_logs legacy
}

reset_legacy_nocache() {  # the legacy app recreated with CACHE_URL empty (compose reads LEGACY_CACHE_URL)
    LEGACY_CACHE_URL= "${COMPOSE[@]}" stop legacy db-legacy cache-legacy >/dev/null
    LEGACY_CACHE_URL= "${COMPOSE[@]}" up -d --wait legacy >/dev/null
}

case "${1:-}" in
    pytest) trap down EXIT; cmd_pytest ;;
    legacy) trap down EXIT; cmd_legacy ;;
    all) trap down EXIT; cmd_pytest; cmd_legacy ;;
    down) down ;;
    *) echo "usage: $0 pytest|legacy|all|down" >&2; exit 2 ;;
esac
say "done: $1"
