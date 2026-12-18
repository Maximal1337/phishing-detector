#!/usr/bin/env bash
# The parity proof of phase 1, run from Git Bash on Windows, bash on macOS or Linux, or CI's integration job.
# This script is the only caller of docker for these runs: it starts, breaks, resets and stops the test stacks
# (compose.test.yml, project phishdet-test) and runs one pytest phase at a time in the runner container. No test
# module calls docker, and no container mounts the Docker socket.
#
#   scripts/contract.sh pytest     the Python suites (tests/) in the runner image, PostgreSQL tests included
#   scripts/contract.sh legacy     contract suite, differential (cache / no cache), faults, smoke and logs: Flask
#   scripts/contract.sh java       Java integration tests, then contract suite, differential (legacy against Java, with
#                                  and without a cache), shared state, faults, smoke and logs: the Spring Boot API
#   scripts/contract.sh load       load_test.py at 10 and 50 threads against legacy and java (local numbers only)
#   scripts/contract.sh fixtures   the contract suite against java, then its recorded responses into
#                                  frontend/src/api/fixtures (the UI's type-guard tests read them)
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

# The EXIT trap: on a failure, and with CONTRACT_LOGS_ON_FAILURE=1 (CI), the services' last log lines first (JSON lines
# with ids, statuses and class names only), then the stacks are removed either way.
finish() {
    local code=$?
    if (( code != 0 )) && [[ ${CONTRACT_LOGS_ON_FAILURE:-} == 1 ]]; then
        "${COMPOSE[@]}" --profile tools logs --no-color --tail 100 || true
    fi
    down
}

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

# Waits until a container started with "compose run -d" is healthy (its image's HEALTHCHECK), at most 60 s.
wait_healthy() {
    for _ in $(seq 60); do
        [[ $(docker inspect --format '{{.State.Health.Status}}' "$1") == healthy ]] && return 0
        sleep 1
    done
    echo "$1 did not become healthy" >&2
    return 1
}

# The Java stack from an empty database and cache: migrate runs again before the API starts (depends_on).
reset_java() {
    "${COMPOSE[@]}" stop api legacy-shared db-java cache-java >/dev/null
    "${COMPOSE[@]}" up -d --wait api >/dev/null
}

reset_java_nocache() {  # the API recreated with CACHE_URL empty (compose reads JAVA_CACHE_URL)
    JAVA_CACHE_URL= "${COMPOSE[@]}" stop api legacy-shared db-java cache-java >/dev/null
    JAVA_CACHE_URL= "${COMPOSE[@]}" up -d --wait api >/dev/null
}

cmd_java() {
    build legacy api java-tests runner
    LEGACY=(-e TARGET_URL=http://legacy:8000 -e TARGET_KIND=legacy)
    JAVA=(-e TARGET_URL=http://api:8000 -e TARGET_KIND=java)

    say "java integration tests (PostgreSQL db-it, Valkey cache-it, the detector)"
    "${COMPOSE[@]}" up -d --wait db-it cache-it detector >/dev/null
    "${COMPOSE[@]}" run --rm -T java-tests

    "${COMPOSE[@]}" up -d --wait legacy api >/dev/null
    say "contract suite against java"
    runner "${JAVA[@]}" contract_tests/test_contract.py

    say "differential: legacy against java, each from an empty database and cache; then both without CACHE_URL"
    reset_legacy
    runner "${LEGACY[@]}" -e DIFF_PHASE=record -e DIFF_LABEL=legacy-cache contract_tests/test_differential.py -s
    reset_java
    runner "${JAVA[@]}" -e DIFF_PHASE=record -e DIFF_LABEL=java-cache contract_tests/test_differential.py -s
    runner -e DIFF_PHASE=compare -e DIFF_A=legacy-cache -e DIFF_B=java-cache contract_tests/test_differential.py -s
    reset_legacy_nocache
    runner "${LEGACY[@]}" -e DIFF_PHASE=record -e DIFF_LABEL=legacy-nocache contract_tests/test_differential.py -s
    reset_java_nocache
    runner "${JAVA[@]}" -e DIFF_PHASE=record -e DIFF_LABEL=java-nocache contract_tests/test_differential.py -s
    runner -e DIFF_PHASE=compare -e DIFF_A=legacy-nocache -e DIFF_B=java-nocache contract_tests/test_differential.py -s
    runner -e DIFF_PHASE=verdicts -e DIFF_A=java-cache -e DIFF_B=java-nocache contract_tests/test_differential.py -s
    reset_legacy
    reset_java

    say "shared state: legacy and java on one database and one cache"
    "${COMPOSE[@]}" up -d --wait legacy-shared >/dev/null
    runner -e SHARED=1 -e LEGACY_URL=http://legacy-shared:8000 -e JAVA_URL=http://api:8000 \
        -e SHARED_DATABASE_URL=postgresql://phishdet:ci-only@db-java:5432/phishdet contract_tests/test_shared_state.py -s
    "${COMPOSE[@]}" stop legacy-shared >/dev/null
    reset_java

    say "faults against java"
    "${COMPOSE[@]}" pause db-java >/dev/null
    runner "${JAVA[@]}" -e FAULT=db_paused contract_tests/test_faults.py -s
    "${COMPOSE[@]}" unpause db-java >/dev/null
    "${COMPOSE[@]}" stop db-java >/dev/null
    runner "${JAVA[@]}" -e FAULT=db_down contract_tests/test_faults.py -s
    reset_java  # the database comes back empty: migrate again
    "${COMPOSE[@]}" pause cache-java >/dev/null
    runner "${JAVA[@]}" -e FAULT=cache_paused contract_tests/test_faults.py -s
    "${COMPOSE[@]}" unpause cache-java >/dev/null
    "${COMPOSE[@]}" stop cache-java >/dev/null
    runner "${JAVA[@]}" -e FAULT=cache_stopped contract_tests/test_faults.py -s
    "${COMPOSE[@]}" start cache-java >/dev/null
    "${COMPOSE[@]}" stop detector >/dev/null
    runner "${JAVA[@]}" -e FAULT=detector_stopped contract_tests/test_faults.py -s
    "${COMPOSE[@]}" up -d --wait detector >/dev/null
    runner "${JAVA[@]}" -e FAULT=slow_input contract_tests/test_faults.py -s
    # The API stops (SIGTERM, graceful) while the phase keeps 8 clients scanning; it starts again afterwards.
    runner "${JAVA[@]}" -e FAULT=graceful_stop -e LOAD_SECONDS=15 contract_tests/test_faults.py -s &
    local load=$!
    sleep 6
    "${COMPOSE[@]}" stop api >/dev/null
    wait "$load"
    "${COMPOSE[@]}" logs --no-log-prefix api | "${COMPOSE[@]}" run --rm -T runner python contract_tests/check_graceful.py
    "${COMPOSE[@]}" up -d --wait api >/dev/null

    say "an unroutable database host (10.0.0.5) is never written to a log line"
    # The API and the migrate job each run once with DB_HOST=10.0.0.5: the API answers scans with the history
    # unavailable; the migrate job keeps retrying until it is stopped. Their logs are then checked like the others.
    "${COMPOSE[@]}" stop api >/dev/null
    "${COMPOSE[@]}" run -d --use-aliases --name phishdet-test-api-unroutable -e DB_HOST=10.0.0.5 api >/dev/null
    "${COMPOSE[@]}" run -d --no-deps --name phishdet-test-migrate-unroutable -e DB_HOST=10.0.0.5 migrate >/dev/null
    wait_healthy phishdet-test-api-unroutable
    runner "${JAVA[@]}" -e FAULT=db_unroutable contract_tests/test_faults.py -s
    sleep 10  # a few of the migrate job's connection retries
    docker stop --time 20 phishdet-test-api-unroutable phishdet-test-migrate-unroutable >/dev/null
    for name in api migrate; do
        docker logs "phishdet-test-$name-unroutable" 2>&1 \
            | "${COMPOSE[@]}" run --rm -T runner python contract_tests/check_logs.py "$name (DB_HOST=10.0.0.5)"
        docker rm "phishdet-test-$name-unroutable" >/dev/null
    done

    say "smoke_test.py --auth-env against java"
    reset_java
    "${COMPOSE[@]}" run --rm -T runner python scripts/smoke_test.py http://api:8000 --auth-env

    say "log lines of api, migrate and detector"
    check_logs api
    check_logs migrate
    check_logs detector
}

cmd_load() {
    build legacy api runner
    say "load_test.py, 10 and 50 threads, 30 s each: local Docker numbers, not comparable with AWS"
    for target in legacy api; do
        if [[ $target == legacy ]]; then reset_legacy; else reset_java; fi
        say "load against $target"
        "${COMPOSE[@]}" run --rm -T runner python scripts/load_test.py "http://$target:8000" --auth-env --steps 10,50 \
            --step-seconds 30
    done
}

cmd_fixtures() {
    build api runner
    "${COMPOSE[@]}" up -d --wait api >/dev/null
    say "contract suite against java, recording its responses"
    runner -e TARGET_URL=http://api:8000 -e TARGET_KIND=java contract_tests/test_contract.py
    rm -f frontend/src/api/fixtures/*.json
    mkdir -p frontend/src/api/fixtures
    "${COMPOSE[@]}" run --rm -T runner tar -C /results/fixtures/java -cf - . | tar -C frontend/src/api/fixtures -xf -
    say "fixtures: $(ls frontend/src/api/fixtures | wc -l) files in frontend/src/api/fixtures"
}

case "${1:-}" in
    pytest) trap finish EXIT; cmd_pytest ;;
    legacy) trap finish EXIT; cmd_legacy ;;
    java) trap finish EXIT; cmd_java ;;
    load) trap finish EXIT; cmd_load ;;
    fixtures) trap finish EXIT; cmd_fixtures ;;
    all) trap finish EXIT; cmd_pytest; cmd_legacy; cmd_java ;;
    down) down ;;
    *) echo "usage: $0 pytest|legacy|java|load|fixtures|all|down" >&2; exit 2 ;;
esac
say "done: $1"
