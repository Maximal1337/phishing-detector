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

STEP=start
say() { STEP=$*; printf '\n== %s\n' "$*"; }

down() { "${COMPOSE[@]}" --profile tools down -v --timeout 10 >/dev/null 2>&1 || true; }

# The EXIT trap: on a failure, and with CONTRACT_LOGS_ON_FAILURE=1 (CI), the services' last log lines first (the apps'
# JSON lines, and PostgreSQL's and Valkey's plain-text output), then where the script stopped, as an error that GitHub
# shows on the run's page: the step, the line that called the failing function, and the command as written here (its
# variables' names, not their values). Then the stacks are removed either way.
finish() {
    local code=$? command=$BASH_COMMAND
    if (( code != 0 )) && [[ ${CONTRACT_LOGS_ON_FAILURE:-} == 1 ]]; then
        "${COMPOSE[@]}" --profile tools logs --no-color --tail 100 || true
        echo "::error title=contract.sh::exit $code in \"$STEP\", called at line ${BASH_LINENO[1]}: $command"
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

# `compose logs` shows only a service's current container, and compose replaces an app's container whenever its
# CACHE_URL changes (the runs without a cache). So each app container's whole log is saved in the runner's results
# volume before it is replaced, and at the end; check_saved_logs then checks them all (check_logs.py: JSON lines, no
# forbidden strings, and at least the lines the phase writes, so a log that missed a phase fails).
LOGDIR=logs  # a folder of the results volume, one per command
SAVED=0      # logs saved so far: their file names keep the order
save_logs() {  # $1: service, $2: the phase its log covers (a --phase of check_logs.py)
    SAVED=$((SAVED + 1))
    "${COMPOSE[@]}" logs --no-color --no-log-prefix "$1" | "${COMPOSE[@]}" run --rm -T runner \
        sh -c 'mkdir -p "$(dirname "$1")" && cat >"$1"' save "/results/$LOGDIR/$(printf %02d "$SAVED").$1.$2.log"
}

check_saved_logs() {
    "${COMPOSE[@]}" run --rm -T runner python contract_tests/check_logs.py --saved "/results/$LOGDIR"
}

# After a fault phase: the failure events (with their request ids) its requests left, as test_faults.py recorded them.
check_events() {  # $1: the fault phase, then the services whose logs hold its events
    local phase=$1 service
    shift
    # With SINCE (a Unix time), only the lines written from then on: a phase whose event has no request id of its own.
    for service in "$@"; do "${COMPOSE[@]}" logs --no-color --no-log-prefix ${SINCE:+--since "$SINCE"} "$service"; done \
        | "${COMPOSE[@]}" run --rm -T runner python contract_tests/check_logs.py "$* after $phase" \
            --events "/results/events-$phase.json"
}

# A container's start time, state and restart count: the same before and after a phase means it never stopped.
started_at() {  # $1: service
    docker inspect --format '{{.State.StartedAt}} {{.State.Running}} {{.RestartCount}}' \
        "$("${COMPOSE[@]}" ps --all --quiet "$1")"
}

same_container() {  # $1: service, $2: what started_at printed before the phase
    local now
    now=$(started_at "$1")
    if [[ $now != "$2" ]]; then
        echo "$1 stopped or restarted during the phase: $2 -> $now" >&2
        return 1
    fi
    echo "$1: the same container ran the whole phase (started $(cut -d' ' -f1 <<<"$now"))"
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
    LOGDIR=logs-legacy
    "${COMPOSE[@]}" up -d --wait legacy

    say "contract suite against legacy"
    local started
    started=$(started_at legacy)
    runner "${LEGACY[@]}" contract_tests/test_contract.py
    same_container legacy "$started"

    say "differential: legacy twice with Valkey, and without CACHE_URL"
    for label in legacy-cache legacy-cache-again; do
        reset_legacy
        runner "${LEGACY[@]}" -e DIFF_PHASE=record -e DIFF_LABEL=$label contract_tests/test_differential.py -s
    done
    save_logs legacy contract  # the contract suite and both runs with a cache, before compose replaces the container
    reset_legacy_nocache
    runner "${LEGACY[@]}" -e DIFF_PHASE=record -e DIFF_LABEL=legacy-nocache contract_tests/test_differential.py -s
    runner -e DIFF_PHASE=compare -e DIFF_A=legacy-cache -e DIFF_B=legacy-cache-again contract_tests/test_differential.py -s
    runner -e DIFF_PHASE=verdicts -e DIFF_A=legacy-cache -e DIFF_B=legacy-nocache contract_tests/test_differential.py -s
    save_logs legacy differential
    reset_legacy  # back to the cache

    say "faults against legacy"
    # With the database paused, only a pooled connection hangs (no socket or statement timeout; difference 15): a
    # worker that must open a connection gives up after its pool's 3 s wait. So each worker's pool is filled first.
    runner "${LEGACY[@]}" -e FAULT=db_warm contract_tests/test_faults.py
    "${COMPOSE[@]}" pause db-legacy >/dev/null
    runner "${LEGACY[@]}" -e FAULT=db_paused contract_tests/test_faults.py -s
    "${COMPOSE[@]}" unpause db-legacy >/dev/null
    "${COMPOSE[@]}" stop db-legacy >/dev/null
    runner "${LEGACY[@]}" -e FAULT=db_down contract_tests/test_faults.py -s
    check_events db_down legacy
    "${COMPOSE[@]}" start db-legacy >/dev/null
    reset_legacy  # the legacy app migrates only at start
    "${COMPOSE[@]}" pause cache-legacy >/dev/null
    runner "${LEGACY[@]}" -e FAULT=cache_paused contract_tests/test_faults.py -s
    check_events cache_paused legacy
    "${COMPOSE[@]}" unpause cache-legacy >/dev/null
    "${COMPOSE[@]}" stop cache-legacy >/dev/null
    runner "${LEGACY[@]}" -e FAULT=cache_stopped contract_tests/test_faults.py -s
    check_events cache_stopped legacy
    "${COMPOSE[@]}" start cache-legacy >/dev/null

    say "smoke_test.py --auth-env against legacy"
    reset_legacy
    "${COMPOSE[@]}" run --rm -T runner python scripts/smoke_test.py http://legacy:8000 --auth-env

    say "log lines of legacy, from each of its containers"
    save_logs legacy faults
    check_saved_logs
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
    build legacy api detector java-tests runner
    LEGACY=(-e TARGET_URL=http://legacy:8000 -e TARGET_KIND=legacy)
    JAVA=(-e TARGET_URL=http://api:8000 -e TARGET_KIND=java)
    LOGDIR=logs-java

    say "java integration tests (PostgreSQL db-it, Valkey cache-it, the detector)"
    "${COMPOSE[@]}" up -d --wait db-it cache-it detector >/dev/null
    "${COMPOSE[@]}" run --rm -T java-tests

    "${COMPOSE[@]}" up -d --wait legacy api >/dev/null
    say "contract suite against java"
    local started
    started=$(started_at api)
    runner "${JAVA[@]}" contract_tests/test_contract.py
    same_container api "$started"  # the anonymous 64 MiB forms and the chunked scans never stopped the JVM

    say "differential: legacy against java, each from an empty database and cache; then both without CACHE_URL"
    reset_legacy
    runner "${LEGACY[@]}" -e DIFF_PHASE=record -e DIFF_LABEL=legacy-cache contract_tests/test_differential.py -s
    reset_java
    runner "${JAVA[@]}" -e DIFF_PHASE=record -e DIFF_LABEL=java-cache contract_tests/test_differential.py -s
    runner -e DIFF_PHASE=compare -e DIFF_A=legacy-cache -e DIFF_B=java-cache contract_tests/test_differential.py -s
    for label in legacy-cache java-cache; do
        runner -e DIFF_PHASE=compare -e DIFF_A=$label -e DIFF_B=oracle contract_tests/test_differential.py -s
    done
    save_logs legacy differential  # before compose replaces the containers for the runs without a cache
    save_logs api contract
    reset_legacy_nocache
    runner "${LEGACY[@]}" -e DIFF_PHASE=record -e DIFF_LABEL=legacy-nocache contract_tests/test_differential.py -s
    reset_java_nocache
    runner "${JAVA[@]}" -e DIFF_PHASE=record -e DIFF_LABEL=java-nocache contract_tests/test_differential.py -s
    runner -e DIFF_PHASE=compare -e DIFF_A=legacy-nocache -e DIFF_B=java-nocache contract_tests/test_differential.py -s
    for label in legacy-nocache java-nocache; do
        runner -e DIFF_PHASE=compare -e DIFF_A=$label -e DIFF_B=oracle-nocache contract_tests/test_differential.py -s
    done
    runner -e DIFF_PHASE=verdicts -e DIFF_A=java-cache -e DIFF_B=java-nocache contract_tests/test_differential.py -s
    save_logs legacy differential
    save_logs api differential
    reset_legacy
    reset_java

    say "shared state: legacy and java on one database and one cache"
    "${COMPOSE[@]}" up -d --wait legacy-shared >/dev/null
    # legacy-shared ran Python's migrate() as the owner when it started: on Flyway's schema it must change nothing.
    "${COMPOSE[@]}" logs --no-color --no-log-prefix legacy-shared | "${COMPOSE[@]}" run --rm -T runner \
        python contract_tests/check_logs.py "legacy-shared (start)" --absent schema_migrated
    runner -e SHARED=1 -e LEGACY_URL=http://legacy-shared:8000 -e JAVA_URL=http://api:8000 \
        -e SHARED_DATABASE_URL=postgresql://phishdet:ci-only@db-java:5432/phishdet \
        -e SHARED_CACHE_URL=redis://cache-java:6379/0 contract_tests/test_shared_state.py -s
    "${COMPOSE[@]}" stop legacy-shared >/dev/null
    reset_java

    say "faults against java"
    "${COMPOSE[@]}" pause db-java >/dev/null
    runner "${JAVA[@]}" -e FAULT=db_paused contract_tests/test_faults.py -s
    check_events db_paused api
    "${COMPOSE[@]}" unpause db-java >/dev/null
    "${COMPOSE[@]}" stop db-java >/dev/null
    runner "${JAVA[@]}" -e FAULT=db_down contract_tests/test_faults.py -s
    check_events db_down api
    reset_java  # the database comes back empty: migrate again
    "${COMPOSE[@]}" pause cache-java >/dev/null
    runner "${JAVA[@]}" -e FAULT=cache_paused contract_tests/test_faults.py -s
    check_events cache_paused api
    "${COMPOSE[@]}" unpause cache-java >/dev/null
    "${COMPOSE[@]}" stop cache-java >/dev/null
    runner "${JAVA[@]}" -e FAULT=cache_stopped contract_tests/test_faults.py -s
    check_events cache_stopped api
    "${COMPOSE[@]}" start cache-java >/dev/null
    "${COMPOSE[@]}" stop detector >/dev/null
    runner "${JAVA[@]}" -e FAULT=detector_stopped contract_tests/test_faults.py -s
    check_events detector_stopped api
    "${COMPOSE[@]}" up -d --wait detector >/dev/null
    local since=$(( $(date -u +%s) - 2 ))  # 2 s for clock skew; the detector's earlier lines don't count
    runner "${JAVA[@]}" -e FAULT=slow_input contract_tests/test_faults.py -s
    # The detector's part: gunicorn's WORKER TIMEOUT line, the kill at 10 s, written during this phase.
    SINCE=$since check_events slow_input api detector
    # The API stops (SIGTERM, graceful) while the phase keeps 8 clients scanning; it starts again afterwards. The
    # detector's log shows which of the requests that failed on the client had reached the API (check_graceful.py).
    runner "${JAVA[@]}" -e FAULT=graceful_stop -e LOAD_SECONDS=15 contract_tests/test_faults.py -s &
    local load=$!
    sleep 6
    "${COMPOSE[@]}" stop api >/dev/null
    wait "$load"
    {
        "${COMPOSE[@]}" logs --no-color --no-log-prefix api
        "${COMPOSE[@]}" logs --no-color --no-log-prefix detector
    } | "${COMPOSE[@]}" run --rm -T runner python contract_tests/check_graceful.py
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
    docker logs phishdet-test-api-unroutable 2>&1 \
        | "${COMPOSE[@]}" run --rm -T runner python contract_tests/check_logs.py "api (DB_HOST=10.0.0.5)" \
            --events /results/events-db_unroutable.json
    docker logs phishdet-test-migrate-unroutable 2>&1 \
        | "${COMPOSE[@]}" run --rm -T runner python contract_tests/check_logs.py "migrate (DB_HOST=10.0.0.5)"
    docker rm phishdet-test-api-unroutable phishdet-test-migrate-unroutable >/dev/null

    say "smoke_test.py --auth-env against java"
    reset_java
    "${COMPOSE[@]}" run --rm -T runner python scripts/smoke_test.py http://api:8000 --auth-env

    say "log lines of legacy, api, migrate and detector, from each of their containers"
    save_logs api faults-java
    save_logs migrate migrate
    save_logs detector detector
    check_saved_logs
}

cmd_load() {
    build legacy api detector runner
    say "load_test.py, 10 and 50 threads, 30 s each: local Docker numbers, not comparable with AWS"
    for target in legacy api; do
        if [[ $target == legacy ]]; then reset_legacy; else reset_java; fi
        say "load against $target"
        "${COMPOSE[@]}" run --rm -T runner python scripts/load_test.py "http://$target:8000" --auth-env --steps 10,50 \
            --step-seconds 30
    done
}

cmd_fixtures() {
    build api detector runner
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
