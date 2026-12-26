#!/usr/bin/env bash
# The API's integration run, from Git Bash on Windows, bash on macOS or Linux, or CI's integration job.
# This script is the only caller of docker for these runs: it starts, breaks, resets and stops the test stacks
# (compose.test.yml, project phishdet-test) and runs one pytest phase at a time in the runner container. No test
# module calls docker, and no container mounts the Docker socket.
#
#   scripts/contract.sh pytest     the Python suites (tests/) in the runner image
#   scripts/contract.sh java       Java integration tests, then contract suite, sign-in with two instances, differential
#                                  (the API against what contract_tests/oracle.py says it must answer, with and
#                                  without a cache), faults, smoke and logs
#   scripts/contract.sh load       load_test.py at 10 and 50 threads against the API (local numbers only)
#   scripts/contract.sh fixtures   the contract suite, then its recorded responses into frontend/src/api/fixtures (the
#                                  UI's type-guard tests read them)
#   scripts/contract.sh all        pytest, java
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
GRACEFUL_OUTPUT=
GRACEFUL_PID=
say() { STEP=$*; printf '\n== %s\n' "$*"; }

# The containers of the unroutable phases and of the graceful stop come from `compose run --name`, which `down` leaves
# behind: removed by name.
down() {
    docker rm -f phishdet-test-api-unroutable phishdet-test-migrate-unroutable phishdet-test-api-no-idp \
        phishdet-test-graceful >/dev/null 2>&1 || true
    "${COMPOSE[@]}" --profile tools down -v --timeout 10 >/dev/null 2>&1 || true
}

# Every container of the run on one line: a service that died explains what the tests only see as a 503. Its state only,
# never its settings: they hold passwords.
container_states() {
    "${COMPOSE[@]}" --profile tools ps --all --quiet | xargs -r docker inspect --format \
        '{{.Name}} {{.State.Status}}, exit {{.State.ExitCode}}, OOMKilled {{.State.OOMKilled}}, restarts {{.RestartCount}};' \
        | sed 's#^/phishdet-test-##' | tr '\n' ' '
}

# The EXIT trap: on a failure, and with CONTRACT_LOGS_ON_FAILURE=1 (CI), the services' last log lines first (the apps'
# JSON lines, and PostgreSQL's and Valkey's plain-text output), then two errors that GitHub shows on the run's page: the
# containers' states, and where the script stopped (the step, the line that called the failing function, and the command
# as written here: its variables' names, not their values). Then the stacks are removed either way.
finish() {
    local code=$? command=$BASH_COMMAND states
    if [[ -n $GRACEFUL_PID ]]; then
        kill "$GRACEFUL_PID" 2>/dev/null || true
        docker rm -f phishdet-test-graceful >/dev/null 2>&1 || true
    fi
    if [[ -n $GRACEFUL_OUTPUT ]]; then
        tail -n 30 "$GRACEFUL_OUTPUT" || true
        rm -f "$GRACEFUL_OUTPUT" || true
    fi
    if (( code != 0 )) && [[ ${CONTRACT_LOGS_ON_FAILURE:-} == 1 ]]; then
        "${COMPOSE[@]}" --profile tools logs --no-color --tail 100 || true
        states=$(container_states) || true
        [[ -z $states ]] || echo "::error title=containers::$states"
        echo "::error title=contract.sh::exit $code in \"$STEP\", called at line ${BASH_LINENO[1]}: $command"
    fi
    down
}

# One pytest phase in the runner, or in the service that RUNNER names. Extra -e options first, then pytest arguments.
runner() {
    local env=()
    while [[ $# -gt 0 && $1 == -e ]]; do env+=("$1" "$2"); shift 2; done
    "${COMPOSE[@]}" run --rm -T ${env[@]+"${env[@]}"} "${RUNNER:-runner}" python -m pytest -q -rs -p no:cacheprovider "$@"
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

# A script that takes its name and password from the environment, as a person starts it (scripts/smoke_test.py).
as_olga() {
    "${COMPOSE[@]}" run --rm -T -e PHISHDET_NAME=olga@acme runner sh -c \
        'PHISHDET_PASSWORD=$(python -c "import json; print(json.load(open(\"/results/accounts.json\"))[\"olga@acme\"])") exec "$@"' \
        as_olga "$@"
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
    say "python suites (tests/)"
    "${COMPOSE[@]}" run --rm -T runner python -m pytest -q -rs -p no:cacheprovider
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

# The people of the run, once after the stand-in for Cognito has started: globex, a second organisation, made with the
# README's own command; then contract_tests/accounts.py.
make_people() {
    say "two organisations and their people"
    "${COMPOSE[@]}" run --rm -T -e ORG_NAME=globex -e ORG_ADMIN=gus first-admin
    "${COMPOSE[@]}" run --rm -T runner python contract_tests/accounts.py
}

# Empty the database and the cache: a stop drops their tmpfs, a start initialises them again; migrate runs again
# before the API starts (depends_on).
reset_java() {
    "${COMPOSE[@]}" stop api db-java cache-java >/dev/null
    "${COMPOSE[@]}" up -d --wait api >/dev/null
}

reset_java_nocache() {  # the API recreated with CACHE_URL empty (compose reads JAVA_CACHE_URL)
    JAVA_CACHE_URL= "${COMPOSE[@]}" stop api db-java cache-java >/dev/null
    JAVA_CACHE_URL= "${COMPOSE[@]}" up -d --wait api >/dev/null
}

# The phase has 90 s until its first answer, the start of its container included, and 60 s after the API's stop: a stalled
# Compose client must not block the job until CI kills it. `compose stop` itself has no limit here: the time is looked at
# only before and after it. When it is up, the phase ends as failed, but its output and check_graceful.py still say why.
graceful_stop() {
    local deadline=$((SECONDS + 90)) phase=0 stopped=0 late=0
    GRACEFUL_OUTPUT=$(mktemp)
    "${COMPOSE[@]}" run --rm -T --name phishdet-test-graceful -e FAULT=graceful_stop runner \
        python -m pytest -q -rs -p no:cacheprovider contract_tests/test_faults.py -s >"$GRACEFUL_OUTPUT" &
    GRACEFUL_PID=$!
    while kill -0 "$GRACEFUL_PID" 2>/dev/null; do
        if (( SECONDS >= deadline )); then
            late=1
            echo "::error title=graceful stop::the time is up; the API's stop was $( ((stopped)) || echo "not ")requested"
            kill "$GRACEFUL_PID" 2>/dev/null || true
            docker rm -f phishdet-test-graceful >/dev/null 2>&1 || true
            break
        fi
        if (( !stopped )) && grep -qx "graceful stop: the first scan is answered" "$GRACEFUL_OUTPUT"; then
            sleep 2
            "${COMPOSE[@]}" stop api >/dev/null
            stopped=1
            deadline=$((SECONDS + 60))
        fi
        sleep 0.2
    done
    wait "$GRACEFUL_PID" || phase=$?
    GRACEFUL_PID=
    cat "$GRACEFUL_OUTPUT"
    rm -f "$GRACEFUL_OUTPUT"
    GRACEFUL_OUTPUT=
    {
        "${COMPOSE[@]}" logs --no-color --no-log-prefix api
        "${COMPOSE[@]}" logs --no-color --no-log-prefix detector
    } | "${COMPOSE[@]}" run --rm -T runner python contract_tests/check_graceful.py
    (( phase == 0 && stopped == 1 && late == 0 ))
}

cmd_java() {
    # Nothing here starts docker-compose.yml, so stale ids of the stand-in would only fail for whoever follows the README.
    diff <(grep '^  COGNITO_' docker-compose.yml) <(grep '^  COGNITO_' compose.test.yml)
    build api detector cognito java-tests runner
    LOGDIR=logs-java

    say "java integration tests (PostgreSQL db-it and db-rds, Valkey cache-it, the detector, the stand-in for Cognito)"
    "${COMPOSE[@]}" up -d --wait db-it db-rds cache-it detector cognito >/dev/null
    "${COMPOSE[@]}" run --rm -T java-tests

    "${COMPOSE[@]}" up -d --wait api >/dev/null
    say "a first-admin job with a bad name ends with an error"
    if "${COMPOSE[@]}" run --rm -T --no-deps -e ORG_NAME=Bad.Name first-admin; then
        echo "first-admin exited 0" >&2
        exit 1
    fi
    make_people
    say "contract suite"
    local started
    started=$(started_at api)
    runner contract_tests/test_contract.py contract_tests/test_accounts.py
    same_container api "$started"  # the anonymous 64 MiB forms and the chunked scans never stopped the JVM

    say "sign-in: two browsers, two instances"
    "${COMPOSE[@]}" up -d --wait api api-b >/dev/null
    runner -e SESSIONS=all contract_tests/test_sessions.py
    check_events sessions api
    save_logs api contract  # before compose replaces the container
    save_logs api-b second
    "${COMPOSE[@]}" up -d --wait --force-recreate --no-deps api api-b >/dev/null
    runner -e SESSIONS=restarted contract_tests/test_sessions.py
    "${COMPOSE[@]}" stop api-b >/dev/null

    say "differential: the API from an empty database and cache, then without CACHE_URL; each against the oracle"
    reset_java
    runner -e DIFF_PHASE=record -e DIFF_LABEL=java-cache contract_tests/test_differential.py -s
    runner -e DIFF_PHASE=compare -e DIFF_A=java-cache -e DIFF_B=oracle contract_tests/test_differential.py -s
    # Once more, next to an organisation that has scanned all of it before and scans each mail again in between: neither
    # its history nor its cached answers change anything.
    reset_java
    runner -e DIFF_PHASE=record -e DIFF_LABEL=java-neighbour -e DIFF_NEIGHBOUR=1 contract_tests/test_differential.py -s
    runner -e DIFF_PHASE=compare -e DIFF_A=java-neighbour -e DIFF_B=oracle contract_tests/test_differential.py -s
    save_logs api neighbour  # before compose replaces the container for the run without a cache
    reset_java_nocache
    runner -e DIFF_PHASE=record -e DIFF_LABEL=java-nocache contract_tests/test_differential.py -s
    runner -e DIFF_PHASE=compare -e DIFF_A=java-nocache -e DIFF_B=oracle-nocache contract_tests/test_differential.py -s
    runner -e DIFF_PHASE=verdicts -e DIFF_A=java-cache -e DIFF_B=java-nocache contract_tests/test_differential.py -s
    save_logs api differential
    reset_java

    say "faults"
    "${COMPOSE[@]}" pause db-java >/dev/null
    runner -e FAULT=db_paused contract_tests/test_faults.py -s
    check_events db_paused api
    "${COMPOSE[@]}" unpause db-java >/dev/null
    runner -e FAULT=db_repaired contract_tests/test_faults.py -s
    "${COMPOSE[@]}" stop db-java >/dev/null
    runner -e FAULT=db_down contract_tests/test_faults.py -s
    check_events db_down api
    reset_java  # the database comes back empty: migrate again
    runner -e FAULT=db_repaired contract_tests/test_faults.py -s
    "${COMPOSE[@]}" pause cache-java >/dev/null
    runner -e FAULT=cache_paused contract_tests/test_faults.py -s
    check_events cache_paused api
    "${COMPOSE[@]}" unpause cache-java >/dev/null
    "${COMPOSE[@]}" stop cache-java >/dev/null
    runner -e FAULT=cache_stopped contract_tests/test_faults.py -s
    check_events cache_stopped api
    "${COMPOSE[@]}" start cache-java >/dev/null
    "${COMPOSE[@]}" stop detector >/dev/null
    runner -e FAULT=detector_stopped contract_tests/test_faults.py -s
    check_events detector_stopped api
    "${COMPOSE[@]}" up -d --wait detector >/dev/null
    runner -e FAULT=idp_before contract_tests/test_faults.py -s
    "${COMPOSE[@]}" pause cognito >/dev/null
    runner -e FAULT=idp_paused contract_tests/test_faults.py -s
    check_events idp_paused api
    "${COMPOSE[@]}" unpause cognito >/dev/null
    runner -e FAULT=idp_repaired contract_tests/test_faults.py -s
    runner -e FAULT=idp_before contract_tests/test_faults.py -s
    "${COMPOSE[@]}" pause cognito db-java >/dev/null
    runner -e FAULT=idp_and_db_paused contract_tests/test_faults.py -s
    check_events idp_and_db_paused api
    "${COMPOSE[@]}" unpause cognito db-java >/dev/null
    runner -e FAULT=sign_in_flood contract_tests/test_faults.py -s
    local since=$(( $(date -u +%s) - 2 ))  # 2 s for clock skew; the detector's earlier lines don't count
    # Its header takes memory as fast as the processor works (up to 233 MiB in 10 s measured), and the phase is about
    # gunicorn's 10 s, not about the memory: the detector gets twice its 256 MiB, and keeps them for the few phases left.
    # Never lower the limit of the running container: while the killed worker's memory is still being freed, the kernel
    # finds no worker to kill for it and takes gunicorn's main process, and every later scan is a 503.
    docker update --memory 512m --memory-swap 512m "$("${COMPOSE[@]}" ps --quiet detector)" >/dev/null
    local detector
    detector=$(started_at detector)
    runner -e FAULT=slow_input contract_tests/test_faults.py -s
    same_container detector "$detector"  # one worker was killed, and nothing else: its log alone wouldn't tell
    # The detector's part: gunicorn's WORKER TIMEOUT line, the kill at 10 s, written during this phase.
    SINCE=$since check_events slow_input api detector
    say "detector health after slow input"
    "${COMPOSE[@]}" exec -T detector python - <<'PY'
import json
from urllib.request import urlopen

with urlopen("http://127.0.0.1:8080/healthz", timeout=3) as response:
    if response.status != 200 or json.load(response) != {"status": "ok"}:
        raise SystemExit("Unexpected detector health response after slow input")
PY
    # The API stops (SIGTERM, graceful) while the phase keeps 8 clients scanning; it starts again afterwards. The
    # detector's log shows which of the requests that failed on the client had reached the API (check_graceful.py).
    # The stop waits up to 90 s for the first answer, and 2 s more, so every
    # client is in the middle of a scan. Without an answer nothing is stopped, and check_graceful.py says why it failed.
    say "graceful stop"
    graceful_stop
    "${COMPOSE[@]}" up -d --wait api >/dev/null

    say "slow clients: 40 connections for 20 s next to a normal person (contract_tests/slow_clients.py has the longer runs)"
    started=$(started_at api)
    RUNNER=slow-clients runner -e SLOW_CLIENTS=1 contract_tests/test_slow_clients.py -s
    same_container api "$started"  # they didn't fill its memory either

    say "an unroutable database host (10.0.0.5) is never written to a log line"
    # The API and the migrate job each run once with DB_HOST=10.0.0.5: the API answers scans with the history
    # unavailable; the migrate job keeps retrying until it is stopped. Their logs are then checked like the others.
    "${COMPOSE[@]}" stop api >/dev/null
    "${COMPOSE[@]}" run -d --use-aliases --name phishdet-test-api-unroutable -e DB_HOST=10.0.0.5 api >/dev/null
    "${COMPOSE[@]}" run -d --no-deps --name phishdet-test-migrate-unroutable -e DB_HOST=10.0.0.5 migrate >/dev/null
    wait_healthy phishdet-test-api-unroutable
    runner -e FAULT=db_unroutable contract_tests/test_faults.py -s
    sleep 10  # a few of the migrate job's connection retries
    docker stop --time 20 phishdet-test-api-unroutable phishdet-test-migrate-unroutable >/dev/null
    docker logs phishdet-test-api-unroutable 2>&1 \
        | "${COMPOSE[@]}" run --rm -T runner python contract_tests/check_logs.py "api (DB_HOST=10.0.0.5)" \
            --events /results/events-db_unroutable.json
    docker logs phishdet-test-migrate-unroutable 2>&1 \
        | "${COMPOSE[@]}" run --rm -T runner python contract_tests/check_logs.py "migrate (DB_HOST=10.0.0.5)"
    docker rm phishdet-test-api-unroutable phishdet-test-migrate-unroutable >/dev/null

    say "an instance that never reached Cognito (10.0.0.5)"
    "${COMPOSE[@]}" up -d --wait api >/dev/null
    runner -e FAULT=idp_before contract_tests/test_faults.py -s
    "${COMPOSE[@]}" stop api >/dev/null
    "${COMPOSE[@]}" run -d --use-aliases --name phishdet-test-api-no-idp -e COGNITO_ENDPOINT=http://10.0.0.5:5000 \
        -e COGNITO_JWKS_URL=http://10.0.0.5:5000/keys api >/dev/null
    wait_healthy phishdet-test-api-no-idp
    runner -e FAULT=idp_unroutable contract_tests/test_faults.py -s
    docker stop --time 20 phishdet-test-api-no-idp >/dev/null
    docker logs phishdet-test-api-no-idp 2>&1 \
        | "${COMPOSE[@]}" run --rm -T runner python contract_tests/check_logs.py "api (Cognito at 10.0.0.5)" \
            --events /results/events-idp_unroutable.json
    docker rm phishdet-test-api-no-idp >/dev/null

    say "smoke_test.py"
    reset_java
    as_olga python scripts/smoke_test.py http://api:8000

    say "log lines of api, api-b, migrate, first-admin and detector, from each of their containers"
    save_logs api faults
    save_logs migrate migrate
    save_logs first-admin first-admin
    save_logs detector detector
    check_saved_logs
}

cmd_load() {
    build api detector cognito runner
    say "load_test.py, 10 and 50 threads, 30 s each: local Docker numbers, not comparable with AWS"
    reset_java
    make_people
    as_olga python scripts/load_test.py http://api:8000 --steps 10,50 --step-seconds 30
}

cmd_fixtures() {
    build api detector cognito runner
    "${COMPOSE[@]}" up -d --wait api >/dev/null
    make_people
    say "contract suite, recording its responses"
    runner contract_tests/test_contract.py contract_tests/test_accounts.py
    rm -f frontend/src/api/fixtures/*.json
    mkdir -p frontend/src/api/fixtures
    "${COMPOSE[@]}" run --rm -T runner tar -C /results/fixtures -cf - . | tar -C frontend/src/api/fixtures -xf -
    say "fixtures: $(ls frontend/src/api/fixtures | wc -l) files in frontend/src/api/fixtures"
}

case "${1:-}" in
    pytest) trap finish EXIT; cmd_pytest ;;
    java) trap finish EXIT; cmd_java ;;
    load) trap finish EXIT; cmd_load ;;
    fixtures) trap finish EXIT; cmd_fixtures ;;
    all) trap finish EXIT; cmd_pytest; cmd_java ;;
    down) down ;;
    *) echo "usage: $0 pytest|java|load|fixtures|all|down" >&2; exit 2 ;;
esac
say "done: $1"
