#!/usr/bin/env bash
# The load test: a stack with limits, a watchdog, and steps at fixed rates. docs/load_test.md has the rule.
#
#   scripts/load.sh run DIR PROCESSORS RATE...    waits until the machine has been quiet for 10 minutes, builds the images, starts
#                                                 the stack, warms up a new API container with 0.5 or 1.0 processors, then does
#                                                 a step of 150 s at each rate (actions a second). WARM: the warm-up's actions.
#
# Only for Linux with cgroup v2 and at least 8 processors. Others may work there too: when less than 15 % of the machine is
# idle over a minute, or less than 3 GB of its memory is available, the stack stops at once. DIR gets steps.jsonl (a line for
# each step), the API's log, and watch.log (a look every 10 s). Exit: 0 the steps are done, whatever they showed; 2 wrong
# call, or another load test is running; 3 it didn't get quiet; 6 stopped for the sake of others; 7 something broke.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

P=phishdet-load OURS=label=com.docker.compose.project=phishdet-load OWNER=${XDG_RUNTIME_DIR:-/tmp}/phishdet-load.pid
CORES=${CORES:-6-7} SEED=${SEED:-0} RENEW=${RENEW:-0.52}
MIN_IDLE=${MIN_IDLE:-15} MIN_FREE=${MIN_FREE:-3000}  # percent of the machine, MB
SLICE=/sys/fs/cgroup/user.slice/user-$UID.slice/user@$UID.service/phishdetload.slice  # cgroup_parent in compose.load.yml
DOCKER=$(timeout 20 docker info -f '{{.SecurityOptions}}') || true
[[ $DOCKER == *name=* ]] || { echo "Docker doesn't answer" >&2; exit 7; }
[[ $DOCKER == *rootless* ]] || SLICE=/sys/fs/cgroup/phishdetload.slice
COMMIT=$(git rev-parse HEAD) && export COMMIT  # a label of the images (compose.load.yml)
declare -A GROUP  # a container's control group
OTHERS=() IDLES=() ALL=0 IDLE=0 OWN=0 NEXT=0 LOUD=0 NOISY=0 SICK=0 UP= STEP=

# Every call of docker has an end: one that hangs would stop the watchdog, or the stop itself.
compose() { timeout "${MOST:-3600}" docker compose -p $P -f compose.test.yml -f compose.load.yml "$@" >>"$DIR/load.log" 2>&1; }
say() { printf '%(%F %T)T %s\n' -1 "$*" | tee -a "$DIR/load.log"; }
leave() { say "exit $1: $2"; exit "$1"; }
finish() {  # this project's containers, networks and volume only, by their label when compose can't; true: nothing is left
    local left
    MOST=120 compose down -v --timeout 10 || true
    timeout 20 docker ps -aq -f $OURS | timeout 60 xargs -r docker rm -f || true
    timeout 20 docker network ls -q -f $OURS | timeout 20 xargs -r docker network rm || true
    timeout 20 docker volume ls -q -f $OURS | timeout 20 xargs -r docker volume rm || true
    left=$(timeout 20 docker ps -aq -f $OURS && timeout 20 docker network ls -q -f $OURS &&
        timeout 20 docker volume ls -q -f $OURS) && [[ -z $left ]]
} >/dev/null
free_mb() { awk '/^MemAvailable/ {print int($2 / 1024)}' /proc/meminfo; }
own() { local used=0; { read -r _ used <"$SLICE/cpu.stat"; } 2>/dev/null || true; echo "$used"; }  # microseconds
healthy() { [[ $(timeout 5 docker inspect -f '{{.State.Status}} {{.State.Health.Status}} {{.RestartCount}}' $P-api-1 2>&1) == "running healthy 0" ]]; }

# --- the watchdog ---

look() {
    local user nice system idle wait irq soft steal all span own free others percent
    read -r _ user nice system idle wait irq soft steal _ </proc/stat  # hundredths of a second
    all=$((user + nice + system + idle + wait + irq + soft + steal)) idle=$((idle + wait)) own=$(own) free=$(free_mb)
    if ((ALL)); then
        ((own >= OWN)) || OWN=0  # the group is a new one
        span=$((all - ALL)) percent=$((100 * (idle - IDLE) / (all - ALL)))
        others=$(((span - idle + IDLE - (own - OWN) / 10000) * 100 * $(nproc) / span))  # hundredths of a processor
        OTHERS=("$others" "${OTHERS[@]:0:59}")
        LOUD=$((others > 100 ? LOUD + 1 : 0))
        [[ -z $UP ]] || IDLES=("$percent" "${IDLES[@]:0:5}")
        ((LOUD < 6)) || NOISY=1
        printf '%(%F %T)T others %s idle %s%% free %s MB\n' -1 "$others" "$percent" "$free" >>"$DIR/watch.log"
    fi
    ALL=$all IDLE=$idle OWN=$own
    if [[ -n $UP ]] && ((free < MIN_FREE || ${#IDLES[@]} == 6 && $(IFS=+; echo "${IDLES[*]:-0}") < 6 * MIN_IDLE)); then
        { echo 1 >"$SLICE/cgroup.kill"; } 2>/dev/null || true  # without docker, which may be the one that hangs
        timeout 20 docker ps -q -f $OURS | timeout 20 xargs -r docker kill >/dev/null || true
        leave 6 "the machine is short of processor or memory ($free MB)"
    fi
    [[ -z $STEP ]] || healthy || healthy || SICK=1
}

watch() {  # looks every 10 s until process $1 has ended; its exit status
    while kill -0 "$1" 2>/dev/null; do
        sleep 0.5
        ((SECONDS < NEXT)) || { NEXT=$((SECONDS + 10)); look; }
    done
    wait "$1"
}
guard() { "$@" & watch $!; }

hold() {  # until the command from $4 on succeeds, $1 seconds at most; then exit $2 with the text $3
    local end=$((SECONDS + $1)) code=$2 text=$3
    shift 3
    until "$@"; do ((SECONDS < end)) || leave "$code" "$text"; guard sleep 2; done
}

quiet() {  # in each of the last $1 minutes the others used half a processor at most
    local minute look sum
    ((${#OTHERS[@]} >= $1 * 6)) || return 1
    for ((minute = 0; minute < $1; minute++)); do
        sum=0
        for look in "${OTHERS[@]:minute*6:6}"; do sum=$((sum + look)); done
        ((sum <= 6 * 50)) || return 1
    done
}
ready() { quiet 10 && (($(free_mb) >= 6000 && $(df -m --output=avail . | tail -n 1) >= 10000)); }

# --- the stack ---

claim() {  # the results go to $1, and the stack is this process's until it ends, however it ends (tidy)
    DIR=$(cd "$OLDPWD" && mkdir -p "$1" && cd "$1" && pwd)
    exec 9>>"$OWNER"; flock -w 300 9 || leave 2 "the last stack is still being removed"
    ! kill -0 "$(<"$OWNER")" 2>/dev/null || leave 2 "another load test is running"
    echo $$ >"$OWNER"; exec 9>&-
    setsid bash scripts/load.sh tidy $$ "$DIR" >/dev/null 2>&1 </dev/null & disown
    trap 'for job in $(jobs -p); do pkill -P $job || true; kill $job || true; done 2>/dev/null; keep last || true; finish || true' EXIT
}

tidy() {  # a process of its own: when process $1 has ended, its stack goes, but never the stack of a later one
    while kill -0 "$1" 2>/dev/null; do sleep 5; done
    exec 9>>"$OWNER"; flock 9
    [[ $(<"$OWNER") != "$1" ]] || until finish; do sleep 10; done
}

up() {  # the people sign in once and the history gets its rows once: both stay when the API's container changes
    local name
    finish || leave 7 "the last stack doesn't go away"
    UP=1 IDLES=()
    API_CPUS=1.0 guard compose up -d --no-build --wait --wait-timeout 300 api runner || leave 7 "the stack didn't start"
    for name in db-java cache-java cognito detector runner; do group $name; done
    answers
    guard docker exec $P-runner-1 python scripts/load_test.py http://api:8000 /results/people.json --sign-in 100 \
        || leave 7 "the people couldn't sign in"
    guard docker exec $P-db-java-1 psql -q -v ON_ERROR_STOP=1 -U phishdet phishdet -c "INSERT INTO scans (scanned_at, email_sha256,
        sender_domain, verdict, score, signals, org, login) SELECT now() - i * interval '1 minute', md5(i::text) || md5('x' || i),
        'host-' || i % 5000 || '.example', CASE WHEN i % 10 = 0 THEN 'phishing' ELSE 'likely_legitimate' END, i % 10 * 5,
        '[{\"id\": \"auth.spf_fail\", \"weight\": 5}, {\"id\": \"links.punycode\", \"weight\": 5}]', 'acme',
        'load-' || lpad((i % 100)::text, 3, '0') FROM generate_series(100000, 1, -1) i" -c "ANALYZE scans" \
        || leave 7 "the history couldn't be filled"
}
group() { GROUP[$1]=$SLICE/docker-$(timeout 5 docker inspect -f '{{.Id}}' "$P-$1-1").scope || leave 7 "no container $1"; }
answers() {
    hold 300 7 "the API isn't ready after 5 minutes" guard docker exec $P-runner-1 python -c \
        "import urllib.request as u; u.urlopen('http://api:8000/readyz', timeout=5)" 2>/dev/null
}

fresh() {  # a new API container with $1 processors, held to two of the machine's; $3 actions of warm-up at rate $2
    API_CPUS=$1 guard compose up -d --no-build --no-deps --force-recreate --wait --wait-timeout 300 api || leave 7 "the API didn't start"
    group api
    guard docker exec $P-api-1 taskset -acp $CORES 1 >/dev/null || true
    guard docker exec $P-api-1 grep -q "^Cpus_allowed_list:.$CORES$" /proc/1/status || leave 7 "the API isn't held to processors $CORES"
    answers
    step warm-up "$1" "$2" "$(awk "BEGIN {s = $3 / $2; print int(s < 600 ? s : 600)}")" 0
}
keep() { timeout 30 docker logs $P-api-1 2>/dev/null | gzip >"$DIR/$1.$(date +%H%M).log.gz"; }

# --- one step ---

counters() {  # the machine's times, the whole stack's microseconds, then each container's, its periods and those at its limit
    local name
    head -n 1 /proc/stat; echo "own $(own)"
    for name in "${!GROUP[@]}"; do
        [[ -r ${GROUP[$name]}/cpu.stat ]] || continue  # a container that died has no group any more
        awk -v name="$name" '{v[$1] = $2} END {print name, v["usage_usec"], v["nr_periods"], v["nr_throttled"]}' \
            "${GROUP[$name]}/cpu.stat" 2>/dev/null || true
    done
}

# From the counters before and after: a piece of JSON, then the API's processors and what makes the step not valid.
measured() {
    awk -v cpus="$(nproc)" 'BEGIN {most["detector"] = 2; most["db-java"] = 1; most["cognito"] = most["cache-java"] = most["runner"] = 0.5}
        $1 == "cpu" {all = -all0; for (i = 2; i <= 9; i++) all += $i; idle = $5 + $6 - idle0; all0 = all; idle0 = idle; next}
        !($1 in used) {used[$1] = $2; periods[$1] = $3; held[$1] = $4; next}
        {use = ($2 - used[$1]) / 1e4 / (all / cpus)}
        $1 == "own" {others = (all - idle) / (all / cpus) - use; if (others > 0.5) bad = bad " others"; next}
        {share = $3 > periods[$1] ? ($4 - held[$1]) / ($3 - periods[$1]) : 0
            cpu = cpu comma sprintf("\"%s\": %.3f", $1, use); at_limit = at_limit comma sprintf("\"%s\": %.3f", $1, share); comma = ", "
            if ($1 == "api") api = use; else {if (use >= most[$1]) bad = bad " " $1; if (share > 0.05) bad = bad " " $1 "-at-its-limit"}}
        END {printf "\"others\": %.2f, \"cpu\": {%s}, \"at_limit\": {%s}\n%.3f%s\n", others, cpu, at_limit, api, bad}'
}

step() {  # $1 what for, $2 processors, $3 rate, $4 seconds, $5 of them not counted: sets VERDICT, WHY it isn't valid, API
    local name pid begin end piece json passed=passed
    ((!NOISY)) || hold 14400 3 "it didn't get quiet again" quiet 5
    NOISY=0 SICK=0 STEP=1
    docker exec $P-runner-1 python scripts/load_test.py http://api:8000 /results/people.json --rate "$3" --seconds "$4" \
        --skip "$5" --seed "$SEED" --renew "$RENEW" >"$DIR/step.json" 2>>"$DIR/load.log" & pid=$!
    guard sleep "$5"; begin=$(counters)
    guard sleep $(($4 - $5)); end=$(counters)  # before the last slow answers have come: the processor is as busy as in the step
    watch $pid || passed=failed
    healthy && ((!SICK)) || { SICK=1 passed=failed; }
    for name in db-java cache-java cognito detector runner; do  # without them the API fails, but not at its own limit
        [[ $end == *$'\n'"$name "[0-9]* ]] || leave 7 "$name died"
    done
    STEP=
    { read -r piece; read -r API WHY; } < <(printf '%s\n' "$begin" "$end" | measured)
    json=$(<"$DIR/step.json")
    [[ $json == *'"on_time"'* ]] || leave 7 "the generator broke, see load.log"
    [[ $json == *'"on_time": true'* ]] || WHY+=" generator"
    ((!NOISY)) || WHY+=" noise"
    WHY=${WHY# } VERDICT=${WHY:+invalid}; VERDICT=${VERDICT:-$passed}
    printf '{"for": "%s", "size": %s, "verdict": "%s", "not_valid": "%s", "unhealthy": %s, "api_peak_mb": %s, %s, "step": %s}\n' "$1" "$2" \
        $VERDICT "$WHY" $SICK $(($(cat "${GROUP[api]}/memory.peak" 2>/dev/null || echo 0) / 1048576)) "$piece" "$json" >>"$DIR/steps.jsonl"
    say "$1, $2 processors, $3/s: $VERDICT${WHY:+ ($WHY)}, the API used $API"
}

run() {
    local rate
    hold 5400 3 "it didn't get quiet" ready
    UP=1  # the watchdog may stop the build too, which isn't in the stack's own group: the first step waits for quiet again
    guard compose build api detector cognito runner || leave 7 "an image didn't build"
    up
    fresh "$1" "$2" "${WARM:-6000}"
    for rate in "${@:2}"; do step run "$1" "$rate" 150 30; done
}

[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0  # another script uses the functions
case "$# ${1:-}" in
    "3 tidy") DIR=$3; tidy "$2" ;;
    [4-9]" run" | [1-9][0-9]" run") claim "$2"; run "${@:3}"; say "done" ;;
    *) sed -n '2,/^set/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
