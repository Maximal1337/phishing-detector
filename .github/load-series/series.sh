#!/usr/bin/env bash
# Temporary, never merged. The series of the load test on a runner of GitHub Actions, one call for each step of the job. The
# rule is docs/load_test.md; what this machine changes is rule.md beside this file. The stack, the watchdog and one step of load
# are scripts/load.sh.
#
#   series.sh DIR build              the images
#   series.sh DIR probe start|end    does the host leave this machine alone? If not: exit 10
#   series.sh DIR pilots             the rehearsal, a pilot of each size, and what the runs can answer
#   series.sh DIR next               the run that is due, when there is still time for it
#   series.sh DIR half-hour
#
# DIR/results has a line for each: what, the number of the last passed rate in RATES (-1: below the first), in words. After each
# call shown.py puts the new lines on the run's page. Exit codes: those of load.sh; 4 no time left in the middle of something;
# 5 the API failed a step twice without using its processor up; 8 the rehearsal failed, or the images aren't this commit's;
# 10 the host takes processors away; 124 or 137 the end of the job's time.
SELF=$(realpath "${BASH_SOURCE[0]}") HERE=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
source "$HERE/../../scripts/load.sh"

# A trial of these scripts sets shorter ones. Seconds of a step and how many of them don't count; actions of warm-up.
RATES=(${ONLY_RATES:-4.0 4.6 5.2 6.0 6.8 7.8 8.9 10.1 11.6 13.2 15.1 17.2 19.7 22.4 25.6 29.3 33.4 38.1 43.6 49.7 56.8 64.9 74.1
    84.6 96.6 110.3 126.0 143.8 164.2 187.5 214.1 244.5 279.2})
RUN_STEP=${RUN_STEP:-150 30} PILOT_STEP=${PILOT_STEP:-60 10} HALF_STEP=${HALF_STEP:-1830 30}
PILOT_WARM=${PILOT_WARM:-720} RUN_WARM=${RUN_WARM:-999999}  # fresh stops after 600 s
# Minutes since the job began: the latest start of a pair, of any other run and of the half hour, and the end of everything.
LAST_PAIR=${LAST_PAIR:-210} LAST_RUN=${LAST_RUN:-250} LAST_HALF=${LAST_HALF:-285} END=${END:-330}
LEAST_IDLE=${LEAST_IDLE:-0.15} MOST_GAPS=${MOST_GAPS:-3} LEAST_RUNS=${LEAST_RUNS:-3}

now() { date +%s; }
minute() { echo $((($(now) - $(<"$DIR/begun")) / 60)); }
result() { awk -v run="$1" '$1 == run {last = $2} END {print last}' "$DIR/results"; }
save() { echo "$*" >>"$DIR/results"; say "result: $*"; }

# Also the machine's idle share. Below LEAST_IDLE a step isn't valid, as with a helper that is too busy.
eval "$(declare -f measured | sed '1s/measured/of_the_stack/')"
measured() {
    local counted piece rest idle
    counted=$(cat)
    { read -r piece; read -r rest; } < <(of_the_stack <<<"$counted")
    idle=$(awk '$1 == "cpu" {all = 0; for (i = 2; i <= 9; i++) all += $i; idle = $5 + $6
        if (seen++) printf "%.3f", (idle - idle0) / (all - all0); all0 = all; idle0 = idle}' <<<"$counted")
    ! awk "BEGIN {exit !($idle < $LEAST_IDLE)}" || rest+=" machine"
    printf '"machine_idle": %s, %s\n%s\n' "$idle" "$piece" "$rest"
}

try() {  # $1 to $5 as for step, $6: so many failures end it. Until it passes, has failed that often, or wasn't valid twice
    local failed=0 invalid=0 i
    REASONS=  # of the times that this step wasn't valid
    while :; do
        ((!NOISY)) || hold $((DEADLINE - $(now))) 4 "no time left, and not quiet" quiet 5
        for ((i = 0; i < 30; i++)); do healthy && break; guard sleep 2; done  # not still "unhealthy" from the last overload
        (($(now) + $4 + 60 < DEADLINE)) || leave 4 "no time left for another step"
        step "${@:1:5}"
        [[ " $WHY " != *" others "* ]] || NOISY=1  # the repeat waits for quiet
        [[ $1 != pilot* || $WHY != *cognito* ]] || judge_anyway
        case $VERDICT in
            passed) return ;;
            failed) ((++failed < $6)) || return 0 ;;
            invalid) REASONS+=" $WHY"; ((++invalid < 2)) || return 0 ;;
        esac
    done
}

judge_anyway() {  # a pilot's step with a stand-in for Cognito above 80 % or at its limit: that alone doesn't end the pilot
    BUSY=1
    [[ $WHY =~ ^(cognito ?)?(cognito-at-its-limit)?$ ]] || return 0
    VERDICT=failed
    ((SICK)) || ! grep -q '"passed": true' "$DIR/step.json" || VERDICT=passed
}

stack() {  # a new one for each run; its images were built from this commit
    local name
    up
    for name in api detector cognito runner; do
        [[ $(timeout 5 docker inspect -f '{{index .Config.Labels "phishdet.commit"}}' $P-$name-1) == "$COMMIT" ]] \
            || leave 8 "the image of $name isn't from ${COMMIT:0:7}"
    done
}

# A new API of $1 processors. It warms up at rate $2 with a whole processor, so that both sizes begin with equally warm code.
warm() {
    fresh 1.0 "$2" "$3"
    guard timeout 30 docker update --cpus "$1" $P-api-1 >/dev/null || leave 7 "the API's processors can't be changed to $1"
    awk "{exit !(\$1 == $1 * \$2)}" "${GROUP[api]}/cpu.max" || leave 7 "the API doesn't have $1 processors"
}

probe() {  # $1 start or end
    local gaps
    alone() {
        timeout -k 10 300 docker run --rm -i --name $P-probe --label com.docker.compose.project=$P \
            --cgroup-parent phishdetload.slice --network none --user 10001:10001 --read-only --cap-drop ALL \
            --security-opt no-new-privileges --pids-limit 32 --memory 256m --memory-swap 256m --cpus 1.5 \
            $P-runner python -I - "${PROBE_SECONDS:-60}" <"$HERE/probe.py" >"$DIR/probe-$1.jsonl"
    }
    guard alone "$1" || leave 7 "the probe broke"
    gaps=$(sed -n 's/.*"machine stood still": {[^}]*"over 5 ms": \([0-9]*\).*/\1/p' "$DIR/probe-$1.jsonl")
    [[ -n $gaps ]] || leave 7 "the probe has no number of pauses"
    if ((gaps > MOST_GAPS)); then
        save "probe:$1" unfit "$gaps pauses over 5 ms, at most $MOST_GAPS are allowed"
        leave 10 "the host takes processors away from this machine"
    fi
    save "probe:$1" fit "$gaps pauses over 5 ms"
}

rehearse() {  # 4 actions a second must pass, the last rate must not, and each number that the evaluation reads must be there
    local part last
    SEED=rehearsal
    warm 0.5 4.0 "$PILOT_WARM"
    try rehearsal 0.5 4.0 $RUN_STEP 2
    [[ $VERDICT == passed ]] || leave 8 "4 actions a second: $VERDICT $WHY"
    step rehearsal 0.5 "${RATES[-1]}" $PILOT_STEP
    grep -q '"passed": false' "$DIR/step.json" || leave 8 "${RATES[-1]} actions a second passed with half a processor"
    last=$(grep '"for": "rehearsal"' "$DIR/steps.jsonl" | tail -n 2)  # a step that wasn't valid at first has a line more
    for part in machine_idle others cpu at_limit api_peak_mb scans_in_1s failed failures sent_in_50ms scan history page; do
        [[ $(grep -c "\"$part\": " <<<"$last") == 2 ]] || leave 8 "$part is missing in steps.jsonl"
    done
    last=$(sed 's/.*"cpu": {\([^}]*\)}.*/\1/' <<<"$last")  # the same names stand in at_limit too
    for part in db-java cache-java detector runner api; do
        [[ $(grep -c "\"$part\": [0-9.]*[1-9]" <<<"$last") == 2 ]] || leave 8 "$part has no processor time"
    done  # cognito works only when somebody's sign-in is renewed: 0.000 of a processor is an honest number for it
    [[ $(grep -c '"cognito": [0-9]' <<<"$last") == 2 ]] || leave 8 "cognito has no number of processors"
    save rehearsal passed
}

# $1 processors, at every second rate until the first failure. A step that wasn't valid twice says nothing about the API: the
# pilot goes on without it. SEEN: the pilot ended because the API had used its processor up.
pilot() {
    local i best=0 BUSY=
    SEED=pilot SEEN=
    warm "$1" 4.0 "$PILOT_WARM"
    for ((i = 0; i < ${#RATES[@]}; i += 2)); do
        try "pilot:$1" "$1" "${RATES[i]}" $PILOT_STEP 1
        [[ $VERDICT != failed ]] || break
        [[ $VERDICT != passed ]] || best=$i
    done
    [[ $VERDICT != failed ]] || ! awk "BEGIN {exit !($API >= 0.8 * $1)}" || SEEN=1
    save "pilot:$1" "$best" "${RATES[best]}/s, then: $VERDICT${WHY:+ ($WHY)}"
    [[ -n $BUSY ]] || return 0
    RENEW=0.26; echo $RENEW >"$DIR/renew"
    say "the stand-in for Cognito is too busy: from now on 26 % renew"
}

decide() {  # after the pilots: pairs of both sizes, or all the runs for the half one (rule.md)
    local further=$(($(result pilot:1.0) - $(result pilot:0.5)))
    if [[ $(<"$HERE/left") != all ]]; then save plan left "what the job before left over: $(<"$HERE/left")"
    elif [[ -n $SEEN ]]; then save plan pairs "the limit of a whole processor can be seen on this machine"
    elif ((further >= 5)); then save plan pairs "a whole processor got $further rows further in the pilot, 5 are enough"
    else save plan half "a whole processor got $further rows further in the pilot, and this machine can't show its limit"; fi
}

runs() {  # pair:processors; the pair's number is the seed
    case $(result plan) in
        pairs) echo 1:0.5 1:1.0 2:1.0 2:0.5 3:0.5 3:1.0 ;;
        half) echo 1:0.5 2:0.5 3:0.5 4:0.5 5:0.5 6:0.5 ;;
        left) cat "$HERE/left" ;;
    esac
}

next() {  # a run that hasn't begun, else one that is void for the first time and not because it was cold
    local all run due= latest=$LAST_RUN i
    [[ -n $(result plan) ]] || leave 8 "no plan: the pilots come first"
    all=($(runs))
    for ((i = 0; i < ${#all[@]}; i++)); do
        [[ -z $(result "${all[i]}") ]] || continue
        due=${all[i]}
        [[ " ${all[*]:0:i} " == *" ${due%:*}:"* || " ${all[*]:i+1} " != *" ${due%:*}:"* ]] || latest=$LAST_PAIR
        break
    done
    [[ -n $due ]] || for run in "${all[@]}"; do
        [[ $(result "$run") == void && $(grep -c "^$run " "$DIR/results") == 1 ]] || continue
        ! grep -q "^$run void cold" "$DIR/results" || continue
        due=$run; break
    done
    [[ -n $due ]] || { say "no run is due"; return 0; }
    (($(minute) <= latest)) || { say "no time for $due in minute $(minute): the latest start is $latest"; return 0; }
    run "$due"
}

run() {  # $1 pair:processors. Up from two rates below the pilot's last; if the first one fails twice, down until one passes
    local size=${1#*:} best= i start cost
    start=$(($(result "pilot:$size") - 2)); ((start > 0)) || start=0
    SEED=${1%:*}
    stack
    warm "$size" "${RATES[start]}" "$RUN_WARM"
    for ((i = start; i < ${#RATES[@]}; i++)); do
        try "$1" "$size" "${RATES[i]}" $RUN_STEP 2
        [[ $VERDICT == passed ]] || break
        best=$i
    done
    [[ $VERDICT != failed ]] || in_the_api "$1" "$size" "${RATES[i]}"
    if [[ $VERDICT == failed && -z $best ]]; then
        cost=$(awk "BEGIN {print $API / ${RATES[i]}}")  # of an action that was planned
        for ((i = start - 1, best = -1; i >= 0; i--)); do
            try "$1" "$size" "${RATES[i]}" $RUN_STEP 2
            [[ $VERDICT != passed ]] || best=$i
            [[ $VERDICT == failed ]] || break
            in_the_api "$1" "$size" "${RATES[i]}"
        done
        ((i >= 0)) || i=0
        if [[ $VERDICT != invalid ]] && awk "BEGIN {exit !($cost >= 1.15 * $API / ${RATES[i]})}"; then
            save "$1" void "cold: the first rate took $cost processor seconds for an action, ${RATES[i]}/s only $API / ${RATES[i]}"
            return
        fi
    fi
    if [[ $VERDICT == invalid && ${best:--1} -ge 0 && ! $REASONS =~ others|noise ]]; then
        save "$1" "$best" "at least ${RATES[best]}/s, then a helper or the machine was the limit:$REASONS"
    elif [[ $VERDICT == invalid ]]; then save "$1" void "not valid twice at ${RATES[i]}/s: $WHY"
    elif ((best < 0)); then save "$1" -1 "below ${RATES[0]}/s"
    elif ((best == ${#RATES[@]} - 1)); then save "$1" "$best" "at least ${RATES[best]}/s"
    else save "$1" "$best" "${RATES[best]}/s"; fi
}
in_the_api() { awk "BEGIN {exit !($API >= 0.8 * $2)}" || leave 5 "$1 failed at $3/s with only $API of $2 processors used"; }

half_hour() {  # half a processor at 60 % of the median of its maxima in this job (of an even number the lower one)
    local all=() middle rate run value
    for run in $(runs); do
        value=$(result "$run")
        [[ $run != *:0.5 || -z $value || $value == void ]] || all+=("$value")
    done
    ((${#all[@]} >= LEAST_RUNS)) || { say "no half hour: only ${#all[@]} runs of the half one are valid"; return 0; }
    (($(minute) <= LAST_HALF)) || { say "no half hour in minute $(minute): the latest start is $LAST_HALF"; return 0; }
    middle=$(printf '%s\n' "${all[@]}" | sort -n | sed -n $(((${#all[@]} + 1) / 2))p)
    ((middle >= 0)) || leave 5 "half a processor carries less than ${RATES[0]}/s: no rate for the half hour"
    rate=$(awk "BEGIN {print 0.6 * ${RATES[middle]}}")
    SEED=half-hour
    stack
    warm 0.5 "$rate" "$RUN_WARM"
    try half-hour 0.5 "$rate" $HALF_STEP 1
    [[ $VERDICT == invalid ]] && save half-hour void "not valid twice: $WHY" || save half-hour "$VERDICT" "$rate/s, the API used $API"
}

[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0
if [[ -z ${ENDS:-} ]]; then  # every call ends with the job's time; what a kill leaves is the work of load.sh tidy
    cd "$OLDPWD"; mkdir -p "$1"; [[ -s $1/begun ]] || now >"$1/begun"
    export ENDS=$(($(<"$1/begun") + END * 60)); [[ ${*:2} != "probe end" ]] || ENDS=$(($(now) + 600))
    code=0
    if ((ENDS - $(now) < 60)); then echo "no time for ${*:2}"; code=4
    else timeout -k 60 $((ENDS - $(now))) bash "$SELF" "$@" || code=$?; fi
    python3 "$HERE/shown.py" "$1" "$code" "${*:2}"
    exit $code
fi
claim "$1"
DEADLINE=$ENDS
touch "$DIR/results"; [[ ! -s $DIR/renew ]] || RENEW=$(<"$DIR/renew")
case ${*:2} in
    build) UP=1; guard compose build api detector cognito runner || leave 7 "an image didn't build, see load.log" ;;
    "probe start" | "probe end") UP=1; probe "$3" ;;
    pilots) stack; rehearse; pilot 0.5; pilot 1.0; decide ;;
    next) next ;;
    half-hour) half_hour ;;
    *) leave 2 "what is \"${*:2}\"?" ;;
esac
say "${*:2} ended in minute $(minute)"
