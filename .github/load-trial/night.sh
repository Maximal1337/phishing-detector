#!/usr/bin/env bash
# Temporary. One run of each size as in the night: a new stack, ten minutes of warm-up with a whole processor, the container
# cut down to its size, then two steps at one rate. Beside it the API's processor time and the memory of all the others.
cd "$(dirname "$0")/../.."
source scripts/load.sh
memory() {
    local name
    for name in db-java cache-java cognito detector runner; do
        echo "$1 $name now $(($(<"${GROUP[$name]}/memory.current") / 1048576)) MB, peak $(($(<"${GROUP[$name]}/memory.peak") / 1048576)) MB of $(($(<"${GROUP[$name]}/memory.max") / 1048576))"
    done >>"$DIR/memory.txt"
}
one_run() {  # $1 processors, $2 rate
    up
    memory "$1 up"
    fresh 1.0 "$2" 999999
    guard timeout 30 docker update --cpus "$1" $P-api-1 >/dev/null || leave 7 "the API's processors can't be changed to $1"
    echo "$1 cpu.max $(<"${GROUP[api]}/cpu.max")" >>"$DIR/memory.txt"
    step run "$1" "$2" 150 30
    step run "$1" "$2" 150 30
    memory "$1 end"
}
claim out/night
UP=1; guard compose build api detector cognito runner || leave 7 "an image didn't build"
(while sleep 30; do echo "$(date +%s.%N) $(docker exec phishdet-load-api-1 cat /sys/fs/cgroup/cpu.stat 2>/dev/null | awk '/^usage_usec/ {print $2}')"; done >>"$DIR/warm.txt") &
SEED=trial-6
one_run 0.5 84.6
one_run 1.0 187.5
