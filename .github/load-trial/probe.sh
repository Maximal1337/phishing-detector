#!/usr/bin/env bash
# One small container alone, without the stack: probe.py for 3 minutes, at most 5. The quiet, the watchdog and the removal are
# those of the load test (scripts/load.sh). DIR gets probe.jsonl.
#
#   REPO=a-worktree bash probe.sh DIR      once it has been quiet for ten minutes; NOW=yes: at once
HERE=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
source "${REPO:?the worktree with scripts/load.sh}/scripts/load.sh"

probe() {
    timeout -k 10 300 docker run --rm -i --name $P-probe --label com.docker.compose.project=$P --cgroup-parent phishdetload.slice \
        --network none --user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 32 \
        --memory 256m --memory-swap 256m --cpus 1.5 phishdet-load-runner python -I - "${EACH:-60}" <"$HERE/probe.py" >"$DIR/probe.jsonl"
}

claim "${1:?the folder for the results}"
[[ ${NOW:-no} == yes ]] || hold 5400 3 "it didn't get quiet" ready
say "quiet: the probe starts"
UP=1
guard probe || leave 7 "the probe broke"
say "done"
