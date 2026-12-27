#!/usr/bin/env bash
# Temporary. How long does a new container of the API need until it is warm? Its processor time every 30 s, with a warm-up of
# 6,000 actions (71 s here) and with one of 600 s.
cd "$(dirname "$0")/../.."
source scripts/load.sh
claim out/warm
UP=1; guard compose build api detector cognito runner || leave 7 "an image didn't build"
up
(while sleep 30; do echo "$(date +%s.%N) $(docker exec phishdet-load-api-1 cat /sys/fs/cgroup/cpu.stat 2>/dev/null | awk '/^usage_usec/ {print $2}')"; done >>"$DIR/warm.txt") &
SEED=trial-5
fresh 0.5 84.6 60000
for i in 1 2 3; do step long 0.5 84.6 150 30; done
fresh 0.5 84.6 6000
for i in 1 2 3 4; do step short 0.5 84.6 150 30; done
fresh 1.0 164.2 120000
for i in 1 2; do step long 1.0 164.2 150 30; done
