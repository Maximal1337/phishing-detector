#!/usr/bin/env bash
# Temporary. The stand-in for Cognito is killed in the middle of a step: the step must not count, exit 7.
cd "$(dirname "$0")/../.."
bash -c 'source scripts/load.sh; claim out/dead; up; fresh 0.5 4.0 120; step run 0.5 4.0 150 30; say "the step counted: WRONG"' >out/dead.out 2>&1 & p=$!
until grep -q "warm-up, 0.5" out/dead/load.log 2>/dev/null || ! kill -0 $p; do sleep 1; done
sleep 60; date -u "+%F %T the stand-in is killed"; docker kill phishdet-load-cognito-1
wait $p; echo "exit $?"
sleep 8; echo "left: containers $(docker ps -aq --filter label=com.docker.compose.project=phishdet-load | wc -l), volumes $(docker volume ls -q | grep -c phishdet-load)"
