#!/usr/bin/env bash
# Temporary. The process that leads the load test is killed while its stack runs: does the stack go away by itself?
cd "$(dirname "$0")/../.."
left() { echo "$1: containers $(docker ps -aq --filter label=com.docker.compose.project=phishdet-load | wc -l), volumes $(docker volume ls -q | grep -c phishdet-load), networks $(docker network ls --format '{{.Name}}' | grep -c phishdet-load), tidy $(pgrep -fc 'load.sh tidy')"; }
left "before"
bash -c 'source scripts/load.sh; claim out/killed; up; echo up; sleep 600' >out/killed.out 2>&1 & p=$!
until grep -qx up out/killed.out || ! kill -0 $p; do sleep 1; done
left "the stack is up"
kill -9 $p; sleep 40
left "40 s after kill -9"
