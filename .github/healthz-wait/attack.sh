#!/usr/bin/env bash
# Temporary. attack.sh up | attack.sh NAME IMAGE yes|dumps|no ATTACK ARGS...: one attack of contract_tests/slow_clients.py against a
# fresh API, into out/NAME.*; with "yes" also a flight recording and three thread dumps, with "dumps" only these.
# DUMPS="1 2 3 5": the dumps at these seconds of the attack, by a container that is up already. NAMED=1: as many probes again with a X-Request-Id of their own.
set -uo pipefail
cd "$(dirname "$0")/../.."; mkdir -p out
A=phishdet-test-api-1
JDK=eclipse-temurin:25.0.5.1_2-jdk-noble@sha256:e1a6ad3d4280bd8c0e501c240b51c85534caf2322a2ae9156fc64ed263f3892f
dc() { docker compose -p phishdet-test -f compose.test.yml -f .github/healthz-wait/limits.yml --profile tools "$@"; }
jdk() { docker run --rm --cpus 0.25 --memory 256m --pids-limit 100 --read-only --tmpfs /tmp --network none --security-opt no-new-privileges --cap-drop ALL --user 10001 --pid "container:$A" "$JDK" "$@"; }
if [[ $1 == up ]]; then
  set -e
  dc up -d --no-build --wait db-java cache-java cognito detector
  dc up -d --no-build --wait api
  dc run --rm -T --no-deps -e ORG_NAME=globex -e ORG_ADMIN=gus first-admin
  dc run --rm -T --no-deps runner python /tools/ready.py api
  dc run --rm -T --no-deps runner python contract_tests/accounts.py
  exit
fi
f=out/$1; export API_IMAGE=$2; jfr=$3; shift 3
dc up -d --no-build --no-deps --force-recreate --wait api >/dev/null 2>&1
e() { for s in "${@:2}"; do echo "+jdk.$1#$s"; done; }  # "+": settings=none knows no event
if [[ $jfr == yes ]]; then
  jdk jcmd 1 JFR.start name=p settings=none filename=/tmp/p.jfr $(e JavaMonitorEnter enabled=true threshold=20ms stackTrace=true) \
    $(e VirtualThreadStart enabled=true stackTrace=false) $(e VirtualThreadPinned enabled=true threshold=20ms stackTrace=true) \
    $(e VirtualThreadSubmitFailed enabled=true) $(e ThreadPark enabled=true threshold=20ms stackTrace=true) \
    $(e SocketRead enabled=true threshold=0ms throttle=off stackTrace=false) $(e SocketWrite enabled=true threshold=0ms throttle=off stackTrace=false) \
    $(e GarbageCollection enabled=true) $(e CPUTimeSample enabled=true throttle=20ms) >"$f.jcmd" 2>&1
fi
timeout 480 docker compose -p phishdet-test -f compose.test.yml -f .github/healthz-wait/limits.yml --profile tools \
  run --rm -T -e NAMED=${NAMED:-} slow-clients python /tools/waits.py "$@" --seconds 60 --warm-up 30 --alone 30 >"$f.out" 2>"$f.err" & w=$!
if [[ -n ${DUMPS:-} ]]; then
  J=$(docker run -d --rm --cpus 1 --memory 512m --pids-limit 300 --read-only --tmpfs /tmp --network none --security-opt no-new-privileges --cap-drop ALL --user 10001 --pid "container:$A" "$JDK" sleep 600)
  until grep -q '^PHASE 3' "$f.out" || ! kill -0 $w 2>/dev/null; do sleep 0.05; done
  i=0; all=()
  for s in $DUMPS; do i=$((i + 1)); (sleep "$s"; docker exec "$J" jcmd 1 Thread.dump_to_file -overwrite /tmp/td$i.txt >>"$f.jcmd" 2>&1) & all+=($!); done
  wait "${all[@]}"; docker rm -f "$J" >/dev/null
  for i in $(seq $i); do docker exec $A cat /tmp/td$i.txt >"$f.td$i.txt"; done
elif [[ $jfr != no ]]; then
  until grep -q '^PHASE 3' "$f.out" || ! kill -0 $w 2>/dev/null; do sleep 0.5; done
  for i in 1 2 3; do
    sleep 12; jdk jcmd 1 Thread.dump_to_file -overwrite /tmp/td$i.txt >>"$f.jcmd" 2>&1; docker exec $A cat /tmp/td$i.txt >"$f.td$i.txt"
  done
fi
wait $w; code=$?
if [[ $jfr == yes ]]; then
  jdk jcmd 1 JFR.stop name=p >>"$f.jcmd" 2>&1; docker exec $A cat /tmp/p.jfr >"$f.jfr"
  docker run --rm --read-only --tmpfs /tmp --network none --cap-drop ALL -v "$PWD/out:/in:ro" "$JDK" jfr print --json --stack-depth 12 --events \
    JavaMonitorEnter,VirtualThreadStart,VirtualThreadPinned,VirtualThreadSubmitFailed,ThreadPark,SocketRead,SocketWrite,GarbageCollection,CPUTimeSample \
    "/in/$(basename "$f").jfr" >"$f.events.json"
fi
echo "peak of memory and of processes $(docker exec $A cat /sys/fs/cgroup/memory.peak /sys/fs/cgroup/pids.peak 2>&1 | tr '\n' ' ')" >"$f.info"
echo "state $(docker inspect -f 'code {{.State.ExitCode}} error "{{.State.Error}}" started {{.State.StartedAt}} finished {{.State.FinishedAt}}' $A)" >>"$f.info"
echo "exit $code, API $(docker inspect -f '{{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.RestartCount}} {{.State.OOMKilled}} {{.State.Status}} {{.State.Health.Status}}' $A)" >>"$f.info"
docker logs $A >"$f.log" 2>&1
python3 .github/healthz-wait/timeline.py "$f" >"$f.txt" 2>&1 || echo "no timeline of $f"
