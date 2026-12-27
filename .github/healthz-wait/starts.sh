#!/usr/bin/env bash
# Temporary. starts.sh IMAGE COUNT: fresh APIs, one at a time; at each one's first good /readyz two people, signed in on another
# instance, send 72 requests at once.
cd "$(dirname "$0")/../.."; export API_IMAGE=$1
dc() { docker compose -p phishdet-test -f compose.test.yml -f .github/healthz-wait/limits.yml --profile tools "$@"; }
dc up -d --no-build --no-deps --wait api-b >/dev/null 2>&1
for i in $(seq "$2"); do
  dc up -d --no-build --no-deps --force-recreate api >/dev/null 2>&1
  dc run --rm -T --no-deps runner python /tools/burst72.py api /readyz api-b 2>>out/starts.err | grep '^{' | tee -a out/starts.txt
  docker inspect -f '{{.Config.Image}} restarts {{.RestartCount}} killed {{.State.OOMKilled}}' phishdet-test-api-1 >>out/starts.txt
done
dc stop api-b >/dev/null 2>&1
