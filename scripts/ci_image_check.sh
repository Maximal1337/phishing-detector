#!/usr/bin/env bash
# CI job "images", and scripts/ci_local.sh: build one image and start it with the EC2 flags (read-only root, /tmp in
# memory, no capabilities, no privilege gain, user 10001) and with no database, cache or detector. /healthz must
# answer exactly {"status":"ok"} and Docker's health status must become healthy.
#
#   scripts/ci_image_check.sh <name> <dockerfile> <container port>     (HOST_PORT overrides the published port)
set -euo pipefail
export MSYS_NO_PATHCONV=1  # Git Bash: pass container paths to docker unchanged
cd "$(dirname "$0")/.."

name=$1
dockerfile=$2
port=$3
host_port=${HOST_PORT:-$port}
image="phishdet-ci-$name:ci"
container="phishdet-ci-$name"

docker build --platform linux/amd64 --provenance=false --sbom=false --build-arg APP_VERSION=ci -f "$dockerfile" -t "$image" .
docker run -d --name "$container" -p "127.0.0.1:$host_port:$port" --read-only --tmpfs /tmp --cap-drop ALL \
    --security-opt no-new-privileges --user 10001 "$image" >/dev/null
trap 'docker logs "$container" 2>&1 | tail -n 20; docker rm -f "$container" >/dev/null' EXIT

body=""
for _ in $(seq 60); do
    body=$(curl -fsS "http://127.0.0.1:$host_port/healthz" 2>/dev/null) && break
    sleep 1
done
if [[ $body != '{"status":"ok"}' ]]; then
    echo "$name: /healthz answered '$body', not {\"status\":\"ok\"}" >&2
    exit 1
fi

status=""
for _ in $(seq 90); do
    status=$(docker inspect --format '{{.State.Health.Status}}' "$container")
    [[ $status == healthy ]] && break
    sleep 1
done
if [[ $status != healthy ]]; then
    echo "$name: health status $status" >&2
    exit 1
fi
echo "$name: /healthz is exactly {\"status\":\"ok\"} and the container is healthy"
