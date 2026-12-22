#!/usr/bin/env bash
# CI job "images", and scripts/ci_local.sh: build one image, check that its own user is 10001, and start it with the
# hardening flags (read-only root, /tmp in memory, no capabilities, no privilege gain) and with no database, cache or
# detector. /healthz must answer exactly {"status":"ok"} and Docker's health status must become
# healthy. The API without any setting must also refuse every call: sign-in can't be left out by mistake.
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

# A plain `docker run` passes no --user, so an image that lost its USER line would run as root there.
user=$(docker image inspect -f '{{.Config.User}}' "$image")
if [[ $user != 10001 ]]; then
    echo "$name: the image's user is '$user', not 10001" >&2
    exit 1
fi

# The API's jar holds code ported from Werkzeug; its BSD-3-Clause licence asks for the notice next to binary copies.
if [[ $name == api ]] && ! docker run --rm --network none --entrypoint cat "$image" /app/THIRD_PARTY.md | grep -q 'Copyright 2007 Pallets'; then
    echo "$name: /app/THIRD_PARTY.md with Werkzeug's notice is not in the image" >&2
    exit 1
fi

# A container left by an aborted run would block the name; the trap is set before the run, so it cleans up either way.
docker rm -f "$container" >/dev/null 2>&1 || true
trap 'docker logs "$container" 2>&1 | tail -n 20 || true; docker rm -f "$container" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$container" -p "127.0.0.1:$host_port:$port" --read-only --tmpfs /tmp --cap-drop ALL \
    --security-opt no-new-privileges "$image" >/dev/null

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

# There is no way to run the API without sign-in: with nothing configured it is healthy, and refuses every call.
if [[ $name == api ]]; then
    body=$(curl -sS -w ' %{http_code}' "http://127.0.0.1:$host_port/api/version")
    if [[ $body != '{"error":"sign-in is not configured"} 503' ]]; then
        echo "$name: /api/version answered '$body' without any sign-in settings" >&2
        exit 1
    fi
fi
echo "$name: /healthz is exactly {\"status\":\"ok\"} and the container is healthy"
