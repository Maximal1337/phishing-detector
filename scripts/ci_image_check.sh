#!/usr/bin/env bash
# CI job "images", and scripts/ci_local.sh: build one image, check that its own user is 10001, and start it with the
# hardening flags (read-only root, /tmp in memory, no capabilities, no privilege gain) and with no database, cache or
# detector. /healthz must answer exactly {"status":"ok"} and Docker's health status must become healthy. The API's image
# must start with its JVM options and from unpacked jars, and call itself ready (/readyz) with nothing to warm up with.
# Without any setting it must refuse every call: sign-in can't be left out by mistake.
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

fail() {  # GitHub shows such a line on the run's page
    echo "::error title=ci_image_check.sh::$name: $1"
    exit 1
}

log=$(mktemp)
trap 'rm -f "$log"' EXIT
if ! docker build --progress=plain --platform linux/amd64 --provenance=false --sbom=false --build-arg APP_VERSION=ci -f "$dockerfile" \
        -t "$image" . 2>&1 | tee "$log"; then
    tests=$(grep -E ' FAILED$| FAIL ' "$log" | head -n 5 | tr '\n' ';') || true
    # What went wrong, then the step; the query of an address may hold a key.
    why=$(grep -E 'ERROR|failed to|Could not|npm error' "$log" | sed -E 's#://[^/@ ]*@#://#g; s#\?[^ "]*##g' | cut -c1-300) || true
    why="$(grep -v 'did not complete' <<<"$why" | tail -n 1) $(grep 'did not complete' <<<"$why" | tail -n 1)" || true
    fail "the image doesn't build: $tests ${why:0:300}"
fi
rm -f "$log"
trap - EXIT

# A plain `docker run` passes no --user, so an image that lost its USER line would run as root there.
user=$(docker image inspect -f '{{.Config.User}}' "$image")
if [[ $user != 10001 ]]; then
    fail "the image's user is '$user', not 10001"
fi

# Without these options the image works too, until a crafted form or a flood of large mails comes (backend/Dockerfile).
if [[ $name == api ]]; then
    entrypoint=$(docker image inspect -f '{{json .Config.Entrypoint}}' "$image")
    for option in -XX:MaxRAMPercentage=50 -XX:+UseSerialGC -XX:ActiveProcessorCount=1 -XX:MaxJavaStackTraceDepth=10 \
            -Djdk.virtualThreadScheduler.parallelism=8; do
        [[ $entrypoint == *"\"$option\""* ]] || fail "the image starts without $option"
    done
    # A zip file holds its entries' names as they are. No match counts as 0, and a missing jar as nothing.
    nested=$(docker run --rm --entrypoint grep "$image" -c BOOT-INF/lib/ /app/phishdet-api.jar) || true
    [[ $nested == 0 ]] || fail "the libraries are inside /app/phishdet-api.jar: the API could hang (backend/Dockerfile)"
fi

# A container left by an aborted run would block the name; the trap is set before the run, so it cleans up either way.
docker rm -f "$container" >/dev/null 2>&1 || true
settings=()
if [[ $name == api ]]; then  # the API refuses to start with these when the image lacks the file or can't read it
    settings=(-e DB_SSLMODE=verify-full -e DB_SSLROOTCERT=/app/rds-ca.pem)
fi
trap 'docker logs "$container" 2>&1 | tail -n 20 || true; docker rm -f "$container" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$container" -p "127.0.0.1:$host_port:$port" --read-only --tmpfs /tmp --cap-drop ALL \
    --security-opt no-new-privileges "${settings[@]}" "$image" >/dev/null

probe() {
    curl -sS --connect-timeout 2 --max-time 5 -w ' %{http_code}' "http://127.0.0.1:$host_port$1"
}

body=""
for _ in $(seq 60); do
    if body=$(probe /healthz 2>/dev/null); then
        [[ $body == *" 200" ]] && break
    else
        body="request failed or timed out"
    fi
    sleep 1
done
# Flask's jsonify adds a trailing newline before curl appends the status.
if [[ $body != '{"status":"ok"} 200' && $body != '{"status":"ok"}'$'\n'' 200' ]]; then
    fail "/healthz answered '$body', expected {\"status\":\"ok\"} 200"
fi

status=""
for _ in $(seq 90); do
    status=$(docker inspect --format '{{.State.Health.Status}}' "$container")
    [[ $status == healthy ]] && break
    sleep 1
done
if [[ $status != healthy ]]; then
    fail "health status $status"
fi

# There is no way to run the API without sign-in: with nothing configured it is healthy, and refuses every call.
if [[ $name == api ]]; then
    for _ in $(seq 40); do
        body=$(probe /readyz 2>/dev/null) || body="request failed or timed out"
        [[ $body == *" 200" ]] && break
        sleep 1
    done
    [[ $body == '{"status":"ok"} 200' ]] || fail "/readyz answered '$body': the load balancer would never send anybody"
    body=$(probe /api/version) || fail "/api/version request failed or timed out"
    if [[ $body != '{"error":"sign-in is not configured"} 503' ]]; then
        fail "/api/version answered '$body' without any sign-in settings"
    fi
fi
echo "$name: /healthz is exactly {\"status\":\"ok\"} and the container is healthy"
