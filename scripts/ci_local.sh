#!/usr/bin/env bash
# The jobs of .github/workflows/ci.yml as local commands, in Git Bash on Windows or bash on macOS and Linux. CI only
# runs after a push; this script's output is the local proof that the same commands pass.
#
#   scripts/ci_local.sh
#
# Needs: Docker with buildx, Python 3.13 as `python` (or set PYTHON), gitleaks v8.30.1 on PATH, sha256sum and curl;
# for infra/, what scripts/tf_check.sh needs: terraform, tflint, checkov and the AWS provider already on disk.
#
# What it can't prove: ci.yml's own syntax and the Actions' behaviour; the runner's tool versions (ubuntu-latest);
# Linux file modes on a Linux checkout (it checks the modes recorded in git instead); the gitleaks job's image (the
# local gitleaks binary runs instead); the terraform and checkov jobs, which check terraform/ and not infra/.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."

PYTHON=${PYTHON:-python}
step() { printf '\n=== %s\n' "$*"; }

step "supply: pins, script modes, line endings, note references and account IDs"
"$PYTHON" -I scripts/check_repo.py --require-history

step "supply: the 7-day rule on every lock"
"$PYTHON" -I scripts/check_release_age.py requirements.lock requirements-dev.lock detector_service/requirements.lock \
    frontend/package-lock.json backend/gradle.lockfile backend/buildscript-gradle.lockfile

step "supply: the Gradle wrapper jar"
echo "621008afc4f5d59357fcf06ffa644dd5aade5e091bdc363742710445f73cdaf8  backend/gradle/wrapper/gradle-wrapper.jar" | sha256sum -c -

step "gitleaks: the whole history (local binary)"
gitleaks git --redact --no-banner .

step "infra: scripts/tf_check.sh (no access to AWS)"
bash scripts/tf_check.sh

step "backend: the image's build stage (UI checks, Java unit tests, the jar)"
# The build stage needs the web stage (the UI's checks) and the test stage (the Java unit tests); --target test alone
# would skip the UI's checks, because BuildKit builds only the stages a target needs.
docker build --platform linux/amd64 --provenance=false --sbom=false -f backend/Dockerfile --target build .

step "images: api, detector and legacy with the EC2 flags and nothing else running"
# Other host ports than the dev stack's 8000, so a running dev stack doesn't matter.
HOST_PORT=18100 bash scripts/ci_image_check.sh api backend/Dockerfile 8000
HOST_PORT=18101 bash scripts/ci_image_check.sh detector detector_service/Dockerfile 8080
HOST_PORT=18102 bash scripts/ci_image_check.sh legacy Dockerfile 8000

step "tests and integration: scripts/contract.sh all (Python suites, legacy, java)"
bash scripts/contract.sh all

step "ci_local: every job passed"
