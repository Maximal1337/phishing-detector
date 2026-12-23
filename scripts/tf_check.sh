#!/usr/bin/env bash
# The only way terraform runs on infra/: every check works on the code alone, with no access to AWS. Nothing here plans
# against, reads or changes an account.
#
#   scripts/tf_check.sh                          all roots, every check
#   scripts/tf_check.sh platform service         these roots
#   scripts/tf_check.sh --only test platform     only `terraform test` (the same protection from AWS)
#
# Per root: fmt, init without a backend and with the lock file read-only, validate, tflint, checkov, terraform test. A
# root that fails doesn't stop the next one; the script fails at the end.
#
# Needs terraform 1.17, tflint 0.65 and checkov 3.4.0 (or set CHECKOV to its path). The AWS provider is never
# downloaded on a workstation: it comes from TF_PLUGIN_DIR, a folder that holds it (for example the
# .terraform/providers that an earlier `terraform init` left behind). Only CI (CI=true) downloads it.
set -euo pipefail
cd "$(dirname "$0")/.."

# terraform.exe opens C:/... but not /c/... or /tmp/..., so every path given to it is native. ci_local.sh turns Git
# Bash's own conversion off; it is needed again here, for a checkov that starts through a shell wrapper.
unset MSYS_NO_PATHCONV
native() { (cd "$1" && (pwd -W 2>/dev/null || pwd)); }

die() {
    echo "tf_check: $*" >&2
    exit 1
}

only=""
roots=()
while (($#)); do
    case $1 in
        --only)
            [[ ${2:-} == test ]] || die "--only takes one value: test"
            only=test
            shift
            ;;
        -*) die "unknown option $1" ;;
        *) roots+=("$1") ;;
    esac
    shift
done
((${#roots[@]})) || mapfile -t roots < <(cd infra && ls -d -- */ | tr -d /)
((${#roots[@]})) || die "no folders in infra/"

# Two steps on purpose: nested, a failed mktemp goes unnoticed, native "" gives the repository itself, and the trap
# would delete it.
work=$(mktemp -d)
work=$(native "$work")
finish() {
    local code=$? lines
    if ((code)) && [[ ${CI:-} == true ]]; then
        sleep 1 # until tee has written the last lines
        # What failed and where, each line once. Everything in these checks is made up, so the public page may show it.
        lines=$(grep -E 'Error|fail|\.(tf|hcl)|^  \S|tf_check:' "$work/output" |
            grep -vE '\.\.\. (pass|in progress|tearing down)$|, 0 failed' | awk '!seen[$0]++' | head -n 80 || true)
        lines=${lines//'%'/%25}
        printf '::error title=tf_check.sh::%s\n' "${lines//$'\n'/%0A}"
    fi
    rm -rf "$work"
}
trap finish EXIT
if [[ ${CI:-} == true ]]; then exec > >(tee "$work/output") 2>&1; fi

# --- no way to AWS ----------------------------------------------------------------------------------------------------
# `terraform test` applies by default, so a test without a mock would reach the real API. Three layers: no credentials
# (every AWS_* variable is dropped, and the credential and config files are real, empty files), no test file without
# mocks (check_mocks), and no route out for validate and test (a proxy address where nothing listens), which also
# stops a terraform_remote_state that a test forgot to override.
for name in $(compgen -e | grep -E '^(AWS_|TF_VAR_|TF_CLI_ARGS)' || true); do unset "$name"; done
: >"$work/no-credentials"
: >"$work/no-config"
export AWS_SHARED_CREDENTIALS_FILE="$work/no-credentials" AWS_CONFIG_FILE="$work/no-config"
export AWS_EC2_METADATA_DISABLED=true
offline() { env HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 NO_PROXY= "$@"; }

# One mock per AWS provider of the root, and no real provider block. Terraform reads tests only from the root and tests/.
check_mocks() { # $1: the root's folder
    local file files providers
    mapfile -t files < <(find "$1" "$1/tests" -maxdepth 1 \( -name '*.tftest.hcl' -o -name '*.tftest.json' \) 2>/dev/null)
    ((${#files[@]})) || die "$1 has no *.tftest.hcl: terraform test would pass without testing anything"
    providers=$(cat "$1"/*.tf | grep -c '^provider "aws"' || true)
    for file in "${files[@]}"; do
        [[ $file == *.hcl ]] || die "$file: write tests in HCL, this script can't check JSON for mocks"
        if grep -qE '^[[:space:]]*provider[[:space:]]' "$file"; then die "$file: a real provider block"; fi
        [[ $(grep -c '^mock_provider "aws"' "$file" || true) == "$providers" ]] ||
            die "$file: needs one mock_provider \"aws\" for each of the root's $providers AWS providers"
        if grep -qsE '^  alias *= *"us_east_1"' "$1"/*.tf && ! grep -qE '^  alias *= *"us_east_1"' "$file"; then
            die "$file: no mock_provider \"aws\" for the us_east_1 alias"
        fi
    done
}

# checkov 3.4.0 lets a route to the whole internet and an open rule for port 443 pass.
check_open_ranges() { # $1: the root's folder
    if grep -nF -e '0.0.0.0/0' -e '::/0' "$1"/*.tf; then die "$1: an address range open to the whole internet"; fi
}

# --- the provider -----------------------------------------------------------------------------------------------------
# One data folder outside the repository for all roots: the unpacked provider takes about 776 MB, and the repository
# may sit in a synced folder.
export TF_DATA_DIR="$work/data" TF_IN_AUTOMATION=1 CHECKPOINT_DISABLE=1
color=()
[[ -t 1 ]] || color=(-no-color)
init_args=(-backend=false -input=false -lockfile=readonly)
plugins=${TF_PLUGIN_DIR:-}
if [[ -z $plugins && ${CI:-} != true ]]; then
    die "set TF_PLUGIN_DIR to a folder that holds the AWS provider; only CI downloads it"
fi
if [[ -n $plugins ]]; then
    [[ -d $plugins ]] || die "no AWS provider in $plugins (TF_PLUGIN_DIR)"
    init_args+=("-plugin-dir=$(native "$plugins")")
fi

check_root() { # $1: the root's name
    local dir=infra/$1
    [[ -d $dir ]] || die "no folder $dir"
    printf '\n=== %s\n' "$dir"
    check_mocks "$dir"
    check_open_ranges "$dir"
    if [[ -z $only ]]; then
        terraform fmt -check -recursive "$dir"
    fi
    terraform -chdir="$dir" init "${init_args[@]}" >"$work/init.log" 2>&1 || { cat "$work/init.log" >&2; exit 1; }
    if [[ -z $only ]]; then
        offline terraform -chdir="$dir" validate "${color[@]}"
        (cd "$dir" && tflint --init && tflint --format compact)
        # A skipped check carries its reason in the code (#checkov:skip=ID:reason). checkov exits 0 also when one of its
        # checks crashes on code it can't read, so a crash is an error here, and so is a file it can't parse.
        (cd "$dir" && CKV_PARSE_ERROR_FAIL=true "${CHECKOV:-checkov}" -d . --framework terraform --quiet --compact --skip-download) 2>"$work/checkov.err" ||
            { cat "$work/checkov.err" >&2; exit 1; }
        cat "$work/checkov.err" >&2
        if grep -q 'Failed to run check' "$work/checkov.err"; then die "$dir: checkov could not run one of its checks"; fi
    fi
    offline terraform -chdir="$dir" test "${color[@]}"
}

failed=()
for root in "${roots[@]}"; do
    # A subshell with its own -e: inside "if" or "||" bash would go on after a failed check.
    set +e
    (set -e; check_root "$root")
    code=$?
    set -e
    ((code == 0)) || failed+=("$root")
done
((${#failed[@]} == 0)) || die "failed: ${failed[*]}"
printf '\ntf_check: passed for %s\n' "${roots[*]}"
