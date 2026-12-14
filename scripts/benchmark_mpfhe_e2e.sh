#!/usr/bin/env bash
set -euo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    echo 'Usage: bash scripts/benchmark_mpfhe_e2e.sh [OUTPUT_DIR] [SETUPS=3] [REQUESTS=10] [WARMUPS=1] [both|8192|65536] [both|b8|b16]'
    echo 'Runs independent key setups and fresh verified requests, serially, on both server presets and both proof profiles.'
    exit 0
fi
[[ $# -le 6 ]] || { echo 'Too many arguments.' >&2; exit 2; }
out=${1:-"artifacts/mpfhe-e2e-$(date -u +%Y%m%dT%H%M%SZ)"}
setups=${2:-3}
requests=${3:-10}
warmups=${4:-1}
[[ $setups =~ ^[1-9][0-9]*$ && $requests =~ ^[1-9][0-9]*$ && $warmups =~ ^(0|[1-9][0-9]*)$ ]] || { echo 'Invalid sample counts.' >&2; exit 2; }
case ${5:-both} in both) rings=(13 16);; 8192) rings=(13);; 65536) rings=(16);; *) echo 'Unsupported server degree.' >&2; exit 2;; esac
case ${6:-both} in both) profiles=(b8 b16);; b8|b16) profiles=("$6");; *) echo 'Unsupported proof profile.' >&2; exit 2;; esac
[[ ! -e "$out" ]] || { echo "Output already exists: $out" >&2; exit 1; }

integration_root="$repo_root/integrations/mpfhe-lattigo"
GO_BIN=$(bash "$integration_root/scripts/bootstrap_go.sh")
export GO_BIN
bash "$integration_root/scripts/build.sh"
runner="$integration_root/build/verified-mpfhe"
reporter="$integration_root/scripts/summarize.py"
mkdir -m 700 -p -- "$out"
out=$(cd -- "$out" && pwd)
export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-8}"
export GOMAXPROCS="${GOMAXPROCS:-8}"
export GOMEMLIMIT="${GOMEMLIMIT:-8GiB}"
python3 "$reporter" --machine "$out/machine.json"
for log_n in "${rings[@]}"; do
    server_dir="$out/n$((1 << log_n))"
    python3 scripts/memory_guard.py --expected-mib 1024 -- "$runner" --preflight --server-log-n "$log_n" --out "$server_dir/preflight"
    if [[ $log_n == 16 ]]; then
        python3 "$reporter" --check-preset "$server_dir/preflight/parameters.json" "$integration_root/audited-server.json"
        expected_mib=14336
    else
        expected_mib=8192
    fi
    for profile in "${profiles[@]}"; do
        for ((index=0; index<setups; index++)); do
            printf -v label 'setup-%03d' "$index"
            case_dir="$server_dir/$profile"
            mkdir -p -- "$case_dir"
            python3 scripts/memory_guard.py --expected-mib "$expected_mib" -- "$runner" \
                --server-log-n "$log_n" --profile "$profile" --out "$case_dir/$label" \
                --rust-bin "$integration_root/build/mpfhe-zk" --requests "$requests" --request-warmup "$warmups" \
                2>&1 | tee "$case_dir/$label.log"
            cmp "$server_dir/preflight/parameters.json" "$case_dir/$label/parameters.json"
        done
    done
done
python3 "$reporter" --e2e "$out"
printf 'Results: %s/comparison.md\n' "$out"
