#!/usr/bin/env bash
set -euo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    echo 'Usage: bash scripts/benchmark_mpfhe.sh [OUTPUT_DIR] [REPETITIONS=3] [WARMUPS=1] [both|b8|b16]'
    echo 'Measures six separate V2 proofs per profile; N4096, 2 parties, three Boolean ciphertexts per ENC proof.'
    echo 'Proof rows per profile: KG-P0, KG-P1, ENC-P0, ENC-P1, DEC-P0, DEC-P1.'
    echo 'Default: 8 Rayon/Go threads; 16 GiB guarded process-group budget; server uses current toy parameters.'
    exit 0
fi
[[ $# -le 4 ]] || { echo 'Too many arguments.' >&2; exit 2; }
out=${1:-"artifacts/mpfhe-$(date -u +%Y%m%dT%H%M%SZ)"}
repetitions=${2:-3}
warmups=${3:-1}
profile=${4:-both}
[[ $repetitions =~ ^[1-9][0-9]*$ && $warmups =~ ^[0-9]+$ ]] || { echo 'Invalid timing counts.' >&2; exit 2; }
case "$profile" in both) profiles=(b8 b16);; b8|b16) profiles=("$profile");; *) echo 'Profile must be both, b8, or b16.' >&2; exit 2;; esac
[[ ! -e "$out" ]] || { echo "Output already exists: $out" >&2; exit 1; }
integration_root="$repo_root/integrations/mpfhe-lattigo"
GO_BIN=$(bash "$integration_root/scripts/bootstrap_go.sh")
export GO_BIN
export GOMODCACHE="${GOMODCACHE:-$integration_root/build/go-mod}"
export GOCACHE="${GOCACHE:-$integration_root/build/go-cache}"
bash "$integration_root/scripts/build.sh"
mkdir -m 700 -p -- "$out"
out=$(cd -- "$out" && pwd)
export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-8}"
export GOMAXPROCS="${GOMAXPROCS:-8}"
export GOMEMLIMIT="${GOMEMLIMIT:-4GiB}"
python3 "$integration_root/scripts/summarize.py" --machine "$out/machine.json"
for selected in "${profiles[@]}"; do
    python3 scripts/memory_guard.py -- "$integration_root/build/verified-mpfhe" \
        --rust-bin "$integration_root/build/mpfhe-zk" --out "$out/$selected" \
        --profile "$selected" --repetitions "$repetitions" --warmup "$warmups" \
        2> >(tee "$out/$selected.log" >&2)
done
python3 "$integration_root/scripts/summarize.py" "$out"
printf 'Results: %s/comparison.md\n' "$out"
