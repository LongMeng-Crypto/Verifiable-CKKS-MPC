#!/usr/bin/env bash
set -euo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"
integration_root="$repo_root/integrations/mpfhe-lattigo"
export RAYON_NUM_THREADS=4 RUST_TEST_THREADS=1 CARGO_BUILD_JOBS=1 GOMAXPROCS=4 GOMEMLIMIT=4GiB
GO_BIN=$(bash "$integration_root/scripts/bootstrap_go.sh")
export GO_BIN
export GOMODCACHE="${GOMODCACHE:-$integration_root/build/go-mod}"
export GOCACHE="${GOCACHE:-$integration_root/build/go-cache}"
bash "$integration_root/scripts/build.sh"
export CARGO_HOME="${CARGO_HOME:-$repo_root/.cargo-cache}"
export CARGO_TARGET_DIR="${MPFHE_CARGO_TARGET_DIR:-$repo_root/target/mpfhe-native}"
export RUSTFLAGS='-Ctarget-cpu=native'
python3 scripts/memory_guard.py -- cargo test --locked --release -j1 --manifest-path "$integration_root/rust/Cargo.toml" --lib -- --test-threads=1
cd "$integration_root/server"
python3 "$repo_root/scripts/memory_guard.py" -- "${GO_BIN:-go}" test -p 1 -parallel 1 ./... -run 'TestRegistryFailClosed|TestKeyRegistrationReuse|TestImportedSecret|TestAgreedSet$'
cd "$repo_root"
out=${1:-"artifacts/mpfhe-smoke-$(date -u +%Y%m%dT%H%M%SZ)"}
[[ ! -e "$out" ]] || { echo 'Use a fresh smoke output directory.' >&2; exit 2; }
mkdir -m 700 -p -- "$out"
out=$(cd -- "$out" && pwd)
for profile in b8 b16; do
    python3 scripts/memory_guard.py -- "$integration_root/build/verified-mpfhe" --rust-bin "$integration_root/build/mpfhe-zk" --out "$out/$profile" --profile "$profile" --repetitions 1 --warmup 0
done
