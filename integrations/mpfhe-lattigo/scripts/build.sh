#!/usr/bin/env bash
set -euo pipefail
integration_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
repo_root=$(cd -- "$integration_root/../.." && pwd)
cd "$repo_root"
bash scripts/bootstrap_backend.sh
export CARGO_HOME="${CARGO_HOME:-$repo_root/.cargo-cache}"
export CARGO_TARGET_DIR="${MPFHE_CARGO_TARGET_DIR:-$repo_root/target/mpfhe-native}"
export CARGO_BUILD_JOBS=1
export RUST_TEST_THREADS=1
export RUSTFLAGS='-Ctarget-cpu=native'
[[ -z ${CARGO_ENCODED_RUSTFLAGS:-} ]] || { echo 'Unset CARGO_ENCODED_RUSTFLAGS.' >&2; exit 2; }
go_bin=$(bash "$integration_root/scripts/bootstrap_go.sh")
export GOMODCACHE="${GOMODCACHE:-$integration_root/build/go-mod}"
export GOCACHE="${GOCACHE:-$integration_root/build/go-cache}"
mkdir -p "$integration_root/build"
python3 scripts/memory_guard.py -- env RAYON_NUM_THREADS=4 cargo build --locked --release -j1 --manifest-path "$integration_root/rust/Cargo.toml" --bin mpfhe-zk
cp "$CARGO_TARGET_DIR/release/mpfhe-zk" "$integration_root/build/mpfhe-zk"
cd "$integration_root/server"
python3 "$repo_root/scripts/memory_guard.py" -- env GOMAXPROCS=4 GOMEMLIMIT=4GiB "$go_bin" build -p 1 -trimpath -o "$integration_root/build/verified-mpfhe" ./cmd/verified-mpfhe
printf 'Binaries: %s/build\n' "$integration_root"
