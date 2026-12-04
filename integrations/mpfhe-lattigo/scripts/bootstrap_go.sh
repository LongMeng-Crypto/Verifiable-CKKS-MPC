#!/usr/bin/env bash
set -euo pipefail
integration_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if [[ -n ${GO_BIN:-} ]]; then
    command -v "$GO_BIN" >/dev/null || { echo "GO_BIN not found: $GO_BIN" >&2; exit 1; }
    printf '%s\n' "$(command -v "$GO_BIN")"
    exit 0
fi
version=1.26.11
checksum=9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec
toolchain="$integration_root/build/toolchains/go$version"
if [[ ! -x "$toolchain/bin/go" ]]; then
    [[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || { echo 'Automatic Go bootstrap supports Linux amd64; set GO_BIN for this platform.' >&2; exit 1; }
    mkdir -p "$integration_root/build/toolchains"
    staging=$(mktemp -d "$integration_root/build/toolchains/download.XXXXXX")
    trap 'rm -rf -- "$staging"' EXIT
    echo "Downloading official Go $version (SHA-256 checked)" >&2
    curl --fail --location --proto '=https' --tlsv1.2 "https://go.dev/dl/go$version.linux-amd64.tar.gz" -o "$staging/go.tar.gz"
    printf '%s  %s\n' "$checksum" "$staging/go.tar.gz" | sha256sum --check --status
    tar -xzf "$staging/go.tar.gz" -C "$staging"
    mv -- "$staging/go" "$toolchain"
fi
[[ $("$toolchain/bin/go" version) == "go version go$version linux/amd64" ]] || { echo 'Unexpected cached Go toolchain version.' >&2; exit 1; }
printf '%s\n' "$toolchain/bin/go"
