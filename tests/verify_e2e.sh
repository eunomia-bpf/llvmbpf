#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH=/usr/lib/llvm-18/bin:$PATH
opt --version | grep 'version 18\.'
(cd verification && lake build bpf-check)
cargo rustc --release -p llvmbpf-compiler --crate-type cdylib
cargo rustc --release -p llvmbpf-runtime --features standalone --crate-type cdylib
target=aarch64-unknown-linux-gnu
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    cargo rustc --release -p llvmbpf-runtime --target "$target" --features standalone --crate-type cdylib
out=$(realpath "${CARGO_TARGET_DIR:-target}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
build_runner() {
    "$1" -Wall -Wextra -Werror -O2 -Iinclude tests/execute.c -L"$2" -Wl,-rpath,"$2" \
        -lllvmbpf_runtime -o "$tmp/$3"
}
build_runner cc "$out/release" x86
build_runner aarch64-linux-gnu-gcc "$out/$target/release" arm
python3 tests/differential.py "$out/release/libllvmbpf_compiler.so" "$tmp"
cargo test -p llvmbpf-runtime rejects_invalid_layouts
