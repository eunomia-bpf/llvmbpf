#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
# Count all production modules, including inline tests and blank lines.
limit() {
    local budget=$1
    shift
    test "$(cat "$@" | wc -l)" -le "$budget"
}
limit 1450 compiler/core/src/*.rs
limit 1800 compiler/{core/,}src/*.rs
limit 800 runtime/{core/,}src/*.rs
cargo build --release -p llvmbpf-compiler
cargo rustc --release -p llvmbpf-runtime --features standalone --crate-type cdylib
lib=${CARGO_TARGET_DIR:-target}/release
test "$(readelf -d "$lib/libllvmbpf_runtime.so" | awk '/NEEDED/{print $NF}')" = '[libc.so.6]'
if nm -D "$lib/libllvmbpf_runtime.so" | grep -E '__errno_location|rust_eh_personality'; then exit 1; fi
cc -Wall -Wextra -Werror -O2 -I../include tests/abi.c -L"$lib" -Wl,-rpath,"$lib" \
    -lllvmbpf_compiler -lllvmbpf_runtime -o "$lib/abi"
"$lib/abi"
