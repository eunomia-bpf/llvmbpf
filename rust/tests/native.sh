#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
limit() { test "$(wc -l <"$1/src/lib.rs")" -le "$2"; }
limit compiler/core 800
for crate in compiler runtime; do
    budget=1100
    if [[ $crate == runtime ]]; then budget=300; fi
    test "$(cat "$crate"/{core/,}src/lib.rs | wc -l)" -le "$budget"
done
cargo build --release -p llvmbpf-compiler
cargo rustc --release -p llvmbpf-runtime --features standalone --crate-type cdylib
lib=${CARGO_TARGET_DIR:-target}/release
test "$(readelf -d "$lib/libllvmbpf_runtime.so" | awk '/NEEDED/{print $NF}')" = '[libc.so.6]'
if nm -D "$lib/libllvmbpf_runtime.so" | grep __errno_location; then exit 1; fi
cc -Wall -Wextra -Werror -O2 -I../include tests/abi.c -L"$lib" -Wl,-rpath,"$lib" \
    -lllvmbpf_compiler -lllvmbpf_runtime -o "$lib/abi"
"$lib/abi"
