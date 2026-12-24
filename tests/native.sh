#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
test -z "$(git ls-files '*.cpp' '*.hpp' '*.cc' '*.cxx' '*CMakeLists.txt' '*.cmake')"
test -z "$(git ls-files '*rustfmt.toml')"
test -z "$(git ls-files 'build.rs' '*/build.rs')"
if grep -rnE 'rustfmt[[:space:]]*::[[:space:]]*skip' compiler/ runtime/ plugin/ cli/; then
    exit 1
fi
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
# Unified crates: no compiler/core or runtime/core split; compiler-enforced #![forbid(unsafe_code)] in all 6 verified modules.
test ! -d compiler/core
test ! -d runtime/core
for mod in runtime/src/loader.rs compiler/src/core.rs compiler/src/ir_emit.rs compiler/src/pipeline.rs cli/src/logic.rs plugin/src/logic.rs; do
    grep -q '^#!\[forbid(unsafe_code)\]' "$mod"
done
cargo build --release -p llvmbpf-cli
cargo rustc --release -p llvmbpf-compiler --crate-type cdylib,staticlib
cargo rustc --release -p llvmbpf-runtime --features standalone --crate-type cdylib
lib=${CARGO_TARGET_DIR:-target}/release
test "$(readelf -d "$lib/libllvmbpf_runtime.so" | awk '/NEEDED/{print $NF}')" = '[libc.so.6]'
if nm -D "$lib/libllvmbpf_runtime.so" | grep __errno_location; then exit 1; fi
cc -std=c11 -Wall -Wextra -Werror -O2 -Iinclude tests/abi.c -L"$lib" -Wl,-rpath,"$lib" \
    -lllvmbpf_compiler -lllvmbpf_runtime -o "$lib/abi"
"$lib/abi"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cli="$lib/llvmbpf"
# Return the first byte of the input buffer.
printf '\x71\x10\x00\x00\x00\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00' >"$tmp/load.bin"
"$cli" emit-ir "$tmp/load.bin" >"$tmp/load.ll"
grep -q 'define i64 @bpf_main' "$tmp/load.ll"
"$cli" compile-aot "$tmp/load.bin" "$tmp/load.vbpf"
test "$("$cli" run "$tmp/load.vbpf" 2aff)" = 42
if "$cli" run "$tmp/load.vbpf" 2; then exit 1; fi
"$cli" compile-aot "$tmp/load.bin" "$tmp/arm.vbpf" --arch aarch64
test "$(od -An -tu2 -j6 -N2 "$tmp/arm.vbpf" | tr -d ' ')" = 2
