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
# Explicit per-crate source line budgets (verified BPF core keeps its original <= 800 line cap).
test "$(wc -l < compiler/src/core.rs)" -le 800
test "$(cat compiler/src/*.rs | wc -l)" -le 2750
test "$(cat runtime/src/*.rs | wc -l)" -le 520
test "$(cat cli/src/*.rs | wc -l)" -le 450
test "$(cat plugin/src/*.rs | wc -l)" -le 320
cargo build --release -p llvmbpf-cli -p llvmbpf-conformance-plugin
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
plugin="$lib/llvmbpf-conformance-plugin"
# Verify --help indentation matches the original CLI format.
"$cli" --help >"$tmp/help.txt"
test "$(sed -n '2p' "$tmp/help.txt")" = "       llvmbpf compile-aot <prog.bin> <out.vbpf> [--arch x86_64|aarch64]"
test "$(sed -n '4p' "$tmp/help.txt")" = "Only run trusted native images with valid memory accesses."
# Return the first byte of the input buffer.
printf '\x71\x10\x00\x00\x00\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00' >"$tmp/load.bin"
"$cli" emit-ir "$tmp/load.bin" >"$tmp/load.ll"
grep -q 'define i64 @bpf_main' "$tmp/load.ll"
"$cli" compile-aot "$tmp/load.bin" "$tmp/load.vbpf"
test "$("$cli" run "$tmp/load.vbpf" 2aff)" = 42
if "$cli" run "$tmp/load.vbpf" 2 2>"$tmp/bad_hex.err"; then exit 1; fi
grep -q 'expected pairs of hexadecimal digits' "$tmp/bad_hex.err"
if "$cli" compile-aot "$tmp/load.bin" "$tmp/bad.vbpf" --arch bogus 2>"$tmp/bad_arch.err"; then exit 1; fi
grep -q 'usage: llvmbpf' "$tmp/bad_arch.err"
"$cli" compile-aot "$tmp/load.bin" "$tmp/arm.vbpf" --arch aarch64
test "$(od -An -tu2 -j6 -N2 "$tmp/arm.vbpf" | tr -d ' ')" = 2
# Verify plugin accepts u8::from_str_radix-style hex tokens (+f, 0ff) and exits without panicking on invalid input.
test "$(printf '71 10 00 00 00 00 00 00 95 00 00 00 00 00 00 00' | "$plugin" '+f 0ff')" = "f"
if printf 'not-hex' | "$plugin" "" 2>"$tmp/plugin.err"; then exit 1; fi
if grep -q 'panicked at' "$tmp/plugin.err"; then exit 1; fi
