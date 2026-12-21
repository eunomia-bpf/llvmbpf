#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH=/usr/lib/llvm-18/bin:$PATH
opt --version | grep 'version 18\.'
(cd verification && lake build bpf-check)
cargo build --release -p llvmbpf-compiler
cargo rustc --release -p llvmbpf-runtime --features standalone --crate-type cdylib
target=aarch64-unknown-linux-gnu
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    cargo rustc --release -p llvmbpf-runtime --target "$target" --features standalone --crate-type cdylib
out=$(realpath "${CARGO_TARGET_DIR:-target}")
for lib in "$out/release" "$out/$target/release"; do
    so="$lib/libllvmbpf_runtime.so"
    test "$(readelf -d "$so" | awk '/NEEDED/{print $NF}')" = '[libc.so.6]'
    if nm -D "$so" | grep -E "__errno_location|rust_eh_personality"; then exit 1; fi
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
build_runner() {
    "$1" -Wall -Wextra -Werror -O2 -I../include tests/execute.c -L"$2" -Wl,-rpath,"$2" \
        -lllvmbpf_runtime -o "$tmp/$3"
}
build_runner cc "$out/release" x86
build_runner aarch64-linux-gnu-gcc "$out/$target/release" arm
python3 tests/differential.py "$out/release/libllvmbpf_compiler.so" "$tmp"
cargo test -p llvmbpf-runtime-core rejects_invalid_layouts
