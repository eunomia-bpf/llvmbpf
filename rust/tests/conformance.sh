#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=${RUNNER_TEMP:-${TMPDIR:-/tmp}}
suite=$root/bpf_conformance
revision=698e379525f44cf422bc1dbd43efe8495a76ab87
if [[ ! -d "$suite/.git" ]]; then
    git clone https://github.com/Alan-Jowett/bpf_conformance.git "$suite"
    git -C "$suite" checkout "$revision"
    git -C "$suite" submodule update --init --recursive
fi
test "$(git -C "$suite" rev-parse HEAD)" = "$revision"
cmake -S "$suite" -B "$root/build" -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build "$root/build" --target bpf_conformance_runner
p=llvmbpf-conformance-plugin
cargo build -p "$p" --release
out=${CARGO_TARGET_DIR:-target}
unset VBPF_AARCH64_PLUGIN
case "$1" in
    aarch64)
        target=aarch64-unknown-linux-gnu
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
            cargo build -p "$p" --target "$target" --release
        export VBPF_AARCH64_PLUGIN="$out/$target/release/$p"
        ;;
    x86_64) ;;
    *) exit 1 ;;
esac
run() {
    local log="$root/$1-$2.log"
    "$root/build/bin/bpf_conformance_runner" --cpu_version v4 \
        --test_file_directory "$suite/tests" --plugin_path "$out/release/$p" | tee "$log"
    grep -Fx 'Passed 312 out of 312 tests.' "$log"
}
unset VBPF_LLVM
run "$1" native
export VBPF_LLVM=1
run "$1" llvm
