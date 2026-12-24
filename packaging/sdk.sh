#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
arch=${1:-$(uname -m)}
case "$arch" in x86_64|aarch64) ;; *) echo 'expected x86_64 or aarch64' >&2; exit 1;; esac
# Run on the matching native Linux runner so the CLI and both archives agree.
test "$(uname -s)" = Linux
test "$(uname -m)" = "$arch"
version=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "llvmbpf-cli"))')
name=llvmbpf-$version-linux-$arch
out=$(realpath "${CARGO_TARGET_DIR:-target}")
dest=${2:-$out/sdk}
mkdir -p "$dest"
dest=$(realpath "$dest")
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cargo build --locked --release -p llvmbpf-runtime -p llvmbpf-cli
cargo rustc --locked --release -p llvmbpf-compiler --crate-type staticlib
mkdir -p "$stage/$name"/{lib,bin,include}
cp "$out/release/libllvmbpf_compiler.a" "$stage/$name/lib/"
# A std wrapper supplies the same panic runtime as the compiler static archive.
# The no_std loader itself is unchanged; combining two panic handlers would fail.
printf 'extern crate llvmbpf_runtime;\n' >"$stage/runtime.rs"
rustc --edition=2021 --crate-type staticlib --crate-name llvmbpf_runtime_sdk \
    -C panic=abort -O --extern llvmbpf_runtime="$out/release/libllvmbpf_runtime.rlib" \
    -L dependency="$out/release/deps" "$stage/runtime.rs" \
    -o "$stage/$name/lib/libllvmbpf_runtime.a"
cp "$out/release/llvmbpf" "$stage/$name/bin/"
cp include/llvmbpf_{compiler,runtime}.h "$stage/$name/include/"
cp LICENSE "$stage/$name/"
# Link and execute the public C ABI against exactly the shipped archives.
cc -std=c11 -Wall -Wextra -Werror -O2 -I"$stage/$name/include" tests/abi.c     "$stage/$name/lib/libllvmbpf_compiler.a" "$stage/$name/lib/libllvmbpf_runtime.a"     -ldl -lpthread -lm -o "$stage/abi"
"$stage/abi"
"$stage/$name/bin/llvmbpf" --help
(cd "$stage/$name" && find bin lib include LICENSE -type f -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS)
(cd "$stage/$name" && sha256sum -c SHA256SUMS)
tar -C "$stage" -czf "$dest/$name.tar.gz" "$name"
(cd "$dest" && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256")
echo "$dest/$name.tar.gz"
