#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
for crate in Compiler Runtime; do
    src=../${crate,,}/core
    name=Llvmbpf${crate}Core
    (cd "$src" && cargo hax into --output-dir "$out/$crate" lean)
    for f in Extraction.lean Extraction Assumptions; do
        diff -ru "$name/$f" "$out/$crate/$name/$f"
    done
    sed '/^#\[cfg(test)\]/,$d' "$src/src/lib.rs" | sed -nE 's/^(pub )?fn ([a-z_0-9]+)\(.*/\2/p' | sort >"$out/src"
    sed -nE 's/^def ([a-z_0-9]+).*/\1/p' "$name/Extraction/Funs.lean" | grep -v '_loop$' | sort >"$out/defs"
    diff -u "$out/src" "$out/defs"
    echo "$crate extracted $(wc -l <"$out/src") functions"
done
