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
    # Compare fully qualified names, including the shared validator module.
    sources=("$src"/src/*.rs)
    if [[ $crate == Compiler ]]; then sources+=(../runtime/core/src/validator.rs); fi
    for file in "${sources[@]}"; do
        module=$(basename "$file" .rs)
        if [[ $module == lib ]]; then module=""; else module+=.; fi
        sed '/^#\[cfg(test)\]/,$d' "$file" |
            sed -nE "s/^(pub(\(crate\))? )?fn ([a-z_0-9]+)\(.*/${module}\3/p"
    done | sort >"$out/src"
    sed -nE 's/^def ([a-z_0-9.]+).*/\1/p' "$name/Extraction/Funs.lean" |
        grep -Ev '_loop[0-9]*(\.body)?$' | sort >"$out/defs"
    diff -u "$out/src" "$out/defs"
    echo "$crate extracted $(wc -l <"$out/src") functions"
done
