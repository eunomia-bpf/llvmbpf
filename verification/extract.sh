#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

crates=(
  "compiler:LlvmbpfCompiler"
  "runtime:LlvmbpfRuntime"
  "cli:LlvmbpfCli"
  "plugin:LlvmbpfConformancePlugin"
)

for entry in "${crates[@]}"; do
    dir=${entry%%:*}
    name=${entry##*:}
    (cd "../$dir" && cargo hax into --output-dir "$out/$dir" lean --charon-args='--rustc-arg=--cfg=charon')
    for f in Extraction.lean Extraction Assumptions; do
        diff -ru "$name/$f" "$out/$dir/$name/$f"
    done
    # Zero external assumptions across every extracted crate.
    if grep -rnE '^\s*axiom\b' "$name/Assumptions"; then
        echo "ERROR: external axiom found in $name/Assumptions" >&2
        exit 1
    fi
    defs=$(grep -cE '^def ' "$name/Extraction/Funs.lean" || true)
    echo "$name verified clean ($defs extracted definitions, 0 external assumptions)"
done

(cd .. && python3 verification/flow.py --output "$out/Runtime.lean")
diff -u VerifiedBpf/Runtime.lean "$out/Runtime.lean"
echo "VerifiedBpf/Runtime.lean verified fresh (Charon ULLBC CFGs for all production .rs files)"
