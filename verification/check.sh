#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
./extract.sh
if grep -Ernw 'sorry|admit|axiom|opaque|native_decide|bv_decide' \
    VerifiedBpf* LlvmbpfCompiler LlvmbpfRuntime LlvmbpfCli LlvmbpfConformancePlugin BpfCheck.lean; then
    exit 1
fi
lake build VerifiedBpf bpf-check
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ref=b8c4a771319a044854a4bbb49b8821381ef86ff8
base=https://raw.githubusercontent.com/opencompl/lean-mlir/$ref/LeanMLIR/LeanMLIR
curl -fsSL --retry 3 "https://raw.githubusercontent.com/opencompl/lean-mlir/$ref/SSA/Projects/InstCombine/ForStd.lean" -o "$tmp/ForStd.lean"
curl -fsSL --retry 3 "$base/Dialects/LLVM/Semantics.lean" -o "$tmp/Semantics.lean"
curl -fsSL --retry 3 "$base/Util/Poison.lean" -o "$tmp/Poison.lean"
(cd "$tmp" && sha256sum -c <<'SUMS'
501e7dcba9deade04ee6c979a387fe2bee49768bc3e9d18aa39b0de690a38488  ForStd.lean
e745879dc8d2c28628d8d8891dad665354902c9de89a1a75268a58ddf3ed8548  Semantics.lean
08e154e645b8c7b1bf411638c8e68deef58ebabf4648b5fa2757a35757b2ef1e  Poison.lean
SUMS
)
python3 mlir_snippets.py "$tmp" >"$tmp/embedded"
sed -n '/^namespace Upstream$/,/^end Upstream$/p' VerifiedBpf/LeanMlirRefinement.lean | sed '1d;$d' | cmp "$tmp/embedded" -
{
    echo 'import VerifiedBpf'
    sed -nE 's/^theorem ([a-z0-9_]+).*/#print axioms VerifiedBpf.\1/p' VerifiedBpf/*.lean
    for pair in \
        "LlvmbpfCompiler:llvmbpf_compiler" \
        "LlvmbpfRuntime:llvmbpf_runtime" \
        "LlvmbpfCli:llvmbpf" \
        "LlvmbpfConformancePlugin:llvmbpf_conformance_plugin"; do
        lib=${pair%%:*}
        ns=${pair##*:}
        sed -nE "s/^def ([a-zA-Z_0-9.]+).*/#print axioms ${ns}.\\1/p" "$lib/Extraction/Funs.lean" | grep -v '\.Insts\.' || true
    done
} >"$tmp/audit.lean"
lake env lean "$tmp/audit.lean" | tee "$tmp/results"
python3 - "$tmp/results" "$tmp/audit.lean" <<'PY'
import re, sys
report, commands = (open(f).read() for f in sys.argv[1:])
groups = re.findall(r"depends on axioms:\s*\[(.*?)\]", report, re.S)
assert len(groups) + report.count("does not depend on any axioms") == commands.count("#print"), (
    len(groups), report.count("does not depend on any axioms"), commands.count("#print"))
used = {a.strip() for g in groups for a in g.split(",")}
assert used <= {"propext", "Classical.choice", "Quot.sound"}, used
print(commands.count("axioms VerifiedBpf."), "theorems,", len(used), "standard axioms")
PY
