#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
./extract.sh
if grep -Ernw 'sorry|admit|axiom|opaque|native_decide|bv_decide' VerifiedBpf* Llvmbpf*Core BpfCheck.lean; then exit 1; fi
lake build VerifiedBpf bpf-check
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ref=b8c4a771319a044854a4bbb49b8821381ef86ff8
base=https://raw.githubusercontent.com/opencompl/lean-mlir/$ref/LeanMLIR/LeanMLIR
curl -fsSL --retry 3 "https://raw.githubusercontent.com/opencompl/lean-mlir/$ref/SSA/Projects/InstCombine/ForStd.lean" -o "$tmp/ForStd.lean"
curl -fsSL --retry 3 "$base/Dialects/LLVM/Semantics.lean" -o "$tmp/Semantics.lean"
curl -fsSL --retry 3 "$base/Util/Poison.lean" -o "$tmp/Poison.lean"
x86=a27d5c2c185610c1b7aba965b9c9bb9c23b08512
arm=9dbef107d4ffc5d1e9b0816c5b3f70d97c4de57e
for file in Value Flags; do
    curl -fsSL --retry 3 "https://raw.githubusercontent.com/jyh/x86lean/$x86/X86/$file.lean" -o "$tmp/$file.lean"
done
curl -fsSL --retry 3 "https://raw.githubusercontent.com/leanprover/LNSym/$arm/Arm/Insts/Common.lean" -o "$tmp/Common.lean"
(cd "$tmp" && sha256sum -c <<'SUMS'
501e7dcba9deade04ee6c979a387fe2bee49768bc3e9d18aa39b0de690a38488  ForStd.lean
e745879dc8d2c28628d8d8891dad665354902c9de89a1a75268a58ddf3ed8548  Semantics.lean
08e154e645b8c7b1bf411638c8e68deef58ebabf4648b5fa2757a35757b2ef1e  Poison.lean
8d364f1dc18eac5fc81ec9af634aac9ff743a657a0bd407f61817d0034ebdda7  Value.lean
dd407a225f7edb52973fc558088deb97de24165a1cff0f2a51076a5791fd6bf5  Flags.lean
fc139844dfaa9975588473d3dc57beab4cfc990dee9af8905643b4e6e90f0ab9  Common.lean
SUMS
)
python3 - "$tmp" <<'PYISA'
from pathlib import Path
import sys

root = Path(sys.argv[1])
def excerpt(source, first, last, target):
    lines = (root / source).read_bytes().splitlines(keepends=True)
    snippet = b"".join(lines[first-1:last])
    assert snippet and snippet in Path("VerifiedBpf", target).read_bytes(), (source, first)

excerpt("Value.lean", 30, 39, "NativeX86.lean")
excerpt("Value.lean", 72, 72, "NativeX86.lean")
excerpt("Flags.lean", 51, 51, "NativeX86.lean")
excerpt("Flags.lean", 71, 71, "NativeX86.lean")
excerpt("Common.lean", 50, 62, "NativeArm64.lean")
print("x86lean and LNSym excerpts match")
PYISA
python3 mlir_snippets.py "$tmp" >"$tmp/embedded"
sed -n '/^namespace Upstream$/,/^end Upstream$/p' VerifiedBpf/LeanMlirRefinement.lean | sed '1d;$d' | cmp "$tmp/embedded" -
{
    echo 'import VerifiedBpf'
    sed -nE 's/^theorem ([a-z0-9_]+).*/#print axioms VerifiedBpf.\1/p' VerifiedBpf/*.lean
    for crate in Compiler Runtime; do
        sed -nE "s/^def ([a-z_0-9.]+).*/#print axioms llvmbpf_${crate,,}_core.\\1/p" "Llvmbpf${crate}Core/Extraction/Funs.lean"
    done
} >"$tmp/audit.lean"
lake env lean "$tmp/audit.lean" | tee "$tmp/results"
python3 - "$tmp/results" "$tmp/audit.lean" <<'PY'
import re, sys
report, commands = (open(f).read() for f in sys.argv[1:])
groups = re.findall(r"depends on axioms:\s*\[(.*?)\]", report, re.S)
assert len(groups) + report.count("does not depend on any axioms") == commands.count("#print")
used = {a.strip() for g in groups for a in g.split(",")}
assert used <= {"propext", "Classical.choice", "Quot.sound"}, used
print(commands.count("axioms VerifiedBpf."), "theorems,", len(used), "standard axioms")
PY
