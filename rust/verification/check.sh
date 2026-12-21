#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
./extract.sh
if grep -Ernw 'sorry|admit|axiom|opaque|native_decide' VerifiedBpf* Llvmbpf*Core; then exit 1; fi
lake build
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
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
