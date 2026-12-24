"""Lower every local Charon ULLBC body across all workspace crates to a Lean CFG.

Covers 100% of production Rust files including thin unsafe OS/FFI/ELF adapters
(`runtime/src/sys.rs`, `compiler/src/sys.rs`, `compiler/src/object.rs`,
`cli/src/main.rs`, `plugin/src/main.rs`) as well as all safe core modules.
Edges come directly from Charon's serialized ULLBC AST, including unwinds.
"""
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

def find_charon():
    candidates = []
    if env := os.getenv("CHARON_BIN"):
        candidates.append(Path(env))
    roots = []
    if xdg := os.getenv("XDG_CACHE_HOME"):
        roots.append(Path(xdg) / "hax/tools/charon")
    roots.append(Path.home() / ".cache/hax/tools/charon")
    roots.append(Path("/workspaces/.agent-state/llvmbpf/verification/cache/hax/tools/charon"))
    for r in roots:
        if r.is_dir():
            candidates.extend(sorted(r.glob("*/charon"), reverse=True))
    for c in candidates:
        if c.is_file():
            return str(c)
    if found := shutil.which("charon"):
        return found
    raise FileNotFoundError(f"charon binary not found in {roots}")

work = Path("verification/llbc")
output = Path(sys.argv[2]) if len(sys.argv) == 3 and sys.argv[1] == "--output" else Path("verification/VerifiedBpf/Runtime.lean")
crates = [
    ("runtime", "llvmbpf-runtime", ["--lib"]),
    ("compiler", "llvmbpf-compiler", ["--lib"]),
    ("cli", "llvmbpf-cli", ["--bin", "llvmbpf"]),
    ("plugin", "llvmbpf-conformance-plugin", ["--bin", "llvmbpf-conformance-plugin"]),
]
src_roots = ["runtime/src", "compiler/src", "cli/src", "plugin/src"]


def symbol(meta):
    parts = []
    for part in meta["name"]:
        if "Ident" in part:
            name, index = part["Ident"]
        elif "Builtin" in part:
            b = part["Builtin"]
            name, index = b if isinstance(b, list) and len(b) == 2 else (b, 0)
        else:
            continue
        if isinstance(name, dict):
            name = next(iter(name.keys()))
        parts.append(str(name) + (str(index) if index else ""))
    return "::".join(parts)


def exit_edges(term, names):
    if isinstance(term, str):
        return term, []
    [(kind, data)] = term.items()
    if kind == "Switch":
        return kind, data["branches"]
    if kind == "Goto":
        return kind, [data["target"]]
    if kind in ("UnwindTerminate", "Abort"):
        return kind, []
    if kind == "InlineAsm":
        successors = [data["fallthrough"], *data["labels"], data["on_unwind"]]
    elif kind in ("Call", "Assert", "Drop"):
        successors = [data["target"], data["on_unwind"]]
        if kind == "Call":
            fn = data["call"]["func"]
            callee = fn.get("Regular", {}).get("kind", {})
            if "Fun" in callee:
                kind = names[callee["Fun"]]
            elif "TraitMethod" in callee:
                kind = f"Trait::{callee['TraitMethod'].get('method_name', 'call')}"
            else:
                kind = "Indirect"
    else:
        raise ValueError(term)
    return kind, [i for i in successors if i is not None]


def extract(charon, label, pkg, target_args):
    work.mkdir(parents=True, exist_ok=True)
    path = work / (label + ".ullbc")
    subprocess.run(
        [charon, "cargo", "--ullbc", "--sysroot", "default",
         "--dest-file", str(path), "--", "--locked", "-p", pkg, *target_args],
        check=True,
    )
    raw = json.loads(path.read_text())
    if raw["has_errors"]:
        raise ValueError(f"charon reported errors for {pkg}")
    crate = raw["translated"]
    functions = []
    names = {}
    for f in crate["fun_decls"]:
        if not f:
            continue
        meta = f["item_meta"]
        names[f["def_id"]] = symbol(meta)
        if not meta["is_local"]:
            continue
        body = f["body"]
        if isinstance(body, str) or "Extern" in body or "Opaque" in body:
            continue
        if "Unstructured" not in body or meta["has_errors"]:
            raise ValueError(meta)
        functions.append(f)

    crate["ordered_decls"] = [{"Fun": {"NonRec": f["def_id"]}} for f in functions]
    ordered = work / f"{label}.ordered.ullbc"
    ordered.write_text(json.dumps(raw))
    text = subprocess.check_output([charon, "pretty-print", str(ordered)], text=True)
    printed = iter(re.findall(
        r"^    bb(\d+)(?: \((?:cleanup|terminate)\))?: \{\n(.*?)^    \}$",
        text, re.MULTILINE | re.DOTALL,
    ))
    for f in functions:
        meta = f["item_meta"]
        span = meta["span"]["Untagged"]["data"]
        file_name = crate["files"][span["file_id"]]["name"]
        source = file_name.get("Local", str(file_name)) if isinstance(file_name, dict) else str(file_name)
        blocks = []
        for i, b in enumerate(f["body"]["Unstructured"]["body"]):
            index, ops = next(printed)
            if int(index) != i:
                raise ValueError((pkg, meta["name"], index, i))
            event, edges = exit_edges(b["terminator"]["kind"], names)
            blocks.append((event, tuple(edges), " ".join(l.strip() for l in ops.splitlines())))
        yield names[f["def_id"]], source, span["beg"]["line"], tuple(blocks)
    if next(printed, None) is not None:
        raise ValueError(f"extra printed blocks in {pkg}")


def has_fn_items(path: Path) -> bool:
    txt = path.read_text()
    # Strip // comments
    txt = re.sub(r"//.*", "", txt)
    return bool(re.search(r"\bfn\s+[a-zA-Z_]", txt))


def generate():
    charon = find_charon()
    graphs = defaultdict(list)
    for label, pkg, target_args in crates:
        for graph in extract(charon, label, pkg, target_args):
            graphs[graph].append(label)
    sources = {source for _, source, _, _ in graphs}
    expected = {
        str(p) for root in src_roots for p in Path(root).rglob("*.rs")
        if has_fn_items(p)
    }
    if missing := expected - sources:
        raise ValueError(f"Unmodeled production Rust files with functions: {sorted(missing)}")
    serial = defaultdict(int)
    with output.open("w") as out:
        print("-- Generated by verification/flow.py from Charon ULLBC.",
              "import VerifiedBpf.Flow", "", "namespace Flow.Runtime",
              "set_option maxRecDepth 8192", "set_option maxHeartbeats 4000000", sep="\n", file=out)
        for (name, source, line, blocks), labels in sorted(graphs.items()):
            base = name.replace("::", "_")
            serial[base] += 1
            suffix = "" if serial[base] == 1 else f"_{serial[base]}"
            print(f"\n-- {source}:{line} {name} ({', '.join(labels)})", file=out)
            print(f"def «{base}{suffix}» : Body := ⟨[", file=out)
            rows = [f"  ⟨{json.dumps(event)}, {list(edges)}, {json.dumps(ops, ensure_ascii=False)}⟩"
                    for event, edges, ops in blocks]
            print(",\n".join(rows) + "], by decide +kernel⟩", file=out)
        print("\nend Flow.Runtime", file=out)
    print(f"{len(graphs)} distinct bodies from {len(sources)} Rust sources (expected {len(expected)})")


if __name__ == "__main__":
    generate()
