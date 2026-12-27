"""Lower every local Charon ULLBC body across all workspace crates to a Lean CFG.

Extracts all production Rust files including thin unsafe OS/FFI/ELF adapters
(`runtime/src/sys.rs`, `compiler/src/sys.rs`, `compiler/src/object.rs`,
`cli/src/main.rs`, `plugin/src/main.rs`) as well as all safe core modules.
Edges and guard-branch metadata come directly from Charon's serialized ULLBC AST
and pretty-printer, including unwind edges.
"""
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import sys


def find_charon():
    candidates = []
    if env := os.getenv("CHARON_BIN"):
        candidates.append(Path(env))
    roots = []
    if xdg := os.getenv("XDG_CACHE_HOME"):
        roots.append(Path(xdg) / "hax/tools/charon")
    roots.append(Path.home() / ".cache/hax/tools/charon")
    for r in roots:
        if r.is_dir():
            candidates.extend(sorted(r.glob("*/charon"), reverse=True))
    for c in candidates:
        if c.is_file():
            return str(c)
    if found := shutil.which("charon"):
        return found
    raise FileNotFoundError(f"charon binary not found in {roots}")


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


def base_local(place):
    if not isinstance(place, dict):
        return None
    kind = place.get("kind")
    if not isinstance(kind, dict):
        return None
    if "Local" in kind and isinstance(kind["Local"], int):
        return kind["Local"]
    if "Projection" in kind and isinstance(kind["Projection"], list) and kind["Projection"]:
        return base_local(kind["Projection"][0])
    return None


def direct_local(place):
    if isinstance(place, dict) and isinstance(place.get("kind"), dict):
        loc = place["kind"].get("Local")
        if isinstance(loc, int):
            return loc
    return None


def collect_mut_borrows(obj, out):
    if isinstance(obj, dict):
        if "Ref" in obj and isinstance(obj["Ref"], dict):
            ref = obj["Ref"]
            if ref.get("kind") != "Shared":
                loc = base_local(ref.get("place"))
                if loc is not None:
                    out.add(loc)
        if "RawPtr" in obj and isinstance(obj["RawPtr"], dict):
            loc = base_local(obj["RawPtr"].get("place"))
            if loc is not None:
                out.add(loc)
        for v in obj.values():
            collect_mut_borrows(v, out)
    elif isinstance(obj, list):
        for v in obj:
            collect_mut_borrows(v, out)


def analyze_block(b, term, edges, ops):
    writes = set()
    discr_src = {}
    for st in b.get("statements", []):
        k = st.get("kind")
        if isinstance(k, dict):
            if "Assign" in k:
                lhs, rhs = k["Assign"]
                loc = base_local(lhs)
                if loc is not None:
                    writes.add(loc)
                    discr_src.pop(loc, None)
                    for dk in [x for x, src in discr_src.items() if src == loc]:
                        discr_src.pop(dk, None)
                muts = set()
                collect_mut_borrows(rhs, muts)
                for m in muts:
                    writes.add(m)
                    discr_src.pop(m, None)
                    for dk in [x for x, src in discr_src.items() if src == m]:
                        discr_src.pop(dk, None)
                d_loc = direct_local(lhs)
                if d_loc is not None and isinstance(rhs, dict) and "Discriminant" in rhs:
                    src_loc = direct_local(rhs["Discriminant"])
                    if src_loc is not None and src_loc not in writes:
                        discr_src[d_loc] = src_loc
            elif "StorageDead" in k and isinstance(k["StorageDead"], int):
                loc = k["StorageDead"]
                writes.add(loc)
                discr_src.pop(loc, None)
            elif "StorageLive" in k and isinstance(k["StorageLive"], int):
                loc = k["StorageLive"]
                writes.add(loc)
                discr_src.pop(loc, None)
            elif "SetDiscriminant" in k and isinstance(k["SetDiscriminant"], list):
                loc = base_local(k["SetDiscriminant"][0])
                if loc is not None:
                    writes.add(loc)
                    discr_src.pop(loc, None)

    guard_term = ".other"
    if isinstance(term, dict):
        [(kind, data)] = term.items()
        if kind == "Call":
            d_loc = direct_local(data.get("dest"))
            target = data.get("target")
            if d_loc is not None and isinstance(target, int) and target in edges:
                guard_term = f".call {d_loc} {target}"
        elif kind == "Switch":
            scrut = data.get("data", {}).get("scrutinee", {})
            sv = None
            if isinstance(scrut, dict) and "Value" in scrut and isinstance(scrut["Value"], dict):
                val = scrut["Value"]
                if "Move" in val:
                    sv = direct_local(val["Move"])
                elif "Copy" in val:
                    sv = direct_local(val["Copy"])
            if sv is not None:
                m_if = re.search(r"if (?:move|copy) _(\d+) -> bb(\d+) else -> bb(\d+);$", ops)
                m_sw = re.search(r"switch (?:move|copy) _(\d+) -> (.*);$", ops)
                if m_if and int(m_if.group(1)) == sv and sv not in writes:
                    t_bb, f_bb = int(m_if.group(2)), int(m_if.group(3))
                    if t_bb in edges and f_bb in edges:
                        guard_term = f".switchBool {sv} {t_bb} {f_bb}"
                elif m_sw and int(m_sw.group(1)) == sv and sv in discr_src:
                    src_loc = discr_src[sv]
                    if src_loc not in writes:
                        arms = []
                        fb = None
                        ok = True
                        for part in m_sw.group(2).split(", "):
                            if part.startswith("otherwise: bb"):
                                fb = int(part.split("bb", 1)[1])
                            else:
                                am = re.match(r"(\d+)(?:isize|usize|u8|u16|u32|u64|i8|i16|i32|i64): bb(\d+)$", part)
                                if not am:
                                    ok = False
                                    break
                                arms.append((int(am.group(1)), int(am.group(2))))
                        if ok and fb is not None and fb in edges and all(bb in edges for _, bb in arms):
                            arms_s = "[" + ", ".join(f"({v}, {bb})" for v, bb in arms) + "]"
                            guard_term = f".switchDiscr {src_loc} {arms_s} {fb}"
    return sorted(writes), guard_term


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


def extract(charon, work, label, pkg, target_args):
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
            term = b["terminator"]["kind"]
            event, edges = exit_edges(term, names)
            ops_str = " ".join(l.strip() for l in ops.splitlines())
            writes, guard_term = analyze_block(b, term, edges, ops_str)
            blocks.append((event, tuple(edges), ops_str, tuple(writes), guard_term))
        yield names[f["def_id"]], source, span["beg"]["line"], tuple(blocks)
    if next(printed, None) is not None:
        raise ValueError(f"extra printed blocks in {pkg}")


def has_fn_items(path: Path) -> bool:
    txt = path.read_text()
    txt = re.sub(r"//.*", "", txt)
    return bool(re.search(r"\bfn\s+[a-zA-Z_]", txt))


def generate():
    charon = find_charon()
    graphs = defaultdict(list)
    with tempfile.TemporaryDirectory(prefix="llvmbpf-ullbc-") as tmp:
        work = Path(tmp)
        for label, pkg, target_args in crates:
            for graph in extract(charon, work, label, pkg, target_args):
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
            rows = [
                f"  ⟨{json.dumps(event)}, {list(edges)}, {json.dumps(ops, ensure_ascii=False)}, {list(writes)}, {guard_term}⟩"
                for event, edges, ops, writes, guard_term in blocks
            ]
            print(",\n".join(rows) + "], by decide +kernel⟩", file=out)
        print("\nend Flow.Runtime", file=out)
    print(f"{len(graphs)} distinct bodies from {len(sources)} Rust sources (expected {len(expected)})")


if __name__ == "__main__":
    generate()
