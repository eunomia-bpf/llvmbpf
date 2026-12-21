"""Run the same raw bytes and ABI inputs through the extracted and native paths."""
import ctypes as c
import os
from pathlib import Path
import struct
import subprocess as sp
import sys

lib = c.CDLL(sys.argv[1])
tmp = Path(sys.argv[2])


class Buffer(c.Structure):
    _fields_ = [("data", c.c_void_p), ("len", c.c_size_t)]


lib.llvmbpf_compiler_free.argtypes = [Buffer]
lib.llvmbpf_compiler_free.restype = None
lib.llvmbpf_emit_llvm_ir.argtypes = [c.c_char_p, c.c_size_t, c.POINTER(Buffer)]
lib.llvmbpf_compile_aot.argtypes = [c.c_char_p, c.c_size_t, c.c_uint16, c.POINTER(Buffer)]


lib.llvmbpf_compile_native.argtypes = lib.llvmbpf_compile_aot.argtypes


def emit(code, arch=0, backend="native"):
    buf = Buffer()
    if arch:
        compile_image = getattr(lib, "llvmbpf_compile_" + backend)
        status = compile_image(code, len(code), arch, c.byref(buf))
    else:
        status = lib.llvmbpf_emit_llvm_ir(code, len(code), c.byref(buf))
    if status:
        return None
    try:
        return c.string_at(buf.data, buf.len)
    finally:
        lib.llvmbpf_compiler_free(buf)


def ins(op, dst=0, src=0, off=0, imm=0):
    return struct.pack("<BBhI", op, dst | src << 4, off, imm & 0xffffffff)


def wide(r, x, src=0):
    return ins(0x18, r, src, imm=x) + ins(0, imm=x >> 32)


def mov(r, x):
    return ins(0xb7, r, imm=x)


end = ins(0x95)
seed = 0x80ff00aa8000ff81
call = ins(0x85, src=1, imm=1)


def corpus():
    for alu, jump, bits in [(4, 6, 32), (7, 5, 64)]:
        for k in range(13):
            op = k * 16 + alu
            yield wide(0, seed) + ins(op, imm=0 if k == 8 else -3)
            if k != 8:
                yield wide(0, seed) + mov(3, 7) + ins(op | 8, src=3)
        for k in [3, 9]:
            for signed in [0, 1]:
                for y in [0, -1, 3]:
                    yield wide(0, 1 << (bits - 1)) + mov(3, y) + ins(k * 16 + alu + 8, src=3, off=signed)
        for k in [6, 7, 12]:
            for y in [0, 31, 32, 63, 64, -1]:
                yield wide(0, seed) + mov(3, y) + ins(k * 16 + alu + 8, src=3)
        for w in [8, 16] + ([32] if bits == 64 else []):
            yield wide(3, seed) + ins(0xb8 + alu, src=3, off=w)
        for k in [1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13]:
            op = k * 16 + jump
            yield mov(0, -1) + ins(op, off=1, imm=-1) + mov(0, 5)
            yield wide(0, seed) + mov(3, 17) + ins(op | 8, src=3, off=1) + mov(0, 6)
    for op in [0xd4, 0xdc, 0xd7]:
        for w in [16, 32, 64]:
            yield wide(0, seed) + ins(op, imm=w)
    for size in [0, 8, 16, 24]:
        load = ins(0x61 + size, src=1)
        yield load
        yield ins(0x62 + size, 1, imm=-7) + load
        yield mov(3, -3) + ins(0x63 + size, 1, 3) + load
        if size != 24:
            yield ins(0x81 + size, src=1)
    for size in [0, 24]:
        for op in [0, 1, 0x40, 0x41, 0x50, 0x51, 0xa0, 0xa1, 0xe1, 0xf1]:
            yield (wide(0, seed) + mov(3, 23) + ins(0xc3 + size, 1, 3, imm=op)
                   + ins(0x61 + size, 4, 1) + ins(0xaf, 0, 4) + ins(0x0f, 0, 3))
    yield ins(5, off=1) + mov(0, 4)
    yield ins(6, imm=1) + mov(0, 4)
    yield mov(0, 3) + ins(0x17, imm=1) + ins(0x55, off=-2)
    yield ins(0x7a, 10, off=-8, imm=71) + ins(0x79, src=10, off=-8)
    yield call + end + call + end + mov(0, 42)
    yield mov(6, 42) + ins(0x85, src=1, imm=2) + ins(0x0f, src=6) + end + mov(6, 1) + mov(0, 2)
    yield wide(0, seed)
    yield wide(1, 7, 1) + ins(0x85, imm=1)


bad = [b"", end + b"x", ins(0xff) + end, mov(10, 3) + end, ins(5, off=1) + end,
       ins(5, off=1) + wide(0, 1) + end, ins(0x18), ins(0x85, src=1, imm=1) + end,
       ins(0xdb, 1, 10, imm=1) + end]
for code in bad:
    assert emit(code) is None and emit(code, 1) is None, code.hex()

# Preserve real static relocations in an otherwise valid linked payload.
link = tmp / "ld.lld"
link.write_text("""#!/bin/sh
set -e
/usr/lib/llvm-18/bin/ld.lld --emit-relocs "$@"
llvm-readelf -r out >"$(dirname "$0")/relocations"
""")
link.chmod(0o755)
path = os.environ["PATH"]
os.environ["PATH"] = f"{tmp}:{path}"
assert emit(call + end + mov(0, 42) + end, 1, "aot") is None
assert "R_X86_64_" in (tmp / "relocations").read_text()
os.environ["PATH"] = path

programs = set(code + end for code in corpus())
assert len(programs) * 2 >= 400
targets = [(1, [tmp / "x86"]), (2, ["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu", tmp / "arm"])]
# All headers are valid for the executing architecture. The reject runner
# never calls the payload, even if a malformed image passes validation.
invalid = {
    1: ["0f05", "cd80", "0f34", "cc", "0f0b", "f4", "fa", "fb", "0f32", "0f30",
        "e901000000", "e9fcffffff", "48b8", "ffd0", "ffe0", "ff20"],
    2: ["010000d4", "020000d4", "030000d4", "000020d4", "000040d4", "00421bd5",
        "02000014", "20013fd6", "20011fd6", "c0035f"],
}
for arch, cmd in targets:
    ret = bytes.fromhex("c3" if arch == 1 else "c0035fd6")
    for hex_code in invalid[arch]:
        payload = bytes.fromhex(hex_code) + ret
        header = struct.pack("<4sHH6I", b"VBPF", 1, arch, 0, len(payload), 0, 0, 0, 0)
        sp.run(cmd + ["reject"], input=header + payload, check=True)
    image = bytearray(emit(ins(0x85, imm=1) + end, arch))
    # Damage the helper dispatch while keeping the indirect call intact.
    pattern = bytes.fromhex("488b7d08" if arch == 1 else "a00740f9")
    image[image.index(pattern, 32)] ^= 1
    sp.run(cmd + ["reject"], input=image, check=True)
print("Rejected malformed native images on both targets")
for code in sorted(programs):
    ir = emit(code)
    assert ir, code.hex()
    sp.run(["opt", "-passes=verify", "-disable-output", "-"], input=ir, check=True)
    lean = sp.check_output(["verification/.lake/build/bin/bpf-check", code.hex(),
                            seed.to_bytes(8, "little").hex(), "0", "4096", "8",
                            *(["0"] * 7), "1048576"])
    for arch, cmd in targets:
        for backend in ["native", "aot"]:
            image = emit(code, arch, backend)
            assert image, (arch, backend, code.hex())
            args = [] if backend == "native" else ["llvm"]
            result = sp.check_output(cmd + args, input=image)
            assert result == lean, (arch, backend, code.hex(), result, lean)
print(f"{len(programs)} verified IR modules, {len(programs) * 2} matching returns per backend, "
      f"{len(bad)} rejected programs, residual relocations rejected")

# Each branch points at the next instruction. This used to trigger a new
# full-prefix decode for every destination in the compiler and loader.
heavy = ins(0x15, dst=1) * 32_000 + end
for arch, cmd in targets:
    image = emit(heavy, arch)
    assert image and sp.check_output(cmd, input=image) == b"0\n"
print("Compiled, loaded and executed 32,000 branches on both targets")
