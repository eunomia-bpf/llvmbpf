"""Reconstruct the embedded declarations from the three authenticated sources."""
import sys
from pathlib import Path


def lines(file, *ranges):
    src = (Path(sys.argv[1]) / (file + ".lean")).read_bytes().splitlines(True)
    return b"\n".join(b"".join(src[a-1:b]) for a, b in ranges)


upstream = (
    lines("Poison", (1, 3), (18, 26), (70, 74))
    + b"\nend PoisonOr\n\n"
    + lines("ForStd", (8, 20), (79, 79))
    + b"\nnamespace LLVM\nopen PoisonOr (value poison)\n\n"
    + lines("Semantics", (27, 27), (68, 69), (75, 78), (85, 86), (91, 93),
            (96, 102), (110, 111), (117, 120), (128, 129), (134, 137),
            (140, 148), (156, 157), (163, 171), (185, 186), (192, 201),
            (209, 213), (215, 217), (246, 250), (286, 290), (348, 352),
            (370, 373), (377, 386), (399, 402), (405, 411), (423, 426),
            (429, 435), (445, 456), (491, 502), (526, 527), (542, 545))
    + b"\nend LLVM\n"
)
sys.stdout.buffer.write(upstream)
