"""Validate qualified Android Film DSOs and emit a deterministic receipt."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
LOCK = json.loads((HERE / "independent-inputs.json").read_text())
NAME = "librillframe_single_output_v1.so"
def expected(map_name):
    return set(re.findall(r"^\s+(rillframe_\w+);", (HERE / map_name).read_text(), re.M))
NEEDED = {"libmpv.so", "libavutil.so", "libavformat.so", "libavcodec.so"}


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def validate(readelf, path, machine, symbols):
    with path.open("rb") as f:
        head = f.read(20)
    if head[:7] != b"\x7fELF\x02\x01\x01" or head[16:20] != bytes((3, 0, machine, 0)):
        raise ValueError(f"wrong ELF type/machine: {path.name}")
    report = subprocess.check_output([readelf, "-lW", "-dW", "--dyn-syms", path], text=True)
    loads = [row.split() for row in report.splitlines() if row.strip().startswith("LOAD ")]
    if not loads or any(int(row[-1], 0) < 16384 or (int(row[1], 0)-int(row[2], 0)) % 16384 for row in loads):
        raise ValueError("invalid 16 KiB ELF LOAD alignment")
    if re.findall(r"\(SONAME\).*?\[(.*?)\]", report) != [NAME]:
        raise ValueError("unexpected SONAME")
    needed = set(re.findall(r"\(NEEDED\).*?\[(.*?)\]", report))
    if not NEEDED <= needed or re.search(r"\((RPATH|RUNPATH|TEXTREL)\)", report):
        raise ValueError(f"unexpected dynamic dependency contract: {sorted(needed)}")
    exports = set(re.findall(
        r"^\s*\d+:\s+\S+\s+\d+\s+\S+\s+(?:GLOBAL|WEAK)\s+(?:DEFAULT|PROTECTED)\s+\d+\s+(\S+)\s*$", report, re.M))
    if exports != symbols:
        raise ValueError(f"qualified exports differ: missing={symbols-exports}, extra={exports-symbols}")
    return dict(sha256=sha(path), machine=machine, needed=sorted(needed), exports=sorted(exports))


if __name__ == "__main__":
    out, tool = Path(sys.argv[1]), sys.argv[2]
    manifest = dict(inputs=LOCK, outputs={abi: validate(tool, out / "lib" / abi / NAME, spec["machine"], expected("qualified-callback-v1.map"))
                                         for abi, spec in LOCK["abis"].items()})
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True)+"\n", newline="\n")
