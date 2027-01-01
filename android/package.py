"""Validate all Android runtime libraries before writing a portable ZIP."""
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import zipfile

MACHINES = {"arm64-v8a": 183, "armeabi-v7a": 40, "x86_64": 62}
LIBS = "mpv player c++_shared avcodec avdevice avfilter avformat avutil swresample swscale".split()
JNI = set("create init destroy attachSurface detachSurface command setOptionString observeProperty grabThumbnail".split())
JNI.update(op + "Property" + kind for op in ("get", "set") for kind in ("Int", "Double", "Boolean", "String"))
JNI.update(("rillframeTrackSnapshotApiVersion", "rillframeRequestTrackSnapshotV1"))


def validate(path, machine):
    with path.open("rb") as stream:
        header = stream.read(20)
    elf_class = 1 if machine == 40 else 2
    if (header[:6] != b"\x7fELF" + bytes([elf_class, 1]) or
            header[16:20] != bytes([3, 0, machine, 0])):
        raise ValueError(f"Wrong ELF type or architecture in {path}")
    report = subprocess.check_output(["llvm-readelf", "-lW", "--dyn-syms", path], text=True)
    loads = [line.split() for line in report.splitlines() if line.strip().startswith("LOAD ")]
    alignment = 4096 if elf_class == 1 else 16384
    if not loads or any(int(row[-1], 0) < alignment or
                        (int(row[1], 0) - int(row[2], 0)) % alignment for row in loads):
        raise ValueError(f"Invalid LOAD alignment in {path}")
    if path.name == "libplayer.so":
        exports = set(re.findall(r"FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+Java_is_xyz_mpv_MPVLib_(\w+)", report))
        if JNI - exports:
            raise ValueError(f"Missing JNI exports in {path}: {sorted(JNI - exports)}")


def package(root, out):
    files = []
    for abi, machine in MACHINES.items():
        for name in LIBS:
            path = root / abi / f"lib{name}.so"
            validate(path, machine)
            files.append((path, f"lib/{abi}/{path.name}"))
    with zipfile.ZipFile(out / "android-runtime.zip", "x", zipfile.ZIP_DEFLATED) as archive:
        for path, entry in files:
            archive.write(path, entry)
    with (out / "libraries.sha256").open("x", encoding="ascii", newline="\n") as manifest:
        for path, entry in files:
            print(hashlib.sha256(path.read_bytes()).hexdigest(), entry, sep="  ", file=manifest)


if __name__ == "__main__":
    package(Path(sys.argv[1]), Path(sys.argv[2]))
