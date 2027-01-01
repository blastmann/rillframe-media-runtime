"""Extract the exact applied wire encoder and run a host-only synthetic fixture."""
import argparse
import pathlib
import subprocess
import tempfile

p = argparse.ArgumentParser()
p.add_argument("--event", type=pathlib.Path, required=True)
p.add_argument("--include", type=pathlib.Path, required=True)
p.add_argument("--compiler", default="c++")
p.add_argument("--msvc", action="store_true")
a = p.parse_args()
raw = a.event.read_bytes()
start = b"// RILLFRAME_TRACK_WIRE_BEGIN"
end = b"// RILLFRAME_TRACK_WIRE_END"
if raw.count(start) != 1 or raw.count(end) != 1:
    raise SystemExit("wire extraction boundary missing/ambiguous")
wire = raw.split(start, 1)[1].split(end, 1)[0]
source = pathlib.Path(__file__).resolve().with_name("test_track_snapshot_wire.cpp")
with tempfile.TemporaryDirectory(prefix="rf-track-wire-") as td:
    d = pathlib.Path(td)
    (d / "track-wire.inc").write_bytes(wire)
    exe = d / ("fixture.exe" if a.msvc else "fixture")
    if a.msvc:
        cmd = [a.compiler, "/nologo", "/std:c++14", "/EHsc", "/W4", "/WX",
               "/I" + str(a.include.resolve()), "/I" + str(d), str(source), "/Fe:" + str(exe)]
    else:
        cmd = [a.compiler, "-std=c++11", "-Wall", "-Wextra", "-Werror",
               "-I", str(a.include.resolve()), "-I", str(d), str(source), "-o", str(exe)]
    subprocess.run(cmd, cwd=d, check=True, timeout=60)
    subprocess.run([str(exe)], cwd=d, check=True, timeout=10)
print("exact wire synthetic fixture PASS")
