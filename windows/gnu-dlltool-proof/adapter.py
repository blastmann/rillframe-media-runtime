#!/usr/bin/env python3
"""Strict two-crate fixture-only GNU dlltool output-name experiment."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

GNU_TOOL = "/opt/ct-ng/bin/x86_64-w64-mingw32-dlltool"
GNU_SHA = "6936e4822d5c79b3d20cf6936d94eb46094e6f7047486bf614a7157cbbc0bd4a"
MAX_FILE = 128 * 1024**2
MAX_LOG = 1024 * 1024


def digest(path):
    size=path.stat().st_size
    if not 0<size<=MAX_FILE: raise ValueError("fixture file size outside limit")
    h=hashlib.sha256()
    with path.open("rb") as stream:
        remaining=size
        while remaining:
            block=stream.read(min(remaining,1024*1024))
            if not block: raise ValueError("fixture file truncated")
            h.update(block);remaining-=len(block)
        if stream.read(1): raise ValueError("fixture file grew")
    return h.hexdigest()


def validate_call(args, trial, context, cwd):
    if context not in ("alpha","beta"):
        raise ValueError("unexpected Rust fixture crate context")
    if (len(args)!=13 or args[0]!="-d" or args[2:4]!=["-D","fixture.dll"] or args[4]!="-l"
            or args[6:]!=["-m","i386:x86-64","-f","--64","--no-leading-underscore","--temp-prefix","fixture.dll"]):
        raise ValueError("unexpected Rust fixture GNU dlltool arguments")
    if cwd.parent!=trial/context or not re.fullmatch(r"rustc[A-Za-z0-9]{6}",cwd.name):
        raise ValueError("unexpected Rust fixture temporary-directory context")
    definition=(cwd/args[1]).resolve();output=(cwd/args[5]).resolve()
    if (definition!=cwd/"fixture.dll_imports.def" or output!=cwd/"fixture.dll_imports.lib"
            or definition.is_symlink() or output.exists() or output.is_symlink()
            or definition.stat().st_size>64*1024):
        raise ValueError("unexpected Rust fixture DEF/output path")
    data=definition.read_bytes()
    if data!=f"EXPORTS\nfixture_{context}".encode():
        raise ValueError("unexpected Rust fixture DEF payload")
    return definition,output,data


def deterministic_name(context,data):
    # Domain-separated content + exact crate identity, never DLL basename alone.
    if context not in ("alpha","beta") or data!=f"EXPORTS\nfixture_{context}".encode():
        raise ValueError("unsupported fixture context/DEF")
    identity={"schema":"rf-gnu-dlltool-fixture-v1","context":context,"dll":"fixture.dll",
              "output_basename":"fixture.dll_imports.lib","target":"i386:x86-64",
              "flags":["-f","--64","--no-leading-underscore","--temp-prefix","fixture.dll"],
              "def_sha256":hashlib.sha256(data).hexdigest()}
    fingerprint=hashlib.sha256(json.dumps(identity,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    return "rfrawfixturev1_"+fingerprint+".lib"


def main():
    trial=Path(os.environ["RF_GNU_PROBE_TRIAL"]).resolve()
    work=Path(os.environ["RF_GNU_PROBE_WORK"]).resolve()
    cwd=Path.cwd().resolve()
    context=os.environ["RF_GNU_PROBE_CONTEXT"]
    mode=os.environ["RF_GNU_PROBE_MODE"]
    log=Path(os.environ["RF_GNU_PROBE_LOG"])
    if (trial.parent!=work or trial.name not in ("baseline","stable-one","stable-two")
            or mode!=("baseline" if trial.name=="baseline" else "stable")
            or log.is_symlink() or not log.is_file() or log.name!=f"{trial.name}-adapter.jsonl"):
        raise ValueError("invalid GNU fixture trial/log")
    real=Path(GNU_TOOL)
    if real.resolve()!=real or digest(real)!=GNU_SHA:
        raise ValueError("GNU fixture dlltool identity changed")
    args=sys.argv[1:]
    definition,expected,data=validate_call(args,trial,context,cwd)
    generated=list(args)
    stable=None
    actual_output=expected
    if mode=="stable":
        stable=deterministic_name(context,data)
        actual_output=cwd/stable
        if actual_output.exists() or actual_output.is_symlink(): raise ValueError("fixture output collision")
        generated[5]=stable  # ONLY changed tool argument: relative -l spelling.
    # Each exact fixture crate is compiled serially once; reject repeated calls.
    previous=log.read_bytes()
    if len(previous)>MAX_LOG or any(json.loads(x)["context"]==context for x in previous.splitlines()):
        raise ValueError("repeated fixture logical import identity")
    with (cwd/"rf-gnu-stdout.txt").open("xb") as out,(cwd/"rf-gnu-stderr.txt").open("xb") as err:
        subprocess.run([GNU_TOOL,*generated],stdin=subprocess.DEVNULL,stdout=out,stderr=err,check=True,timeout=30)
    if (cwd/"rf-gnu-stderr.txt").stat().st_size or not actual_output.is_file() or actual_output.is_symlink():
        raise ValueError("GNU dlltool failed fixture generation")
    archive_sha=digest(actual_output)
    archive_size=actual_output.stat().st_size
    if mode=="stable":
        # Fixtures have isolated scratch directories; never overwrite a file.
        if expected.exists() or expected.is_symlink(): raise ValueError("Rust expected output collision")
        os.rename(actual_output,expected)
    if digest(expected)!=archive_sha or digest(real)!=GNU_SHA or definition.read_bytes()!=data:
        raise ValueError("GNU fixture generated archive/tool/DEF changed")
    record={"trial":trial.name,"mode":mode,"context":context,"original_argv":args,"tool_argv":generated,
            "tool_path":GNU_TOOL,"tool_sha256":GNU_SHA,"def_sha256":hashlib.sha256(data).hexdigest(),
            "stable_label_filename":stable,"archive_sha256":archive_sha,"archive_bytes":archive_size}
    entry=(json.dumps(record,sort_keys=True)+"\n").encode()
    if len(previous)+len(entry)>MAX_LOG:raise ValueError("GNU fixture log exceeds limit")
    with log.open("ab") as stream:
        stream.write(entry);stream.flush();os.fsync(stream.fileno())


if __name__=="__main__":
    try: main()
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
        # Rust checks dlltool stderr; fail clearly, never silently pass failure.
        print(f"GNU fixture adapter blocked: {type(exc).__name__}",file=sys.stderr)
        raise SystemExit(2)
