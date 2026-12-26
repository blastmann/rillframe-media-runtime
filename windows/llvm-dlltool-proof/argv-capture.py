#!/usr/bin/env python3
"""Fixture-only argv evidence shim; never changes arguments or tool basename."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys

MAX_LOG = 1024 * 1024
MAX_TOOL = 128 * 1024 * 1024
MAX_DEF = 64 * 1024


def bounded_digest(path, limit):
    size = path.stat().st_size
    if not 0 < size <= limit:
        raise ValueError("fixture file exceeds bound")
    h=hashlib.sha256()
    with path.open("rb") as stream:
        remaining=size
        while remaining:
            block=stream.read(min(remaining,1024*1024))
            if not block: raise ValueError("fixture file truncated")
            h.update(block); remaining-=len(block)
        if stream.read(1): raise ValueError("fixture file grew")
    return h.hexdigest()


def invocation(argv, work, cwd):
    # Exact upstream Rust x64 GNU raw-dylib shape. A future different shape is
    # blocked for review, not transformed into a different tool invocation.
    if (len(argv)!=13 or argv[0]!="-d" or argv[2:4]!=["-D","fixture.dll"]
            or argv[4]!="-l" or argv[6:]!=["-m","i386:x86-64","-f","--64","--no-leading-underscore","--temp-prefix","fixture.dll"]):
        raise ValueError("unexpected fixture-only dlltool argument shape")
    if not cwd.is_relative_to(work) or sum(len(a.encode()) for a in argv)>65536:
        raise ValueError("fixture dlltool arguments outside bound")
    definition=(cwd/argv[1]).resolve(); output=(cwd/argv[5]).resolve()
    if not definition.is_relative_to(work) or not output.is_relative_to(work):
        raise ValueError("fixture dlltool source/output outside scratch")
    return bounded_digest(definition,MAX_DEF)


def main():
    work=Path(os.environ["RILLFRAME_PROBE_WORK"]).resolve()
    cwd=Path.cwd().resolve()
    mode=os.environ["RILLFRAME_PROBE_MODE"]
    real=os.environ["RILLFRAME_PROBE_REAL_DLLTOOL"]
    expected=os.environ["RILLFRAME_PROBE_REAL_DLLTOOL_SHA"]
    log=Path(os.environ["RILLFRAME_PROBE_ARGV_LOG"])
    evidence=Path(os.environ["RILLFRAME_PROBE_EVIDENCE"]).resolve()
    if (mode not in ("gnu","llvm") or not Path(real).is_absolute() or not os.access(real,os.X_OK)
            or "dlltool" not in Path(real).name or log.is_symlink() or log.parent.resolve()!=evidence
            or log.name!=f"{mode}-rustc-dlltool-argv.jsonl"):
        raise ValueError("invalid fixture dlltool identity")
    if bounded_digest(Path(real).resolve(),MAX_TOOL)!=expected:
        raise ValueError("fixture dlltool changed")
    args=sys.argv[1:]
    definition_sha=invocation(args,work,cwd)
    record={"mode":mode,"tool_invocation":real,"resolved_tool_sha256":expected,
            "cwd":str(cwd),"argv":args,"def_sha256":definition_sha,"argv_unchanged":True}
    data=(json.dumps(record,sort_keys=True)+"\n").encode()
    with log.open("ab") as stream:
        fcntl.flock(stream,fcntl.LOCK_EX)
        if os.fstat(stream.fileno()).st_size+len(data)>MAX_LOG: raise ValueError("fixture argv log limit")
        stream.write(data);stream.flush();os.fsync(stream.fileno())
    # Preserve invocation path in argv[0] for LLVM multicall symlinks; pass the
    # exact original argument list, environment and working directory.
    os.execv(real,[real,*args])


if __name__=="__main__":
    try:
        main()
    except (OSError, ValueError, KeyError):
        # rustc rejects stderr. Nonzero and absent output keep the probe failed.
        raise SystemExit(2)
