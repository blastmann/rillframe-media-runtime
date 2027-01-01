"""Dormant private Android ld.lld observation helper; not a release admission.

No caller or workflow invokes this module. Filename/path model and Linux NDK
launcher integration must be independently qualified before any real build.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

MAX_ARG_BYTES = 256 * 1024
MAX_RESPONSE = 4 * 1024 * 1024
MAX_EXPANDED_ARGS = 16384
MAX_FILE = 512 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}\Z")
ARCH = {"arm64": "arm64-v8a", "armv7l": "armeabi-v7a", "x86_64": "x86_64"}
FF = {"avutil":61, "swresample":7, "avcodec":63, "swscale":10,
      "avformat":63, "avdevice":63, "avfilter":12}
AUTHORITY = {"actualLinkClosureVerified":False, "relinkVerified":False,
             "completeCorrespondingSourceVerified":False,
             "distributionRightsVerified":False, "releaseAuthorized":False}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def canonical(path):
    """Reject aliases/links, allowing only ordinary canonical spelling."""
    p = Path(path)
    require(p.is_absolute() and p == p.resolve(strict=True), "CANONICAL_PATH")
    return p


def ordinary(path):
    p = canonical(path)
    s = p.stat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1, "ORDINARY_FILE")
    return p, s


def digest(path, cap=MAX_FILE):
    p, before = ordinary(path)
    require(0 < before.st_size <= cap, "FILE_SIZE")
    h = hashlib.sha256()
    with p.open("rb") as f:
        s = os.fstat(f.fileno())
        require((s.st_dev,s.st_ino,s.st_size)==(before.st_dev,before.st_ino,before.st_size),
                "FILE_IDENTITY")
        total=0
        while True:
            b=f.read(min(1024*1024,cap-total+1))
            if not b: break
            total+=len(b)
            require(total<=cap and total<=before.st_size,"FILE_SIZE_CHANGED")
            h.update(b)
        require(total==before.st_size,"FILE_SIZE_CHANGED")
        end = os.fstat(f.fileno())
    after = ordinary(p)[1]
    require((end.st_dev,end.st_ino,end.st_size,end.st_mtime_ns)==
            (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)==
            (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns), "FILE_CHANGED")
    return {"bytes":before.st_size,"sha256":h.hexdigest()}


def exact_roles(work):
    root = Path(work)
    result = {}
    for arch, abi in ARCH.items():
        for lib, version in FF.items():
            result[root / "mpv-android/buildscripts/deps/ffmpeg" /
                   ("_build_"+arch) / ("lib"+lib) /
                   ("lib"+lib+".so."+str(version))] = (abi,lib)
        result[root / "mpv-android/buildscripts/deps/mpv" /
               ("_build_"+arch) / "libmpv.so"] = (abi,"mpv")
        result[root / "mpv-android/app/src/main/obj/local" /
               abi / "libplayer.so"] = (abi,"player")
    return result


def beneath(path, root):
    return path == root or root in path.parents


def absolute_operand(value, cwd):
    require(value and not any(c in value for c in "\x00\r\n"), "OPERAND")
    # Dot components in an actual compiler argv are preserved in raw evidence;
    # only their lexical target is used to identify an expected output role.
    require(".." not in Path(value).parts, "OPERAND_PARENT")
    return Path(os.path.abspath(cwd / value))


def response_tokens(data,max_tokens=MAX_EXPANDED_ARGS):
    """Strict subset of LLVM GNU response grammar: ordinary UTF-8 tokens,
    double quotes and no escapes/single quotes/nesting. Unsupported syntax HOLD."""
    require(len(data) <= MAX_RESPONSE and not data.startswith(b"\xef\xbb\xbf"), "RSP_SIZE")
    text = data.decode("utf-8", errors="strict")
    require(not any(c in text for c in "\x00\\'"), "RSP_GRAMMAR")
    out, token, quoted, started = [], [], False, False
    for c in text:
        if c == '"':
            quoted = not quoted
            started = True
        elif c in " \t\r\n" and not quoted:
            if started:
                require(len(out)<max_tokens, "EXPANDED_ARG_LIMIT")
                out.append("".join(token)); token=[]; started=False
        else:
            require(ord(c) >= 32 or c in "\t\r\n", "RSP_GRAMMAR")
            token.append(c); started=True
    require(not quoted, "RSP_GRAMMAR")
    if started:
        require(len(out)<max_tokens, "EXPANDED_ARG_LIMIT")
        out.append("".join(token))
    require(all(x and not x.startswith("@") for x in out), "RSP_NESTED")
    return out


def expand(argv, cwd, work):
    require(len(argv) <= 16384 and
            sum(len(x.encode("utf-8")) for x in argv) <= MAX_ARG_BYTES, "ARG_LIMIT")
    args, responses = [], []
    response_bytes=0
    for arg in argv:
        if not arg.startswith("@"):
            require(len(args)<MAX_EXPANDED_ARGS, "EXPANDED_ARG_LIMIT")
            args.append(arg)
            continue
        p = absolute_operand(arg[1:], cwd)
        require(beneath(p, work) and len(responses)<8, "RSP_SCOPE")
        info = digest(p, MAX_RESPONSE)
        response_bytes+=info["bytes"]
        require(response_bytes<=MAX_RESPONSE, "RSP_AGGREGATE_LIMIT")
        with p.open("rb") as f:
            raw=f.read(info["bytes"]+1)
        require(len(raw)==info["bytes"] and
                hashlib.sha256(raw).hexdigest()==info["sha256"], "RSP_CHANGED")
        args.extend(response_tokens(raw,MAX_EXPANDED_ARGS-len(args)))
        responses.append((p, info, raw))
    return args, responses


def command_output(args, cwd):
    outputs=[]
    i=0
    while i<len(args):
        a=args[i]
        if a in ("-o","--output"):
            i+=1
            require(i<len(args), "OUTPUT_GRAMMAR")
            outputs.append(absolute_operand(args[i],cwd))
        elif a.startswith("--output="):
            outputs.append(absolute_operand(a[len("--output="):],cwd))
        elif a.startswith("-o") and a != "-o":
            # Joined -o forms are not assumed: -omagic is a real option.
            # Unsupported output syntax must never masquerade as coverage.
            require(a in ("-omagic",), "OUTPUT_GRAMMAR")
        i+=1
    require(len(outputs)<=1, "OUTPUT_DUPLICATE")
    return outputs[0] if outputs else None


def write_json(path,value):
    with path.open("x",encoding="utf-8",newline="\n") as f:
        json.dump(value,f,sort_keys=True,separators=(",",":"))
        f.write("\n")


def observe(tool, tool_sha, work, evidence, seed_sha, argv, cwd, runner):
    """Injected runner makes source tests pure. Real CLI below remains dormant."""
    require(bool(HEX.fullmatch(tool_sha)) and bool(HEX.fullmatch(seed_sha)), "PIN")
    tool, work, evidence, cwd = map(canonical,(tool,work,evidence,cwd))
    require(work.is_dir() and evidence.is_dir() and cwd.is_dir() and
            beneath(cwd,work) and not beneath(evidence,work) and
            not beneath(work,evidence), "ROOT_SCOPE")
    require(tool.name=="ld.lld" and digest(tool)["sha256"]==tool_sha, "TOOL_PIN")
    args,responses=expand(argv,cwd,work)
    out=command_output(args,cwd)
    roles=exact_roles(work)
    if out not in roles:
        # No coverage claim; unknown lib-like output within candidate source
        # locations must fail, not silently become an unobserved target.
        if out is not None:
            require(not (re.fullmatch(r"lib(?:mpv|player|"+ "|".join(FF)+
                                      r")\.so(?:\.\d+)?",out.name)
                         and beneath(out,work)), "UNEXPECTED_ROLE_OUTPUT")
        return runner([str(tool),*argv],cwd,None)
    abi,role=roles[out]
    require(canonical(out.parent)==out.parent and not out.exists() and not out.is_symlink(),
            "OUTPUT_PREEXISTS")
    require(not any(a.startswith(("--reproduce","--Map","--map","-Map","--why-extract",
                                  "--trace","-t")) and
                    a not in ("-target",) for a in args), "DIAGNOSTIC_COLLISION")
    slot=evidence/f"{abi}-{role}"
    slot.mkdir(mode=0o700,exist_ok=False)
    for i,(_,info,raw) in enumerate(responses):
        with (slot/f"input-rsp-{i}.bin").open("xb") as f:f.write(raw)
    write_json(slot/"start.json",{
        "schema":"android-private-lld-capture-start-v1","abi":abi,"role":role,
        "seedSha256":seed_sha,"toolSha256":tool_sha,"cwd":str(cwd),
        "originalArgv":argv,"output":str(out),
        "responses":[{"path":str(p),**info} for p,info,_ in responses],**AUTHORITY})
    rc=runner([str(tool),*argv,"--reproduce="+str(slot/"reproduce.tar"),
               "--Map="+str(slot/"link.map"),"--why-extract="+str(slot/"why.txt"),
               "--trace"],cwd,slot/"trace.txt")
    require(rc==0,"LINK_NONPASS")
    require(digest(tool)["sha256"]==tool_sha,"TOOL_CHANGED")
    for p,info,_ in responses:
        require(digest(p,MAX_RESPONSE)==info,"RSP_CHANGED")
    materials={name:digest(slot/name) for name in
               ("reproduce.tar","link.map","why.txt","trace.txt")}
    write_json(slot/"terminal.json",{
        "schema":"android-private-lld-capture-terminal-v1","abi":abi,"role":role,
        "exitCode":rc,"output":digest(out),"materials":materials,
        "seedSha256":seed_sha,"toolSha256":tool_sha,**AUTHORITY})
    return rc


def linux_runner(argv,cwd,trace):
    require(sys.platform=="linux","LINUX_ONLY")
    if trace is None:
        return subprocess.call(argv,cwd=cwd)
    import resource
    def limit():
        resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_FILE,MAX_FILE))
    with trace.open("xb") as f:
        return subprocess.call(argv,cwd=cwd,stdout=f,preexec_fn=limit)


if __name__=="__main__":
    # No env-only activation. An installer with reviewed exact roots/tool/seed
    # pins is deliberately not supplied; current Android build is untouched.
    raise SystemExit("DORMANT_SOURCE_ONLY")
