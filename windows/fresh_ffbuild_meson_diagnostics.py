"""Shared failure-only Meson context/log observations; no recipe/tool changes.

No raw log, config, argv, environment values or filesystem paths are emitted.
This is a typed observation of the existing isolated recipe, not a diagnosis
claim, setup retry or target build workaround.
"""
import ast
import configparser
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import fresh_ffbuild_source_stage as stage
import fresh_ffbuild_iconv_recipe as target
import fresh_ffbuild_libpng_guest as common

MARK=b"RF_FRESH_MESON_DIAGNOSTIC "
COMPONENTS=("fribidi","lcms2")
LOG_CAP=4*1024**2
CONTEXT_CAP=64*1024
MARK_CAP=2048
TOOLS=("meson","ninja","pkg-config")
BINARY_KEYS=("c","cpp","ar","strip","windres","pkg_config")
KINDS=("missing","cross","native","other","multiple","unparsed")
CATEGORIES=("compiler_not_runnable","compiler_sanity_failed","compiler_or_linker_unavailable","cross_execution",
            "cross_file_error","dependency_missing","tool_missing","unknown_option","permission_refused",
            "readonly_filesystem","no_space","meson_internal","meson_version","other_error")
need=stage.need
canonical=common.canonical

def digest(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def literal_command(value):
    # No eval, expression execution, or lookup of arbitrary names/paths.
    if value is None:return None
    if type(value) is not str or len(value)>256:return ""
    try:v=ast.literal_eval(value)
    except (ValueError,SyntaxError,MemoryError,RecursionError):return ""
    if type(v) is list:
        if len(v)!=1:return ""
        v=v[0]
    return v if type(v) is str and len(v)<=128 else ""

def binary_observation(value,key,path):
    n=literal_command(value)
    if n is None:return {"kind":"missing","known_tool_resolves":None}
    names={"c":("gcc","cc","clang"),"cpp":("g++","c++","clang++"),
           "ar":("ar",),"strip":("strip",),"windres":("windres",),"pkg_config":("pkg-config","pkgconf")}[key]
    cross={target.PREFIX+x for x in names}
    # Meson cross file may use a literal absolute cross path, or basename.
    roots=("/opt/ct-ng/bin/","/usr/bin/","/bin/","/usr/local/bin/")
    tail=n.rsplit("/",1)[-1]
    if tail in cross and (n==tail or any(n==r+tail for r in roots)):kind="cross"
    elif tail in names and (n==tail or any(n==r+tail for r in roots)):kind="native"
    else:return {"kind":"other","known_tool_resolves":None}
    return {"kind":kind,"known_tool_resolves":shutil.which(n,path=path) is not None}

def literal_setting(doc,section,key,allowed):
    if not doc.has_option(section,key):return "missing"
    value=literal_command(doc.get(section,key,raw=True));return value if value in allowed else "other"

def cross_observation(raw,path):
    result={"material":digest(raw),"status":"unparsed","host_system":"unparsed","host_cpu_family":"unparsed",
            "needs_exe_wrapper":"unparsed","exe_wrapper_declared":None,
            "binaries":{k:{"kind":"unparsed","known_tool_resolves":None} for k in BINARY_KEYS}}
    try:
        need(type(raw) is bytes and 0<len(raw)<=CONTEXT_CAP and b"\0" not in raw,"bounded Meson cross file")
        doc=configparser.ConfigParser(interpolation=None,strict=True)
        doc.optionxform=str
        doc.read_string(raw.decode("utf-8","strict"))
    except Exception:return result
    result.update(status="parsed",host_system=literal_setting(doc,"host_machine","system",("windows",)),
                  host_cpu_family=literal_setting(doc,"host_machine","cpu_family",("x86_64","x86","aarch64")),
                  exe_wrapper_declared=doc.has_option("binaries","exe_wrapper"))
    result["needs_exe_wrapper"]="missing"
    if doc.has_option("properties","needs_exe_wrapper"):
        v=doc.get("properties","needs_exe_wrapper",raw=True).strip()
        result["needs_exe_wrapper"]=v if v in ("true","false") else "other"
    for key in BINARY_KEYS:
        if key=="pkg_config":
            keys=[n for n in ("pkg-config","pkgconfig") if doc.has_option("binaries",n)]
            if len(keys)>1:
                result["binaries"][key]={"kind":"multiple","known_tool_resolves":None};continue
            k=keys[0] if keys else "pkg-config"
        else:k=key
        val=doc.get("binaries",k,raw=True) if doc.has_option("binaries",k) else None
        result["binaries"][key]=binary_observation(val,key,path)
    return result

def context(env,cross,recorded_tools):
    path=env["PATH"];rows={r["name"]:r for r in recorded_tools}
    tools={}
    for n in TOOLS:
        r=rows[n];v=r["version"]
        # Version only if constrained numeric spelling. Always retain tool hash.
        tools[n]={"sha256":r["sha256"],"version":v if re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,4}){1,3}(?:[-+][A-Za-z0-9.]{1,16})?",v) else "other"}
    return {"cross_file":cross_observation(cross,path),"tools":tools,
            "cc_is_target":env.get("CC")==target.PREFIX+"gcc","cxx_is_target":env.get("CXX")==target.PREFIX+"g++",
            "cc_for_build_declared":"CC_FOR_BUILD" in env,"cxx_for_build_declared":"CXX_FOR_BUILD" in env,
            "unprefixed_cc_resolves":shutil.which("cc",path=path) is not None,
            "unprefixed_cxx_resolves":shutil.which("c++",path=path) is not None,
            "isolated_pkg_config":env.get("PKG_CONFIG_LIBDIR")=="/opt/ffbuild/lib/pkgconfig" and env.get("PKG_CONFIG_PATH")=="" and env.get("PKG_CONFIG_SYSROOT_DIR")==""}

def categorize(raw):
    need(type(raw) is bytes and 0<len(raw)<=LOG_CAP,"bounded Meson log")
    hints=set();sanity=None;target_host=False;target_build=False;native_build=False;error_lines=0
    for line in raw.splitlines():
        if len(line)>4096:continue
        # These are observed Meson sanity headers, not inferred config semantics.
        m=re.search(rb"Sanity testing (?:C|C\+\+) compiler:\s*(\S+)",line)
        if m:
            name=m[1].rsplit(b"/",1)[-1]
            sanity="target" if name in (b"x86_64-w64-mingw32-gcc",b"x86_64-w64-mingw32-g++") else "native" if name in (b"cc",b"gcc",b"c++",b"g++",b"clang",b"clang++") else "other"
        if b"Is cross compiler:" in line:
            value=line.split(b"Is cross compiler:",1)[1].strip().rstrip(b".").lower()
            if sanity=="target" and value==b"true":target_host=True
            if sanity=="target" and value==b"false":target_build=True
            if sanity=="native" and value==b"false":native_build=True
            sanity=None
        lower=line.lower()
        if b"error:" not in lower and b"exception:" not in lower:continue
        error_lines+=1;line_hints=set()
        if b"executables created by" in lower and b"not runnable" in lower or b"could not invoke sanity test executable" in lower:line_hints.add("compiler_not_runnable")
        if b"cannot compile programs" in lower or b"can not compile programs" in lower or b"compiler sanity check" in lower:line_hints.add("compiler_sanity_failed")
        if any(x in lower for x in (b"unknown compiler",b"unknown linker",b"unable to detect linker",b"unable to detect compiler")):line_hints.add("compiler_or_linker_unavailable")
        if any(x in lower for x in (b"can not run test applications",b"cannot run test executable",b"exe_wrapper is needed",b"no exe wrapper",b"exe_wrapper")):line_hints.add("cross_execution")
        if b"cross file" in lower and any(x in lower for x in (b"not found",b"error",b"malformed",b"missing",b"cannot",b"invalid")):line_hints.add("cross_file_error")
        if b"dependency" in lower and any(x in lower for x in (b"not found",b"failed",b"not available")):line_hints.add("dependency_missing")
        if b"program" in lower and (b"not found" in lower or b"not executable" in lower) or b"could not find" in lower and b"tool" in lower:line_hints.add("tool_missing")
        if b"unknown option" in lower:line_hints.add("unknown_option")
        if b"meson version" in lower and (b"requires" in lower or b"minimum" in lower):line_hints.add("meson_version")
        if b"permission denied" in lower:line_hints.add("permission_refused")
        if b"read-only file system" in lower:line_hints.add("readonly_filesystem")
        if b"no space left on device" in lower:line_hints.add("no_space")
        if b"unhandled python exception" in lower or b"internal error" in lower:line_hints.add("meson_internal")
        if not line_hints:line_hints.add("other_error")
        hints.update(line_hints)
    return {"categories":sorted(hints),"error_lines":min(error_lines,65535),
            "target_compiler_observed_host_sanity":target_host,"target_compiler_observed_build_sanity":target_build,
            "native_compiler_observed_build_sanity":native_build}

def observe_log(source):
    path=source/"build/meson-logs/meson-log.txt"
    try:
        stage.no_symlink_chain(source)
        for parent in (source/"build",path.parent):
            parent.lstat()
            stage.no_symlink_chain(parent)
        raw=common.read(path,LOG_CAP)
    except FileNotFoundError:return {"status":"missing","material":None,"observation":None}
    except Exception:return {"status":"refused","material":None,"observation":None}
    return {"status":"observed","material":digest(raw),"observation":categorize(raw)}

def emit(component,source,ctx):
    try:
        need(component in COMPONENTS,"fixed Meson component")
        detail={"schema":"fresh-meson-failure-observation-v1","component":component,"context":ctx,"log":observe_log(source)}
        validate(detail,component)
        payload=canonical(detail).strip();need(len(payload)<=MARK_CAP,"bounded Meson diagnostic")
        print(MARK.decode("ascii")+payload.decode("ascii"),file=sys.stderr,flush=True)
    except Exception:
        # Diagnostics never change the original recipe's failed status.
        pass

def valid_digest(v,cap):
    return type(v) is dict and set(v)=={"bytes","sha256"} and type(v["bytes"]) is int and 0<v["bytes"]<=cap and type(v["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",v["sha256"]) is not None

def validate(x,component):
    need(type(x) is dict and set(x)=={"schema","component","context","log"} and x["schema"]=="fresh-meson-failure-observation-v1" and x["component"]==component and component in COMPONENTS,"fixed Meson detail")
    c=x["context"];bools={"cc_is_target","cxx_is_target","cc_for_build_declared","cxx_for_build_declared","unprefixed_cc_resolves","unprefixed_cxx_resolves","isolated_pkg_config"}
    need(type(c) is dict and set(c)=={"cross_file","tools",*bools} and all(type(c[k]) is bool for k in bools),"Meson context shape")
    cross=c["cross_file"]
    need(type(cross) is dict and set(cross)=={"material","status","host_system","host_cpu_family","needs_exe_wrapper","exe_wrapper_declared","binaries"} and valid_digest(cross["material"],CONTEXT_CAP) and cross["status"] in ("parsed","unparsed") and cross["host_system"] in ("windows","missing","other","unparsed") and cross["host_cpu_family"] in ("x86_64","x86","aarch64","missing","other","unparsed") and cross["needs_exe_wrapper"] in ("true","false","missing","other","unparsed") and (cross["exe_wrapper_declared"] is None or type(cross["exe_wrapper_declared"]) is bool),"Meson cross observation")
    need(type(cross["binaries"]) is dict and set(cross["binaries"])==set(BINARY_KEYS),"Meson cross binary fields")
    for v in cross["binaries"].values():
        need(type(v) is dict and set(v)=={"kind","known_tool_resolves"} and v["kind"] in KINDS and ((type(v["known_tool_resolves"]) is bool) if v["kind"] in ("cross","native") else v["known_tool_resolves"] is None),"Meson binary observation")
    need(type(c["tools"]) is dict and set(c["tools"])==set(TOOLS),"Meson tool observations")
    for v in c["tools"].values():
        need(type(v) is dict and set(v)=={"sha256","version"} and type(v["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",v["sha256"]) and type(v["version"]) is str and (v["version"]=="other" or re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,4}){1,3}(?:[-+][A-Za-z0-9.]{1,16})?",v["version"])),"Meson tool identity")
    l=x["log"];need(type(l) is dict and set(l)=={"status","material","observation"} and l["status"] in ("observed","missing","refused"),"Meson log observation")
    if l["status"]=="observed":
        o=l["observation"];keys={"target_compiler_observed_host_sanity","target_compiler_observed_build_sanity","native_compiler_observed_build_sanity"}
        need(valid_digest(l["material"],LOG_CAP) and type(o) is dict and set(o)=={"categories","error_lines",*keys} and type(o["categories"]) is list and o["categories"]==sorted(set(o["categories"])) and set(o["categories"])<=set(CATEGORIES) and type(o["error_lines"]) is int and 0<=o["error_lines"]<=65535 and all(type(o[k]) is bool for k in keys),"Meson log classifications")
    else:need(l["material"] is None and l["observation"] is None,"unobserved Meson log")
    return x

def from_stderr(raw,component):
    if component not in COMPONENTS:return None
    try:
        need(type(raw) is bytes and len(raw)<=1024**2,"bounded diagnostic stderr")
        lines=[l.removeprefix(MARK) for l in raw.splitlines() if l.startswith(MARK)]
        need(len(lines)==1 and len(lines[0])<=MARK_CAP,"single Meson observation")
        x=json.loads(lines[0],object_pairs_hook=stage.manifest.distinct_pairs,parse_constant=stage.manifest.bad_constant)
        need(canonical(x).strip()==lines[0],"canonical Meson observation")
        return validate(x,component)
    except Exception:return None
