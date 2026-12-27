"""Portable, bounded conventional relink SDK from exact observed inputs.

No map/response/host paths are exported. The clean relink uses only the served
FFmpeg member/header bytes, exact ordinary linked inputs, and the documented
pinned public cross-toolchain. Unknown arguments/input paths fail closed.
"""
from pathlib import Path, PurePosixPath
import json
import posixpath
import re
import shlex
import shutil
import subprocess
import tarfile

import fresh_whole_prefix as whole
from whole_candidate_handoff import file_identity, ordinary, members

BUILD="/work/producer/work/mpv/build"
PREFIX="/opt/ffbuild"
TOOL="/opt/ct-ng"
FF="/work/producer/work/mpv/ffmpeg"
SDK_INDEX="sdk-index.json"
SDK_PLAN="relink-plan.json"
GENERATED_HEADERS={"config.h","config_components.h","libavutil/ffversion.h","libavutil/avconfig.h"}
# Exact pkg-config-derived include aliases in the historical configured FFmpeg
# compiler flags. They are not a general permission to accept parent traversal.
COMPILE_ALIAS_FLAGS={
    "-I"+PREFIX+"/lib/pkgconfig/../../include":"include",
    "-I"+PREFIX+"/lib/pkgconfig/../../include/vpl":"include/vpl",
}
MAX_SDK_BYTES=4*1024**3

def need(ok,reason):
    if not ok:raise ValueError(reason)

def relpath(path,base):
    p=PurePosixPath(path)
    need(p.is_absolute() and p.is_relative_to(base) and ".." not in p.parts and p!=PurePosixPath(base),"SDK path root")
    relative=p.relative_to(base).as_posix()
    need(all(re.fullmatch(r"[A-Za-z0-9_.+-]+",x) and x not in (".","..") for x in relative.split("/")),"SDK unsafe input path")
    return relative

def material_plan(material,runtime):
    roles={};inputs={};toolchain={}
    need(all(r.get("path")=="dll stuff" for r in material.get("unresolved_paths",[])),"SDK original unknown linked material may be required")
    for row in material["materials"]:
        path=row["path"];domain=row["domain"]
        need(whole.SHA.fullmatch(row["sha256"]) and 0<row["bytes"]<=2*whole.GIB,"SDK actual linked input identity")
        identity={"bytes":row["bytes"],"sha256":row["sha256"]}
        if domain=="cross_toolchain":
            relative=relpath(path,TOOL);toolchain[relative]=identity;continue
        base,label=(BUILD,"build") if domain=="direct_build" else (PREFIX,"prefix")
        need(domain in ("direct_build","opaque_ffbuild_prefix"),"SDK unsupported material domain")
        relative=relpath(path,base)
        need(relative.lower().endswith((".a",".o",".obj",".res",".def")),"SDK non-ordinary linked input type")
        key=f"inputs/{label}/{relative}"
        role=f"relink-inputs/{domain}/{relative}"
        need(key not in inputs and runtime["members"].get(role)==identity,"SDK retained actual linked input differs")
        inputs[key]=identity;roles[key]=role
    need(inputs and toolchain and sum(x["bytes"] for x in inputs.values())<=MAX_SDK_BYTES,"SDK bounded ordinary input set")
    return inputs,roles,toolchain

def flatten(command,responses):
    tokens=shlex.split(command);output=[]
    for token in tokens:
        if token.startswith("@"):
            key=token[1:].removeprefix("./")
            need(key in responses,"SDK missing exact captured response")
            nested=shlex.split(responses[key])
            need(not any(x.startswith("@") or "-Wl,@" in x for x in nested),"SDK nested response")
            output+=nested
        else:output.append(token)
    need(len(output)<=16384 and all(x and len(x)<=8192 and not any(c in x for c in ("\0","\n","\r",";","|","&","$","<",">","`")) for x in output),"SDK unsupported command syntax")
    return output

def portable_link(tokens,inputs):
    """Preserve argument order and libraries, replacing only exact known roots."""
    need(tokens and PurePosixPath(tokens[0]).name in ("x86_64-w64-mingw32-gcc","x86_64-w64-mingw32-g++"),"SDK unexpected link driver")
    output=[PurePosixPath(tokens[0]).name];paths_seen=set()
    def translate_path(path,*,directory=False):
        if path.startswith(TOOL+"/"):
            relpath(path,TOOL);return path
        if path.startswith(PREFIX+"/"):
            new="inputs/prefix/"+relpath(path,PREFIX)
        elif path.startswith(BUILD+"/"):
            new="inputs/build/"+relpath(path,BUILD)
        elif not path.startswith("/"):
            normalized=posixpath.normpath(path)
            need(normalized not in (".","..") and not normalized.startswith("../"),"SDK relative linker input escapes build root")
            new="inputs/build/"+normalized
        else:raise ValueError("SDK unrecognized linker path")
        need(directory or new in inputs,"SDK linker argument not among observed ordinary inputs")
        if not directory:paths_seen.add(new)
        return new
    i=1;outputs=0
    while i<len(tokens):
        token=tokens[i]
        if token=="-o":
            need(i+1<len(tokens) and tokens[i+1]=="libmpv-2.dll","SDK exact output target")
            output+=["-o","libmpv-2.dll"];outputs+=1;i+=2;continue
        # The pinned full mpv producer carries its include-only CFLAGS into
        # the C++ linker argv. Exact historical link evidence confirms this
        # one joined spelling; no source is compiled by this link action.
        # Translate to the clean SDK root rather than retaining the old prefix.
        if token=="-isystem"+PREFIX+"/include":
            output.append("-isystem"+translate_path(PREFIX+"/include",directory=True));i+=1;continue
        if token=="-L":
            need(i+1<len(tokens),"SDK split library path");output+=["-L",translate_path(tokens[i+1],directory=True)];i+=2;continue
        if token.startswith("-L") and len(token)>2:
            output.append("-L"+translate_path(token[2:],directory=True));i+=1;continue
        if token.startswith("-Wl,"):
            flags=token[4:].split(",");converted=[]
            for flag in flags:
                if flag.startswith("-Map="):converted.append("-Map=clean-relink.map")
                elif flag.startswith("--out-implib="):
                    need(not "/" in flag.split("=",1)[1] and flag.endswith(".a"),"SDK import library output");converted.append(flag)
                elif flag.startswith("/") or flag.lower().endswith((".a",".o",".obj",".res",".def")) and not flag.startswith("-"):
                    converted.append(translate_path(flag))
                else:
                    need("/" not in flag and "\\" not in flag,"SDK unsupported linker path-bearing flag (sha256="+whole.sha(flag.encode("utf-8"))+")")
                    converted.append(flag)
            output.append("-Wl,"+",".join(converted))
        elif token.startswith("-"):
            need("/" not in token and "\\" not in token,"SDK unsupported driver path-bearing flag (sha256="+whole.sha(token.encode("utf-8"))+")")
            output.append(token)
        else:
            output.append(translate_path(token))
        i+=1
    need(outputs==1,"SDK link output count")
    return output

def portable_compile(tokens):
    need(tokens and PurePosixPath(tokens[0]).name=="x86_64-w64-mingw32-gcc" and "-c" in tokens,"SDK FFmpeg compile driver")
    result=[PurePosixPath(tokens[0]).name];path_operand=False
    for token in tokens[1:]:
        if path_operand:
            if token.startswith(FF+"/"):token=relpath(token,FF)
            elif token.startswith(PREFIX+"/"):token="../inputs/prefix/"+relpath(token,PREFIX)
            elif token.startswith(TOOL+"/"):relpath(token,TOOL)
            path_operand=False
        elif token in ("-I","-isystem","-iquote"):path_operand=True
        elif token.startswith(FF+"/"):token=relpath(token,FF)
        elif token.startswith("-I"+FF+"/"):token="-I"+relpath(token[2:],FF)
        elif token in COMPILE_ALIAS_FLAGS:token="-I../inputs/prefix/"+COMPILE_ALIAS_FLAGS[token]
        elif token.startswith("-I"+PREFIX+"/"):token="-I../inputs/prefix/"+relpath(token[2:],PREFIX)
        elif token.startswith("-isystem"+PREFIX+"/"):token="-isystem../inputs/prefix/"+relpath(token[8:],PREFIX)
        if token.startswith("./") and len(token)>2:token=token[2:]
        need((not token.startswith("/") or token.startswith(TOOL+"/")) and PREFIX not in token and BUILD not in token and FF not in token
             and not any(c in token for c in (";","|","&","$","`","<",">","\n","\r","\\")),"SDK unsupported compile argument")
        result.append(token)
    need(not path_operand,"SDK missing compile path operand")
    need("libavutil/version.c" in result and "libavutil/version.o" in result,"SDK exact LGPL source/object compile target")
    return result

def capture_link_plan(runtime_root,material,runtime):
    inputs,roles,toolchain=material_plan(material,runtime)
    evidence=runtime_root/"review-evidence"
    raw=(evidence/"libmpv-link-command.txt").read_text(encoding="utf-8")
    rsp=json.loads((evidence/"response-index.json").read_bytes())
    responses={}
    for item in rsp:
        path=evidence/item["evidence_path"];data=whole.read(path)
        need(whole.sha(data)==item["sha256"] and item["argument_path"] not in responses,"SDK exact response capture")
        responses[item["argument_path"]]=data.decode("utf-8")
    plan={"inputs":inputs,"toolchain":toolchain,"link_argv":portable_link(flatten(raw,responses),inputs)}
    return plan,roles

def verify_compile_aliases(tokens):
    present=set(tokens)&set(COMPILE_ALIAS_FLAGS)
    if not present:return
    root=Path(PREFIX)
    # Verify the original configured alias's traversed directories, not merely
    # a lexical normpath: symlink traversal could select different content.
    for path in (root,root/"lib",root/"lib/pkgconfig",root/"include"):
        ordinary(path,True)
    for flag in present:
        target=root/COMPILE_ALIAS_FLAGS[flag]
        ordinary(target,True)
        need(Path(flag[2:]).resolve(strict=True)==target,"SDK exact configured include alias target differs")


def compile_capture(ff,env):
    raw=subprocess.check_output(["make","-n","V=1","-W","libavutil/version.c","libavutil/version.o"],cwd=ff,env=env,timeout=120).decode("utf-8")
    candidates=[]
    for line in raw.splitlines():
        if "libavutil/version.c" in line and "libavutil/version.o" in line and " -c " in line:
            candidates.append(shlex.split(line))
    need(len(candidates)==1,"SDK exact configured FFmpeg version.c compile command not uniquely observed")
    verify_compile_aliases(candidates[0])
    dep=ff/"libavutil/version.d"
    text=dep.read_text(encoding="utf-8").replace("\\\n"," ")
    # GCC -MP may append empty phony targets: only the first dependency rule.
    first=text.splitlines()[0];_,sep,rest=first.partition(":")
    need(sep,"SDK dependency rule shape")
    paths=[]
    for item in shlex.split(rest):
        absolute=(ff/item).resolve()
        if absolute.is_relative_to(ff):paths.append(absolute.relative_to(ff).as_posix())
        else:raise ValueError("SDK version.c dependency outside served FFmpeg source/generated scope")
    need("libavutil/version.c" in paths and paths,"SDK actual configured dependency coverage")
    return portable_compile(candidates[0]),sorted(set(paths))

def stage_served_sources(ff,served,required,root,export):
    sources={};generated={}
    wanted={"ffmpeg/"+name:name for name in required}
    with tarfile.open(served,"r:gz") as tar:
        for item in tar:
            if item.name not in wanted:continue
            name=wanted[item.name]
            need(name not in sources and item.isfile() and 0<item.size<=8*1024**2,"SDK served source member shape")
            raw=tar.extractfile(item).read(8*1024**2+1)
            need(len(raw)==item.size and raw==whole.read(ff/name,8*1024**2),"SDK served source bytes differ from configured source")
            path=root/"ffmpeg"/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
            sources[name]=file_identity(path)
    for name in set(required)-set(sources):
        need(name in GENERATED_HEADERS,"SDK required source absent from served archive")
        raw=whole.read(ff/name,8*1024**2)
        path=root/"ffmpeg"/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
        dst=export/"generated"/name;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(raw)
        generated[name]=file_identity(dst)
    need("libavutil/version.c" in sources and "config.h" in generated,"SDK served/generated source closure")
    return sources,generated

def materialize_inputs(root,runtime_root,plan,roles):
    for key,row in plan["inputs"].items():
        src=runtime_root/roles[key];dst=root/key
        need(file_identity(src)==row,"SDK retained input changed")
        dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,dst)
        need(file_identity(dst)==row,"SDK copied input changed")
    for path,row in plan["toolchain"].items():
        need(file_identity(Path(TOOL)/path)==row,"SDK public pinned toolchain input changed")

def validate_clean_map(root,plan,modified_archive,modified_key="inputs/prefix/lib/libavutil.a"):
    import link_evidence as link
    raw=whole.read(root/"clean-relink.map",link.MAX_TEXT)
    selected,loads=link.parse_map(raw)
    checked=set();ordinary_checked=set();toolchain_checked=set()
    for literal in set(loads)|{path for path,_ in selected}:
        if literal=="dll stuff":continue # GNU map pseudo-row, no actual file
        path=(root/literal).resolve()
        if path.is_relative_to(root):
            key=path.relative_to(root).as_posix();row=plan["inputs"].get(key);ordinary_checked.add(key)
            need(row is not None and file_identity(path)==(modified_archive if key==modified_key else row),
                 "SDK clean link unexpected/changed ordinary input")
        elif path.is_relative_to(TOOL):
            key=path.relative_to(TOOL).as_posix();row=plan["toolchain"].get(key);toolchain_checked.add(key)
            need(row is not None and file_identity(path)==row,"SDK clean link unknown/changed toolchain input")
        else:raise ValueError("SDK clean linker fell back outside served ordinary inputs / pinned toolchain")
        checked.add(str(path))
    need(ordinary_checked==set(plan["inputs"]) and toolchain_checked==set(plan["toolchain"]) and str(root/modified_key) in checked,
         "SDK clean link actual material coverage differs from original")
    return len(checked)

def export_sdk(root,export,plan):
    export.mkdir(exist_ok=True)
    (export/SDK_PLAN).write_bytes(whole.canonical(plan))
    rows={name:file_identity(export/name) for name in sorted(members(export))}
    need(len(rows)<=64 and sum(r["bytes"] for r in rows.values())<=16*1024**2,"SDK export metadata/generated byte bound")
    index={"schema":"windows-clean-relink-sdk-export-v1","members":rows}
    (export/SDK_INDEX).write_bytes(whole.canonical(index))
    return file_identity(export/SDK_INDEX)

def verify_export(export,identity):
    need(file_identity(export/SDK_INDEX)==identity,"SDK export index changed")
    index=json.loads((export/SDK_INDEX).read_bytes(),object_pairs_hook=whole.unique_json_object)
    need(index["schema"]=="windows-clean-relink-sdk-export-v1" and set(index)=={"schema","members"}
         and len(index["members"])<=64 and sum(r["bytes"] for r in index["members"].values())<=16*1024**2
         and members(export)==set(index["members"])|{SDK_INDEX},"SDK export exact membership")
    for name,row in index["members"].items():
        need(name==SDK_PLAN or (name.startswith("generated/") and name.removeprefix("generated/") in GENERATED_HEADERS),"SDK export extra generated/plan input")
        need(file_identity(export/name)==row,"SDK export member identity")
    return index,json.loads((export/SDK_PLAN).read_bytes(),object_pairs_hook=whole.unique_json_object)

def materialize_served_source(root,export,served,plan):
    """The exact portable path exercised in the clean guest, usable by recipients."""
    need(file_identity(served)["sha256"]==plan["served_ffmpeg_source_sha256"],"SDK exact served FFmpeg source archive")
    base=root/"ffmpeg";base.mkdir()
    for name in plan["source_members"]:
        need(name and not name.startswith("/") and all(re.fullmatch(r"[A-Za-z0-9_.+-]+",p) and p not in (".","..") for p in name.split("/")),"SDK served source path")
    wanted={"ffmpeg/"+name:name for name in plan["source_members"]}
    seen=set()
    with tarfile.open(served,"r:gz") as tar:
        for item in tar:
            if item.name not in wanted:continue
            name=wanted[item.name];row=plan["source_members"][name]
            need(name not in seen and item.isfile() and item.size==row["bytes"] and 0<item.size<=8*1024**2,"SDK served source member differs")
            raw=tar.extractfile(item).read(8*1024**2+1)
            need(len(raw)==row["bytes"] and whole.sha(raw)==row["sha256"],"SDK served source member digest differs")
            dst=base/name;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(raw);seen.add(name)
    need(seen==set(plan["source_members"]),"SDK served source closure incomplete")
    for name,row in plan["generated_members"].items():
        need(name in GENERATED_HEADERS and file_identity(export/"generated"/name)==row,"SDK exact generated build header differs")
        dst=base/name;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(export/"generated"/name,dst)
    return base

def sdk_roles(plan):
    roles={}
    for key in plan["inputs"]:
        parts=key.split("/",2)
        need(len(parts)==3 and parts[0]=="inputs" and parts[1] in ("prefix","build") and parts[2]
             and all(re.fullmatch(r"[A-Za-z0-9_.+-]+",x) and x not in (".","..") for x in parts[2].split("/")),"SDK portable role path")
        domain="opaque_ffbuild_prefix" if parts[1]=="prefix" else "direct_build"
        roles[key]="relink-inputs/"+domain+"/"+parts[2]
    return roles

def verify_portable_plan(plan,runtime):
    need(type(plan) is dict and set(plan)=={"inputs","toolchain","link_argv","compile_argv","source_members","generated_members",
          "served_ffmpeg_source_sha256","pinned_base_image","schema"} and plan["schema"]=="windows-clean-relink-sdk-v1"
          and plan["pinned_base_image"]==whole.BASE and plan["served_ffmpeg_source_sha256"]==runtime["members"]["out/sources/ffmpeg.tar.gz"]["sha256"],
          "SDK exact portable plan identity")
    roles=sdk_roles(plan)
    need(roles and sum(r["bytes"] for r in plan["inputs"].values())<=MAX_SDK_BYTES
         and all(runtime["members"].get(roles[key])==row for key,row in plan["inputs"].items()),
         "SDK portable role coverage differs from original")
    need(plan["inputs"].get("inputs/prefix/lib/libavutil.a")==runtime["members"].get("relink-inputs/opaque_ffbuild_prefix/lib/libavutil.a")
         and "libavutil/version.c" in plan["source_members"] and "config.h" in plan["generated_members"]
         and plan["generated_members"]["config.h"]==runtime["members"]["out/build/config.h"],"SDK missing original library/config/source")
    return roles

def distributed_sdk(sdk_root,work,served,plan):
    """Reconstruct in a new root from the distributed ordinary SDK and served TAR."""
    index=json.loads((sdk_root/SDK_INDEX).read_bytes(),object_pairs_hook=whole.unique_json_object)
    need(index["schema"]=="windows-clean-relink-sdk-export-v1" and whole.sha((sdk_root/SDK_PLAN).read_bytes())==index["members"][SDK_PLAN]["sha256"],
         "distributed SDK export index identity")
    need(members(sdk_root)==set(index["members"])|set(plan["inputs"])|{SDK_INDEX},"distributed SDK exact ordinary member set")
    for name,row in index["members"].items():
        need(name==SDK_PLAN or (name.startswith("generated/") and name.removeprefix("generated/") in GENERATED_HEADERS),"distributed SDK generated member path")
        need(file_identity(sdk_root/name)==row,"distributed SDK generated/plan member differs")
    sdk_roles(plan)
    need(not work.exists() and not work.is_relative_to(sdk_root),"distributed SDK requires new separate output root")
    ordinary(work.parent,True);work.mkdir()
    for key,row in plan["inputs"].items():
        src=sdk_root/key;dst=work/key
        need(file_identity(src)==row,"distributed ordinary SDK input differs")
        dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,dst)
        need(file_identity(dst)==row,"distributed input copy differs")
    for name,row in plan["toolchain"].items():
        relpath(TOOL+"/"+name,TOOL)
        need(file_identity(Path(TOOL)/name)==row,"distributed SDK selected pinned toolchain differs")
    return materialize_served_source(work,sdk_root,served,plan)

def main():
    import argparse
    import os
    parser=argparse.ArgumentParser(description="Relink using the exact ordinary Windows SDK, no producer WORK fallback.")
    parser.add_argument("--sdk",type=Path,required=True);parser.add_argument("--ffmpeg-source",type=Path,required=True)
    parser.add_argument("--work",type=Path,required=True)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--version-source",type=Path)
    group.add_argument("--replacement-archive",type=Path)
    parser.add_argument("--archive-key",help="Portable inputs/... .a key for an independently rebuilt LGPL archive")
    args=parser.parse_args()
    root=args.sdk.resolve(strict=True);work=args.work.resolve()
    plan=json.loads((root/SDK_PLAN).read_bytes(),object_pairs_hook=whole.unique_json_object)
    ff=distributed_sdk(root,work,args.ffmpeg_source.resolve(strict=True),plan)
    env={k:v for k,v in os.environ.items() if k not in {"LIBRARY_PATH","CPATH","C_INCLUDE_PATH","CPLUS_INCLUDE_PATH","PKG_CONFIG_PATH"}}
    env["PATH"]=":".join(p for p in env["PATH"].split(":") if p and not p.startswith("/opt/ffbuild"))
    if args.version_source:
        need(args.archive_key is None,"version source target is fixed")
        (ff/"libavutil/version.c").write_bytes(args.version_source.read_bytes())
        subprocess.run(plan["compile_argv"],cwd=ff,env=env,check=True)
        key="inputs/prefix/lib/libavutil.a"
        subprocess.run(["x86_64-w64-mingw32-gcc-ar","r",str(work/key),str(ff/"libavutil/version.o")],env=env,check=True)
        subprocess.run(["x86_64-w64-mingw32-gcc-ranlib",str(work/key)],env=env,check=True)
    else:
        key=args.archive_key
        need(key in plan["inputs"] and key.endswith(".a"),"replacement archive must name a selected ordinary static library")
        shutil.copyfile(args.replacement_archive,work/key)
    replacement=file_identity(work/key)
    subprocess.run(plan["link_argv"],cwd=work,env=env,check=True)
    validate_clean_map(work,plan,replacement,modified_key=key)
    print("Relinked replacement:",work/"libmpv-2.dll")

if __name__=="__main__":main()
