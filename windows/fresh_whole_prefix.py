"""One fresh pinned FFBuild graph plus existing whole Windows runtime.

Metadata-only quarantine; no raw source, prefix, object or DLL upload, release,
source correspondence or legal clearance. Only this explicit hosted workflow.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib

REPO="blastmann/rillframe-media-runtime"
WORKFLOW=REPO+"/.github/workflows/windows-whole-fresh-prefix.yml@refs/heads/main"
UPSTREAM="https://github.com/FFmpeg-Builds/FFmpeg-Builds.git"
COMMIT="a205323295fe2ab7b3b7c459c73cd5b025fdce48"
BASE="ghcr.io/ffmpeg-builds/ffmpeg-builds/base-win64@sha256:6bf27c63ce35a2c044d7954ce9b7922f6d0fabcfceaccca544eb7623b5d3a418"
BASE_INDEX="sha256:3706e35a0fd33d6278246a9b5dd2307cc1dbdcdad355cdb8b89804f8d4e1dcf5"
BASE_CONFIG="sha256:bc07e9d5b889b92714a5b2c5de18b6afe68923aece8843017f68badc576b4e3d"
ACQUISITION_BASE="ghcr.io/ffmpeg-builds/ffmpeg-builds/base@sha256:8f47eef24882ca2f3ebcf2bd3d7cdb056a642ee99e21304cf0ae2e5add906d96"
ACQUISITION_CONFIG="sha256:a6d5b99b09f22994cf39bdc2190df982c5951df3edd927beae95f98c9378036d"
OLD_BASE="ghcr.io/ffmpeg-builds/ffmpeg-builds/base-win64:latest"
PINS={"generate.sh":"15ca1f3d2aa9a94657dc4716ca3e30878431e852",
      "download.sh":"ac6869995f683911450e656ab1835f5d49d6bbeb",
      "util/vars.sh":"a502fd196b10e334d011ed09aa77d251028ae9b8",
      "util/dl_functions.sh":"8346e1d8904242ea3f704cb16ffca496014e1e37",
      "util/run_stage.sh":"f1c42bb24252b0ed75576fefec49302c64258cd7"}
RUST_STAGES={
    "50-rav1e":("31435de9d76fddd38f6dcc31d4014574cebb2092","9c99a9e86a1a4d56877e60592ffcf4f5dc7b837b"),
    "99-librsvg":("96cfcc3fd91df21ba982117dc8459f293837c908","b262489d68e10fb89dae460a2caaf884d042ca19"),
}
RAV1E_RECIPE="scripts.d/50-rav1e.sh"
RAV1E_RECIPE_BLOB="ad90c941df009acdebaf33129093d766836f3e35"
LIBRSVG_RECIPE="scripts.d/50-librsvg/99-librsvg.sh"
LIBRSVG_RECIPE_BLOB="85a64ca7e10eaf23cc1db3dd5b1bec3db6070675"
KVAZAAR_RECIPE="scripts.d/50-kvazaar.sh"
KVAZAAR_RECIPE_BLOB="5e36bb79266dcec814b1da0f20e4b94c7ae711ce"
DAV1D_RECIPE="scripts.d/50-dav1d.sh"
DAV1D_RECIPE_BLOB="30b46a373382383da54c3f0d9d090342d5a7b452"
LCMS2_RECIPE="scripts.d/45-lcms2.sh"
LCMS2_RECIPE_BLOB="9be342e46d13abb037cef6966d43d39f46b12b79"
LCMS2_LGPL_RECIPE_SHA="4c7572e0ba1cdd5d63a3baa6f0361ecb06c4f90659f7806811b42ab0fe3d4003"
OFFLINE_RECIPE_SHAS={KVAZAAR_RECIPE:"13d18483f9538fc05cb9399759a7eeb79422328edf75a2035e322251650e84d1",
                     DAV1D_RECIPE:"acf4be243ccf30a8c61b048ca16a0e8819d63be9bc72bf39a96f75be0dd3eb2b"}
# Both FreeType passes independently unpack their own source archive.
# Values are from the exact FFBuild parent commits and their gitlinks, not
# current branches/tags of the submodule repositories.
DLG={"parent":"84255ea20269cfc0f92fd15cdfcd8afa1e7e9c8c",
     "parent_tree":"d80131f287aec07c74ef02ffa284fde58625c8cd",
     "gitmodules_blob":"b452dffb93b18b41c75a50de9c08e4b07962ee6e",
     "name":"dlg","path":"subprojects/dlg","url":"https://github.com/nyorain/dlg.git",
     "commit":"395ccad2c1e0daae535c4d20bb0a3f2424648e17",
     "tree":"2cb75941a2859cf0801048f5b613a1e02f500184","members":28,
     "required_members":{"include/dlg/dlg.h":"fa10730e83a173eecae015068473376c15c821ba",
                         "include/dlg/output.h":"453e4a56138630132e1a4989f7d3449c158c65c9",
                         "src/dlg/dlg.c":"0e6bc74b6ccc37df807d6621a18d4a1e8eba9288"}}
GREATEST={"parent":"e5f407fb94639e54ad9be62013d692dd0445fbbf",
          "parent_tree":"d883e4dece3f50ef940a65cf551e292173bc7802",
          "gitmodules_blob":"f1389501f1a7c67744f3573492d129a4da630016",
          "name":"greatest","path":"greatest","url":"https://github.com/ultravideo/greatest.git",
          "commit":"60e25ce7658ced49f03b52ac14c553cf6ea33de4",
          "tree":"feeee32bac25bf6508cca182af850d6514765cba","members":8,
          "required_members":{"greatest.h":"b3c4d9ef47780f5c42dd896560ce3fc7adbff8f3"}}
SUBMODULE_STAGES={"25-freetype":DLG,"50-freetype":DLG,"50-kvazaar":GREATEST}
KVAZAAR_AUTOGEN_BLOB="161333116c0203936304b85d9921248bf781cda8"
KVAZAAR_AUTOGEN=b"#!/bin/sh\n\ngit submodule update --init --depth 1\nautoreconf -if\n"
CRATES_IO="registry+https://github.com/rust-lang/crates.io-index"
# Exact metadata emitted by the newer Cargo vendor writer; older Cargo
# emitted only files/package. This comment is not a security assertion.
CARGO_VENDOR_COMMENT=("This file only protects against accidental modifications. "
                      "It is not a security mechanism and does not protect against malicious changes.")
# Candidate pin from the official crates.io index, not a claim about which
# version the earlier opaque upstream image linked. cc 1.16.0 was published
# 2026-12-25 before the upstream image run; retain all unrelated lock rows.
RAV1E_EFFECTIVE_LOCK_SHA="e53a4531651956c5941fff23170e7f0668bbf78d6ecc7503c1b4e779996a36aa"
RAV1E_EFFECTIVE_RECIPE_SHA="ad8502ce74f8400ecf267985e9c45dc276eacd204e041c5cbc11b9903a0c45b1"
CC_VERSION="1.16.0"
CC_SHA="7739e4728d64ba8d226aaa7b43327ae0f9c96845bd55e846e2611132900b3be4"
MSVC_VERSION="0.1.18"
MSVC_SHA="4bdf85a5bc8b49a7a104626cda0d7687a65acf630529b5486b88f92a0d1160c1"
SHLEX_VERSION="2.0.1"
SHLEX_SHA="f8fadd59c855ef2080decdef8ff161eb6661b86933c9d82e5ba29dc602a55aba"
HEX=re.compile(r"[0-9a-f]{40}\Z")
SHA=re.compile(r"[0-9a-f]{64}\Z")
IMAGE=re.compile(r"sha256:[0-9a-f]{64}\Z")
VERSION=re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}\Z")
CACHE=re.compile(r"\.cache/downloads/([A-Za-z0-9_.+-]+)_([0-9a-f]{64})\.tar\.xz")
STAGE=re.compile(r"scripts\.d/(?:[A-Za-z0-9_.+-]+/)*[A-Za-z0-9_.+-]+\.sh")
GIB=1024**3
MAX_META=16*1024**2
MAX_ROWS=100000


def need(ok,msg):
    if not ok:raise ValueError(msg)


def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def canonical(obj):return (json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")


def write(path,obj):
    raw=canonical(obj);need(len(raw)<=MAX_META,"metadata bound")
    with path.open("xb") as f:f.write(raw)


def read(path,cap=MAX_META):
    need(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=cap,"metadata shape and cap")
    raw=path.read_bytes();need(len(raw)<=cap,"metadata grew");return raw


def material_token(v,*,windows):
    # Windows pathname stat and handle fstat can report different st_ctime_ns
    # (creation vs change time). Use the explicit creation time, not a
    # rounded timestamp or tolerance. POSIX keeps its original change time.
    need(stat.S_ISREG(v.st_mode),"material shape/cap")
    if windows:
        attrs=getattr(v,"st_file_attributes",None)
        created=getattr(v,"st_birthtime_ns",None)
        need(type(attrs) is int and not attrs&stat.FILE_ATTRIBUTE_REPARSE_POINT
             and type(created) is int,"material shape/cap")
    else:
        created=v.st_ctime_ns
    return (v.st_dev,v.st_ino,v.st_mode,v.st_size,v.st_mtime_ns,created)


def file_identity(path,cap=2*GIB):
    a=path.lstat()
    need(0<=a.st_size<=cap,"material shape/cap")
    windows=os.name=="nt"
    token=lambda v:material_token(v,windows=windows)
    expected=token(a)
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_BINARY",0))
    with os.fdopen(fd,"rb") as f:
        first=os.fstat(f.fileno())
        need(token(first)==expected,"material changed")
        # Same opened Windows handle does expose a comparable change time;
        # keep that signal across the read without comparing pathname ctime.
        handle_change=getattr(first,"st_ctime_ns",None) if windows else None
        need(not windows or type(handle_change) is int,"material changed")
        h=hashlib.sha256();remaining=a.st_size
        while remaining:
            b=f.read(min(remaining,1024**2));need(bool(b),"truncated material");h.update(b);remaining-=len(b)
        need(f.read(1)==b"","material changed")
        last=os.fstat(f.fileno())
        need(token(last)==expected and (not windows or getattr(last,"st_ctime_ns",None)==handle_change),
             "material changed")
    need(token(path.lstat())==expected,"material changed")
    return {"bytes":a.st_size,"sha256":h.hexdigest()}


def clean_env(parent):
    e={k:parent[k] for k in ("PATH","HOME","LANG","LC_ALL","TMPDIR","SystemRoot","PATHEXT") if k in parent}
    e.update(GIT_TERMINAL_PROMPT="0",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_NO_REPLACE_OBJECTS="1")
    return e


def cmd(args,*,cwd=None,env=None,timeout=60,capture=False):
    e=env if env is not None else clean_env(os.environ)
    if not capture:
        subprocess.run(args,cwd=cwd,env=e,check=True,timeout=timeout);return b""
    with tempfile.TemporaryFile() as f:
        subprocess.run(args,cwd=cwd,env=e,stdout=f,check=True,timeout=timeout)
        need(f.tell()<=MAX_META,"command output cap")
        f.seek(0);return f.read(MAX_META+1)


def graph(raw):
    need(type(raw) is str and 0<len(raw.encode())<=2*1024**2 and "\0" not in raw,"graph cap")
    aliases=set();base_count=0;instructions=[];pending=""
    # Dockerfile continuation semantics: admit only canonical instruction
    # spelling/placement from the pinned generator, never heredocs or parser
    # directives that could change the frontend. Inspect logical instructions.
    for line in raw.splitlines():
        stripped=line.lstrip()
        if stripped.startswith("#"):
            need(not pending and not re.match(r"#\s*(syntax|escape|check)\s*=",stripped,re.I),"unsupported Dockerfile directive")
            continue
        if not stripped:continue
        if pending:logical=pending+stripped
        else:
            need(line==stripped and re.match(r"[A-Z]+ ",line),"noncanonical Dockerfile instruction")
            logical=line
        if logical.endswith("\\"):
            pending=logical[:-1]+" ";continue
        pending=""
        need("<<" not in logical,"unsupported Dockerfile heredoc")
        op,payload=logical.split(" ",1);instructions.append((op,payload))
        need(op in {"FROM","ENV","RUN","COPY","WORKDIR","ARG","LABEL","USER","SHELL","ENTRYPOINT","CMD","VOLUME","EXPOSE","STOPSIGNAL","HEALTHCHECK"},"unsupported Dockerfile instruction")
        if op!="FROM":continue
        m=re.fullmatch(r"([A-Za-z0-9_./:+@-]+)(?: AS ([A-Za-z0-9_.+-]+))?",payload)
        need(m is not None,"unsupported FROM syntax")
        image,label=m.groups()
        if image==OLD_BASE:
            need(base_count==0 and not aliases and label is not None,"unexpected external base");base_count+=1
        else:need(image in aliases,"non-pinned external graph input")
        if label:
            need(label not in aliases,"duplicate stage alias");aliases.add(label)
    need(not pending and base_count==1 and len(aliases)>1,"full graph base/stage shape")
    # These are import/network syntax positions, not arbitrary shell text.
    for op,payload in instructions:
        if op=="COPY":
            need(not re.search(r"https?://",payload,re.I),"remote COPY")
            for ref in re.findall(r"--from(?:=|\s+)(\S+)",payload,re.I):
                need(ref in aliases,"external COPY import")
            need(not re.search(r"--from",re.sub(r"--from(?:=|\s+)\S+","",payload,flags=re.I),re.I),"unknown COPY import syntax")
        if op=="RUN":
            for mount in re.findall(r"--mount(?:=|\s+)(\S+)",payload,re.I):
                # BuildKit parses mount options as CSV. Admit only the exact
                # simple unquoted grammar used by the pinned recipes, never
                # quoted/escaped option aliases or duplicate semantic keys.
                opts={}
                key_alias={"src":"source","source":"source","dst":"target",
                           "target":"target","destination":"target","type":"type","from":"from"}
                for item in mount.split(","):
                    m=re.fullmatch(r"([a-z]+)=([A-Za-z0-9_./:+@-]+)",item)
                    need(m is not None and m[1] in key_alias,"noncanonical mount option")
                    key=key_alias[m[1]]
                    need(key not in opts,"duplicate mount option")
                    opts[key]=m[2]
                need("target" in opts and opts.get("type","bind") in ("bind","tmpfs"),"unsafe or cached mount")
                if "from" in opts:need(opts["from"] in aliases,"external mount import")
                if "source" in opts:
                    need(".." not in opts["source"].split("/") and
                         ("from" in opts or not opts["source"].startswith("/")),"mount source escaped context")
            need(not re.search(r"--mount",re.sub(r"--mount(?:=|\s+)\S+","",payload,flags=re.I),re.I),"unknown mount syntax")
            for network in re.findall(r"--network(?:=|\s+)(\S+)",payload,re.I):
                need(network=="none","network override")
            need(not re.search(r"--security|--device",payload,re.I),"unsafe build override")
    cache=sorted(set(CACHE.findall(raw)))
    mounts=re.findall(r"--mount=src=(\.cache/downloads/[^,\s]+),dst=/cache\.tar\.xz",raw)
    need(cache and len(cache)<=256 and set(mounts)=={f".cache/downloads/{n}_{h}.tar.xz" for n,h in cache}
         and raw.count(".cache/downloads/")==len(mounts),"unrecognized cache mount")
    need(len({n for n,h in cache})==len(cache),"duplicate download stage")
    recipes=sorted(set(re.findall(r"--mount=src=(scripts\.d/[^,\s]+),dst=/stage\.sh",raw)))
    need(recipes and all(STAGE.fullmatch(x) for x in recipes),"unrecognized stage recipe")
    return raw.replace("FROM "+OLD_BASE+" AS ","FROM "+BASE+" AS ",1),cache,recipes


def replace_once(s,old,new):
    need(s.count(old)==1,"unexpected pinned acquisition recipe shape")
    return s.replace(old,new,1)


def registry_lock(raw):
    obj=tomllib.loads(raw.decode("utf-8"))
    need(obj.get("version")==4 and type(obj.get("package")) is list,"unsupported Cargo lock version")
    rows={}
    for row in obj["package"]:
        if "source" not in row:continue
        name,version=row.get("name"),row.get("version")
        need(type(name) is str and re.fullmatch(r"[A-Za-z0-9_-]+",name) and type(version) is str
             and re.fullmatch(r"[A-Za-z0-9.+-]+",version) and row["source"]==CRATES_IO
             and SHA.fullmatch(row.get("checksum","")),"unlocked or unsupported Cargo source")
        key=(name,version);need(key not in rows,"duplicate Cargo package");rows[key]=row["checksum"]
    need(0<len(rows)<=1024,"Cargo package count")
    return rows


def rav1e_lock_candidate(raw):
    need(git_blob(raw)==RUST_STAGES["50-rav1e"][1],"rav1e tracked Cargo.lock identity")
    old_rows=registry_lock(raw)
    text=raw.decode("utf-8")
    old_cc='name = "cc"\nversion = "1.2.26"\nsource = "'+CRATES_IO+'"\nchecksum = "956a5e21988b87f372569b66183b78babf23ebc2e744b733e4350a752c4dafac"\ndependencies = [\n "jobserver",\n "libc",\n "shlex",\n]\n'
    new_cc='name = "cc"\nversion = "'+CC_VERSION+'"\nsource = "'+CRATES_IO+'"\nchecksum = "'+CC_SHA+'"\ndependencies = [\n "find-msvc-tools",\n "jobserver",\n "libc",\n "shlex '+SHLEX_VERSION+'",\n]\n'
    text=replace_once(text,old_cc,new_cc)
    text=replace_once(text,' "rustc-hash",\n "shlex",\n "syn",',' "rustc-hash",\n "shlex 1.3.0",\n "syn",')
    need(' "shlex",' not in text,"unexpected shlex dependency")
    def block(name,version,digest):
        return '[[package]]\nname = "'+name+'"\nversion = "'+version+'"\nsource = "'+CRATES_IO+'"\nchecksum = "'+digest+'"\n\n'
    # Insert in Cargo's deterministic name order without touching other rows.
    sections=text.split("[[package]]\n");need(len(sections)>1,"Cargo package layout")
    idx=next((i for i,v in enumerate(sections[1:],1) if re.match(r'name = "([^"]+)"',v)[1]>"find-msvc-tools"),None)
    need(idx is not None,"Cargo package insertion point")
    sections.insert(idx,block("find-msvc-tools",MSVC_VERSION,MSVC_SHA).removeprefix("[[package]]\n"))
    text=replace_once("[[package]]\n".join(sections),'[[package]]\nname = "signal-hook"\n',
                      block("shlex",SHLEX_VERSION,SHLEX_SHA)+'[[package]]\nname = "signal-hook"\n')
    candidate=text.encode("utf-8")
    expected=dict(old_rows);del expected[("cc","1.2.26")]
    expected.update({("cc",CC_VERSION):CC_SHA,("find-msvc-tools",MSVC_VERSION):MSVC_SHA,("shlex",SHLEX_VERSION):SHLEX_SHA})
    need(registry_lock(candidate)==expected,"unintended registry lock change")
    return candidate


def lcms2_lgpl_recipe(raw):
    # The pinned Little-CMS source explicitly labels both optional plugins
    # GPL-3.0-only choices. Its pkg-config file includes enabled plugin libs.
    # Preserve the MIT color-management core and --enable-lcms2; remove only
    # these optional acceleration plugins from this LGPL runtime profile.
    need(git_blob(raw)==LCMS2_RECIPE_BLOB,"lcms2 upstream recipe identity")
    text=replace_once(raw.decode("utf-8"),"    -Dfastfloat=true\n","    -Dfastfloat=false\n")
    text=replace_once(text,"    -Dthreaded=true\n","    -Dthreaded=false\n")
    return text.encode("utf-8")


def lcms2_plugin_name(name):
    return re.search(r"lcms2[_-](fast[_-]?float|threaded)",name,re.I) is not None


def require_lcms2_core_only(prefix):
    files=prefix["files"]
    need(not any(lcms2_plugin_name(name) for name in files),"GPL lcms2 plugin found in LGPL prefix")
    need(any(PurePosixPath(name).name=="liblcms2.a" and row.get("kind")=="file"
             for name,row in files.items()),"lcms2 color-management core missing from prefix")


def require_no_lcms2_plugin_link(material):
    rows=material["materials"]+material["unresolved_paths"]
    need(not any(lcms2_plugin_name(row["path"]) for row in rows),
         "GPL lcms2 plugin found in actual linked input observations")


def rust_recipe(raw):
    need(git_blob(raw)==RAV1E_RECIPE_BLOB,"rav1e build recipe identity")
    text=raw.decode("utf-8")
    text=replace_once(text,"    cargo update cc\n","    # Dependencies were vendored and locked in the acquisition container.\n    export CARGO_NET_OFFLINE=true\n")
    text=replace_once(text,'    cargo cinstall -v "${myconf[@]}"','    cargo cinstall --locked --offline -v "${myconf[@]}"')
    return text.encode("utf-8")


def offline_subproject_recipe(path,raw):
    """Change only the pinned network-prone calls, not build options/tests."""
    if path==KVAZAAR_RECIPE:
        need(git_blob(raw)==KVAZAAR_RECIPE_BLOB,"Kvazaar upstream recipe identity")
        # The exact upstream autogen script has only two commands. Its
        # submodule update is fulfilled during acquisition; preserve autoreconf.
        return replace_once(raw.decode("utf-8"),"    ./autogen.sh\n",
                            "    test -f greatest/greatest.h\n    autoreconf -if\n").encode("utf-8")
    need(path==DAV1D_RECIPE and git_blob(raw)==DAV1D_RECIPE_BLOB,"dav1d upstream recipe identity")
    # CheckASM is a required:false, build_by_default:false test-only fallback.
    # Keep enable_tests and the normal test/header targets as upstream.
    return replace_once(raw.decode("utf-8"),'    meson "${myconf[@]}" ..\n',
                        '    meson --wrap-mode=nodownload "${myconf[@]}" ..\n').encode("utf-8")


def git_at(root,*args,timeout=60):
    return cmd(["git","-c","core.hooksPath="+os.devnull,"-C",str(root),*args],capture=True,timeout=timeout)


def git_head(root,commit,tree):
    head=git_at(root,"rev-parse","HEAD").decode().strip()
    actual_tree=git_at(root,"rev-parse","HEAD^{tree}").decode().strip()
    body=git_at(root,"cat-file","commit",head)
    need(head==commit and actual_tree==tree and
         hashlib.sha1(b"commit "+str(len(body)).encode()+b"\0"+body).hexdigest()==head
         and body.startswith(b"tree "+tree.encode()+b"\n"),"pinned subproject Git identity")


def verify_submodule_tree(root,pin):
    """Check every tracked member's Git blob, mode, and exact checkout set."""
    git_head(root,pin["commit"],pin["tree"])
    listing=git_at(root,"ls-tree","-r","-z","--full-tree","HEAD")
    need(listing.endswith(b"\0"),"submodule tree listing shape")
    entries={}
    for record in listing[:-1].split(b"\0"):
        m=re.fullmatch(rb"(100644|100755) blob ([0-9a-f]{40})\t([A-Za-z0-9_.+/-]+)",record)
        need(m is not None,"unsupported submodule tree member")
        mode,oid,rel=[x.decode("ascii") for x in m.groups()]
        need(all(x not in ("",".","..",".git") for x in rel.split("/")) and rel not in entries,
             "invalid submodule member path")
        entries[rel]=(mode,oid)
    need(len(entries)==pin["members"] and len(entries)<=128 and
         all(rel in entries and entries[rel][1]==oid for rel,oid in pin["required_members"].items()),
         "submodule required member inventory")
    actual=set();rows=[];total=0
    def walkerr(err):raise err
    for directory,dirs,files in os.walk(root,followlinks=False,onerror=walkerr):
        p=Path(directory)
        need(all(not (p/d).is_symlink() for d in dirs),"submodule directory link")
        for name in files:
            child=p/name;rel=child.relative_to(root).as_posix()
            if rel==".git":continue # pointer verified by prepare_submodule
            need(rel in entries and rel not in actual,"unexpected submodule working-tree member")
            mode,oid=entries[rel];identity=file_identity(child,16*1024**2)
            raw=read(child,16*1024**2) if identity["bytes"] else b""
            need(sha(raw)==identity["sha256"] and git_blob(raw)==oid,"submodule working-tree content changed")
            if os.name=="posix":
                need(bool(child.stat().st_mode&stat.S_IXUSR)==(mode=="100755"),"submodule executable mode changed")
            actual.add(rel);total+=identity["bytes"]
            need(total<=16*1024**2,"submodule payload bound")
            rows.append({"path":rel,"git_mode":mode,"git_blob":oid,**identity})
    need(actual==set(entries),"missing submodule working-tree member")
    return {"git_tree_listing_sha256":sha(listing),"member_inventory_sha256":sha(canonical(sorted(rows,key=lambda r:r["path"]))),
            "members":len(rows),"payload_bytes":total}


def prepare_submodule(root,name):
    if name not in SUBMODULE_STAGES:return None
    pin=SUBMODULE_STAGES[name]
    git_head(root,pin["parent"],pin["parent_tree"])
    modules=read(root/".gitmodules",64*1024)
    need(git_blob(modules)==pin["gitmodules_blob"] and git_at(root,"show","HEAD:.gitmodules")==modules,
         "parent submodule configuration identity")
    need(git_at(root,"config","--file",".gitmodules","--get",f"submodule.{pin['name']}.url").decode().strip()==pin["url"]
         and git_at(root,"config","--file",".gitmodules","--get",f"submodule.{pin['name']}.path").decode().strip()==pin["path"],
         "parent submodule URL/path")
    expected=f"160000 commit {pin['commit']}\t{pin['path']}\0".encode("ascii")
    need(git_at(root,"ls-tree","-z","HEAD","--",pin["path"])==expected,"parent gitlink identity")
    if name=="50-kvazaar":
        need(git_blob(KVAZAAR_AUTOGEN)==KVAZAAR_AUTOGEN_BLOB and read(root/"autogen.sh")==KVAZAAR_AUTOGEN
             and git_at(root,"show","HEAD:autogen.sh")==KVAZAAR_AUTOGEN,"pinned Kvazaar autogen identity")
    child=root/pin["path"]
    need(child.resolve()==child and child.is_relative_to(root) and
         (not child.exists() or (child.is_dir() and not any(child.iterdir()))),"unexpected child acquisition tree")
    # Explicit reviewed URL, exact parent gitlink, no recursive/mutable tag
    # acquisition; the network is available only in this acquisition stage.
    git_at(root,"-c",f"submodule.{pin['name']}.url={pin['url']}","-c",f"submodule.{pin['name']}.update=checkout",
           "-c","protocol.file.allow=never","submodule","update","--init","--depth=1","--checkout","--",pin["path"],timeout=600)
    need(child.resolve(strict=True)==child and (child/".git").is_file() and not (child/".git").is_symlink(),
         "checked out submodule root")
    gd=Path(git_at(child,"rev-parse","--absolute-git-dir").decode().strip()).resolve(strict=True)
    expected_gd=root/".git/modules"/pin["name"]
    need(gd==expected_gd and expected_gd.resolve(strict=True)==expected_gd,"submodule Git directory escaped parent")
    pointer=read(child/".git",4096).decode("utf-8").strip()
    relative_gitdir=Path(os.path.relpath(gd,child)).as_posix()
    relative_worktree=Path(os.path.relpath(child,gd)).as_posix()
    need(pointer=="gitdir: "+relative_gitdir and
         git_at(child,"config","--local","--get","core.worktree").decode().strip()==relative_worktree,
         "submodule Git metadata not relocatable with source archive")
    observation=verify_submodule_tree(child,pin)
    return {"parent_commit":pin["parent"],"parent_tree":pin["parent_tree"],"gitmodules_git_blob":pin["gitmodules_blob"],
            "path":pin["path"],"url":pin["url"],"commit":pin["commit"],"tree":pin["tree"],**observation}


def unique_json_object(pairs):
    obj={}
    for key,value in pairs:
        need(key not in obj,"duplicate JSON key")
        obj[key]=value
    return obj


def cargo_vendor_observation(root,locked):
    expected=registry_lock(locked)
    need((root/".cargo").is_dir() and not (root/".cargo").is_symlink(),"Cargo vendor config directory")
    config_raw=read(root/".cargo/config.toml",64*1024)
    config=tomllib.loads(config_raw.decode("utf-8"))
    need(config=={"source":{"crates-io":{"replace-with":"vendored-sources"},"vendored-sources":{"directory":"vendor"}}},
         "unexpected Cargo vendor transport config")
    vendor=root/"vendor";need(vendor.is_dir() and not vendor.is_symlink(),"Cargo vendor tree")
    names={f"{n}-{v}":(n,v) for n,v in expected}
    need(len(names)==len(expected) and {p.name for p in vendor.iterdir()}==set(names),"Cargo vendor package set")
    rows=[];files=0;total=0;legacy=0;commented=0
    for dirname,(name,version) in sorted(names.items()):
        directory=vendor/dirname
        need(directory.is_dir() and not directory.is_symlink(),"Cargo vendor package directory")
        # Crate identity originates in the reviewed lock and is restricted
        # to safe characters. Bound diagnostics; never echo manifest contents.
        label=dirname if len(dirname)<=128 else dirname[:96]+"..."+sha(dirname.encode())[:16]
        checksum_raw=read(directory/".cargo-checksum.json")
        try:
            checksum=json.loads(checksum_raw,object_pairs_hook=unique_json_object)
        except (ValueError,UnicodeError,RecursionError):
            raise ValueError(f"Cargo vendor manifest JSON: {label}") from None
        need(type(checksum) is dict and (
            set(checksum)=={"files","package"} or
            (set(checksum)=={"files","package","$comment"} and checksum["$comment"]==CARGO_VENDOR_COMMENT)
        ),f"Cargo vendor manifest shape: {label}")
        need(checksum["package"]==expected[(name,version)],f"Cargo vendor registry checksum: {label}")
        need(type(checksum["files"]) is dict,f"Cargo vendor file table: {label}")
        actual=set()
        def walkerr(err):raise err
        for base,dirs,members in os.walk(directory,followlinks=False,onerror=walkerr):
            base=Path(base)
            need(all(not (base/d).is_symlink() for d in dirs),"Cargo vendor directory link")
            for member in members:
                p=base/member;rel=p.relative_to(directory).as_posix()
                if rel==".cargo-checksum.json":continue
                need(rel in checksum["files"] and type(checksum["files"][rel]) is str
                     and SHA.fullmatch(checksum["files"][rel]),f"unrecorded Cargo vendor member: {label}")
                row=file_identity(p)
                need(row["sha256"]==checksum["files"][rel],f"Cargo vendor member checksum: {label}")
                actual.add(rel);total+=row["bytes"];files+=1
                need(files<=MAX_ROWS and total<=6*GIB,"Cargo vendor inventory cap")
        need(actual==set(checksum["files"]),f"missing Cargo vendor member: {label}")
        if "$comment" in checksum:commented+=1
        else:legacy+=1
        rows.append({"name":name,"version":version,"registry_sha256":expected[(name,version)],
                     "file_manifest_sha256":sha(checksum_raw),"files":len(actual)})
    return {"registry_packages":len(rows),"registry_inventory_sha256":sha(canonical(rows)),
            "vendor_config_sha256":sha(config_raw),"vendor_members":files,"vendor_payload_bytes":total,
            "legacy_manifest_count":legacy,"commented_manifest_count":commented}


def cargo_version_line(raw):
    # Serialize only the bounded standard Cargo version line: no arbitrary
    # tool output or multiline text may enter logs or the receipt.
    need(len(raw)<=128 and re.fullmatch(rb"cargo [0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?:-(?:nightly|beta|dev)(?:\.[0-9]{1,3})?)?(?: \([0-9a-f]{7,40} [0-9]{4}-[0-9]{2}-[0-9]{2}\))?\r?\n?",raw),
         "unexpected Cargo version output")
    return raw.decode("ascii").rstrip("\r\n")


def prepare_rust_stage(root,name):
    if name not in RUST_STAGES:return None
    commit,blob=RUST_STAGES[name]
    git=lambda *a:cmd(["git","-c","core.hooksPath="+os.devnull,"-C",str(root),*a],capture=True)
    need(git("rev-parse","HEAD").decode().strip()==commit,"Cargo source commit")
    upstream=git("show","HEAD:Cargo.lock")
    need(git_blob(upstream)==blob,"tracked Cargo.lock identity")
    cargo_version=None
    if name=="50-rav1e":
        need(read(root/"Cargo.lock")==upstream and not (root/"vendor").exists() and not (root/".cargo").exists(),
             "unexpected rav1e acquisition tree")
        locked=rav1e_lock_candidate(upstream)
        need(sha(locked)==RAV1E_EFFECTIVE_LOCK_SHA,"reviewed rav1e candidate lock identity")
        (root/"Cargo.lock").write_bytes(locked)
        (root/".cargo").mkdir()
        with tempfile.TemporaryDirectory(prefix="rillframe-cargo-acquire-") as home:
            env={**clean_env(os.environ),"CARGO_HOME":home,"RUSTUP_HOME":"/opt/rustup"}
            cargo_version=cargo_version_line(cmd(["cargo","--version"],cwd=root,env=env,capture=True))
            print(f"50-rav1e acquisition: {cargo_version}",flush=True)
            config=cmd(["cargo","vendor","--locked","--versioned-dirs"],cwd=root,env=env,capture=True,timeout=1800)
        (root/".cargo/config.toml").write_bytes(config)
    else:
        # The pinned librsvg download recipe already vendors its Rust tree.
        locked=upstream
    need(read(root/"Cargo.lock")==locked,"Cargo vendor changed reviewed lock")
    vendor=cargo_vendor_observation(root,locked)
    print(f"{name} Cargo vendor manifests verified: legacy={vendor['legacy_manifest_count']} "
          f"commented={vendor['commented_manifest_count']}",flush=True)
    return {"tracked_lock_git_blob":blob,"tracked_lock_sha256":sha(upstream),"effective_lock_sha256":sha(locked),
            "source_commit":commit,"cc_candidate_pin":CC_VERSION if name=="50-rav1e" else None,
            "acquisition_cargo_version":cargo_version,"vendor":vendor,"complete_source_verified":False}


def acquisition_script(raw, *, track_public_sources=False):
    need(git_blob(raw)==PINS["download.sh"],"upstream download recipe bytes")
    s=raw.decode("utf-8")
    s=replace_once(s,'\tSTAGENAME="$(basename "$STAGE" | sed \'s/.sh$//\')"',
      '\tSTAGENAME="$(basename "$STAGE" | sed \'s/.sh$//\')"\n\tgrep -Fxq "$STAGENAME" "$RILLFRAME_STAGE_NAMES" || continue')
    s=replace_once(s,'\t\teval "set -e; \\$STG"', '\t\teval "set -e; \\$STG"\n\t\tpython3 -B /rillframe-fresh.py observe-download "\\$WORKDIR" "\\$DLNAME" "\\$DLHASH"')
    s=replace_once(s,'"${REGISTRY}/${REPO}/base:latest${DOCKER_TAG_SUFFIX:-}"','-v "${RILLFRAME_OBSERVER}":/rillframe-fresh.py:ro "'+ACQUISITION_BASE+'"')
    for old in (':/stages ',':/scripts.d ',':/dl_functions.sh '):
        s=replace_once(s,old,old[:-1]+':ro ')
    if track_public_sources:
        s=replace_once(s,"/rillframe-fresh.py observe-download ","/rillframe-fresh.py observe-public-download ")
        s=replace_once(s,'\t\teval "set -e; \\$STG"',
            '\t\tSTG="\\$(python3 -B /special_source_policy.py instrument "\\$DLNAME" "\\$DLHASH" "\\$STG")"\n\t\teval "set -e; \\$STG"')
        s=replace_once(s,'-v "${RILLFRAME_OBSERVER}":/rillframe-fresh.py:ro ',
            '-v "${RILLFRAME_OBSERVER}":/rillframe-fresh.py:ro -v "${RILLFRAME_PUBLIC_SOURCE_OBSERVER}":/public_source_policy.py:ro -v "${RILLFRAME_PUBLIC_SOURCE_PINS}":/public-source-origin-pins.json:ro -v "${RILLFRAME_SPECIAL_SOURCE_OBSERVER}":/special_source_policy.py:ro -v "${RILLFRAME_GLIB_WRAP_OBSERVER}":/glib_wrap_policy.py:ro -v "${RILLFRAME_OPUS_MODEL_OBSERVER}":/opus_model_policy.py:ro -v "${RILLFRAME_LAME_SOURCE_OBSERVER}":/lame_svn_policy.py:ro -v "${RILLFRAME_LAME_SOURCE_PINS}":/lame-svn-source-pins.json:ro ')
    return s


def source_observation(root,name,dh, *, public_policy=False):
    need(re.fullmatch(r"[A-Za-z0-9_.+-]+",name) and SHA.fullmatch(dh),"source stage identity")
    root=root.resolve(strict=True);repos=[];visited=0
    rust=prepare_rust_stage(root,name)
    submodule=prepare_submodule(root,name)
    def walkerr(err):raise err
    for directory,dirs,files in os.walk(root,followlinks=False,onerror=walkerr):
        visited+=len(dirs)+len(files);need(visited<=MAX_ROWS,"source acquisition metadata bound")
        p=Path(directory)
        if ".git" in dirs or ".git" in files:
            dot=p/".git";need(not dot.is_symlink(),"source git alias")
            git=lambda *a:cmd(["git","-c","core.hooksPath="+os.devnull,"-C",str(p),*a],capture=True)
            gd=Path(git("rev-parse","--absolute-git-dir").decode().strip()).resolve(strict=True)
            need(gd.is_relative_to(root),"source Git directory escaped acquisition root")
            head=git("rev-parse","HEAD").decode().strip();tree=git("rev-parse","HEAD^{tree}").decode().strip()
            body=git("cat-file","commit",head);listing=git("ls-tree","-r","-z","--full-tree",head)
            need(HEX.fullmatch(head) and HEX.fullmatch(tree) and hashlib.sha1(b"commit "+str(len(body)).encode()+b"\0"+body).hexdigest()==head
                 and body.startswith(b"tree "+tree.encode()+b"\n"),"source Git identity")
            repos.append({"relative_repository":p.relative_to(root).as_posix(),"commit":head,"tree":tree,
                          "raw_commit_sha256":sha(body),"git_tree_listing_sha256":sha(listing),
                          "gitlink_count":sum(x.startswith(b"160000 commit ") for x in listing.split(b"\0"))})
            need(len(repos)<=128,"source Git repository count")
        dirs[:]=sorted(x for x in dirs if x!=".git" and not (p/x).is_symlink())
    write(Path("/dldir")/f"rillframe-meta-{name}_{dh}.json",
          {"stage":name,"download_command_sha256":dh,"git_repositories":repos,
           "observed_git_commit_tree_metadata_only":True,"complete_source_verified":False,
           "cargo_vendor":rust,"pinned_submodule":submodule})
    if public_policy:
        import public_source_policy as policy
        pins=policy.public_pins(Path("/public-source-origin-pins.json"))
        import special_source_policy as special
        if name in special.SPECIAL:
            selected=special.final_witness(root,name,dh,repos,pins,
                special.read_snapshot(Path("/dldir")/special.snapshot_name(name,dh)),archive_cwd=Path.cwd())
        elif name=="10-glib":
            import glib_wrap_policy as wrap
            selected=wrap.combine(policy.recursive_witness(root,name,dh,repos,pins["recursive_git"][name],rust=rust),
                wrap.verify(root,pins["explicit_origin_candidates"][name]))
        elif name=="50-libmp3lame":
            import lame_svn_policy as lame
            need(rust is None,"unexpected LAME Rust vendor")
            _,pre=lame.read_json(Path("/dldir")/lame.snapshot_name(dh),256*1024)
            selected=lame.witness(root,name,dh,repos,pins,pre,lame.pristine_manifest(),archive_cwd=Path.cwd())
        elif name=="50-libopus":
            import opus_model_policy as opus
            selected=opus.witness(root,name,dh,repos,pins,rust=rust)
        else:
            selected=policy.witness(root,name,dh,repos,pins,rust=rust)
        write(Path("/dldir")/f"rillframe-public-source-{name}_{dh}.json",selected)


def validate_submodule_witness(name,metadata):
    child=metadata.get("pinned_submodule")
    if name not in SUBMODULE_STAGES:
        need(child is None,"unrecognized submodule observation");return
    pin=SUBMODULE_STAGES[name]
    expected={"parent_commit":pin["parent"],"parent_tree":pin["parent_tree"],"gitmodules_git_blob":pin["gitmodules_blob"],
              "path":pin["path"],"url":pin["url"],"commit":pin["commit"],"tree":pin["tree"],"members":pin["members"]}
    need(type(child) is dict and all(child.get(k)==v for k,v in expected.items()) and
         set(child)==set(expected)|{"git_tree_listing_sha256","member_inventory_sha256","payload_bytes"} and
         all(type(child.get(k)) is str and SHA.fullmatch(child[k]) for k in ("git_tree_listing_sha256","member_inventory_sha256")) and
         type(child.get("payload_bytes")) is int and 0<child["payload_bytes"]<=16*1024**2,"pinned submodule acquisition witness")
    repos=metadata.get("git_repositories",[])
    parents=[r for r in repos if r.get("relative_repository")=="."]
    children=[r for r in repos if r.get("relative_repository")==pin["path"]]
    need(len(parents)==1 and parents[0]["commit"]==pin["parent"] and parents[0]["tree"]==pin["parent_tree"]
         and len(children)==1 and children[0]["commit"]==pin["commit"] and children[0]["tree"]==pin["tree"]
         and children[0]["git_tree_listing_sha256"]==child["git_tree_listing_sha256"]
         and children[0]["gitlink_count"]==0,"submodule receipt not bound to observed source repositories")


def prefix_inventory(root,out,allow_empty=False):
    if allow_empty and not root.exists() and not root.is_symlink():
        write(out,{"schema":"fresh-whole-prefix-inventory-v1","files":{},"payload_bytes":0});return
    need(root.resolve(strict=True)==root and root.is_dir() and not root.is_symlink(),"prefix root")
    records={};total=0
    def walkerr(err):raise err
    for directory,dirs,files in os.walk(root,followlinks=False,onerror=walkerr):
        p=Path(directory)
        for name in sorted(dirs+files):
            child=p/name;relative=child.relative_to(root).as_posix()
            need(relative not in records and len(records)<MAX_ROWS,"prefix path/count")
            a=child.lstat()
            if stat.S_ISLNK(a.st_mode):
                dest=child.resolve(strict=True)
                need(dest.is_relative_to(root) or dest.is_relative_to(Path("/opt/ct-ng")),"prefix outside link")
                records[relative]={"kind":"symlink","target":os.readlink(child),"resolved_domain":"prefix" if dest.is_relative_to(root) else "base_toolchain"}
                if name in dirs:dirs.remove(name)
            elif stat.S_ISDIR(a.st_mode):records[relative]={"kind":"directory"}
            elif stat.S_ISREG(a.st_mode):
                row=file_identity(child);total+=row["bytes"];need(total<=8*GIB,"prefix byte cap")
                records[relative]={"kind":"file","mode":stat.S_IMODE(a.st_mode),**row}
            else:raise ValueError("special prefix entry")
    need(records or allow_empty,"empty fresh prefix")
    write(out,{"schema":"fresh-whole-prefix-inventory-v1","files":records,"payload_bytes":total})


def bind_prefix(before,after,materials,base=None):
    need(materials["post_test_resolved_input_bytes_match_link_observation"] is True and materials["release_authorized"] is False,"unverified material observation")
    matched=changed=inherited=0
    base_files=(base or {"files":{}})["files"]
    for row in materials["materials"]:
        if row["domain"]!="opaque_ffbuild_prefix":continue
        path=PurePosixPath(row["path"])
        need(path.is_absolute() and path.is_relative_to("/opt/ffbuild") and ".." not in path.parts,"prefix material escaped")
        relative=path.relative_to("/opt/ffbuild").as_posix()
        post=after["files"].get(relative)
        need(post and post["kind"]=="file" and (post["bytes"],post["sha256"])==(row["bytes"],row["sha256"]),"unbound actual prefix input")
        prior=before["files"].get(relative)
        if prior and prior.get("kind")=="file" and (prior["bytes"],prior["sha256"])==(row["bytes"],row["sha256"]):
            inherited_row=base_files.get(relative)
            if inherited_row and inherited_row.get("kind")=="file" and (inherited_row["bytes"],inherited_row["sha256"])==(row["bytes"],row["sha256"]):inherited+=1
            else:matched+=1
        else:changed+=1
    need(matched>0,"no actual fresh prefix consumption observed")
    return {"fresh_prefix_matching_materials":matched,"base_inherited_matching_materials":inherited,"runtime_added_or_changed_materials":changed,
            "complete_source_verified":False,"actual_link_closure_verified":False}


def hosted(e):
    need(os.name=="posix" and e.get("GITHUB_ACTIONS")=="true" and e.get("GITHUB_REPOSITORY")==REPO
         and e.get("GITHUB_WORKFLOW_REF")==WORKFLOW and e.get("GITHUB_REF")=="refs/heads/main"
         and e.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and e.get("GITHUB_RUN_ATTEMPT")=="1"
         and e.get("RILLFRAME_FRESH_WHOLE_PREFIX")=="true" and HEX.fullmatch(e.get("GITHUB_SHA",""))
         and VERSION.fullmatch(e.get("RILLFRAME_CANDIDATE_VERSION","")) and re.fullmatch(r"[1-9][0-9]{0,17}",e.get("GITHUB_RUN_ID","")),
         "fresh whole candidate only")
    return Path(e["GITHUB_WORKSPACE"]).resolve(strict=True),Path(e["RUNNER_TEMP"]).resolve(strict=True)


def run(*, local_handoff_review=None, direct_offline_runtime=False, observe_stages=False, stage_consumer=False):
    # The default CLI/workflow calls run() without a hook. The explicit
    # reviewed offline CLI mode installs one fixed local scratch callback;
    # no workflow input can select arbitrary commands, hooks or publish paths.
    need(local_handoff_review is None or callable(local_handoff_review),"invalid local review hook")
    # Direct local retention is reachable through an explicit Python hook
    # or the fixed, opt-in CLI mode, never a free-form environment selector.
    need(type(direct_offline_runtime) is bool,"direct runtime option must be explicit Boolean")
    need(type(observe_stages) is bool and (not observe_stages or (direct_offline_runtime and local_handoff_review is not None)),
         "observed whole-stage graph requires direct offline local review")
    need(type(stage_consumer) is bool and (not stage_consumer or (observe_stages and direct_offline_runtime and local_handoff_review is not None)),
         "consumer package staging requires observed direct runtime")
    e=os.environ;work,temp=hosted(e);clean=clean_env(e)
    need(shutil.which("docker") and shutil.which("git"),"hosted producer tooling")
    need(shutil.disk_usage(temp).free>=30*GIB,"whole-prefix scratch capacity insufficient")
    here=work/"windows/fresh_whole_prefix.py"
    need(cmd(["git","-C",str(work),"rev-parse","HEAD"],capture=True).decode().strip()==e["GITHUB_SHA"],"producer checkout identity")
    with tempfile.TemporaryDirectory(prefix="rillframe-whole-prefix-",dir=temp) as scratch:
        top=Path(scratch);up=top/"ffbuild";up.mkdir()
        def git(*args):return cmd(["git","-C",str(up),*args],capture=True,timeout=180)
        git("init","-q");git("fetch","--depth=1",UPSTREAM,COMMIT);git("checkout","--detach","FETCH_HEAD")
        need(git("rev-parse","HEAD").decode().strip()==COMMIT,"upstream recipe identity")
        tree=git("rev-parse","HEAD^{tree}").decode().strip();need(HEX.fullmatch(tree),"upstream tree")
        for path,oid in PINS.items():need(git_blob(read(up/path))==oid,"upstream recipe bytes changed")
        gen_env={**clean,"GITHUB_REPOSITORY":"ffmpeg-builds/ffmpeg-builds"}
        cmd(["bash","generate.sh","win64","lgpl"],cwd=up,env=gen_env,timeout=120)
        original=read(up/"Dockerfile",2*1024**2).decode("utf-8")
        generated,caches,recipes=graph(original)
        need(RAV1E_RECIPE in recipes and LIBRSVG_RECIPE in recipes
             and {KVAZAAR_RECIPE,DAV1D_RECIPE,LCMS2_RECIPE}<=set(recipes)
             and (set(RUST_STAGES)|set(SUBMODULE_STAGES))<=set(n for n,_ in caches),"expected pinned Rust and subproject stages")
        recipe_records={}
        for path in recipes:
            body=read(up/path);need(git("show","HEAD:"+path)==body,"stage recipe differs from pinned tree")
            recipe_records[path]={"git_blob":git_blob(body),"sha256":sha(body)}
        # The Dockerfile cache paths are keyed by the *original* acquisition
        # recipe; both active recipes and original identities are explicit.
        for path,oid in ((RAV1E_RECIPE,RAV1E_RECIPE_BLOB),(LIBRSVG_RECIPE,LIBRSVG_RECIPE_BLOB)):
            if path not in recipes:continue
            raw=read(up/path);need(git_blob(raw)==oid,"Rust stage upstream recipe identity")
            if path==RAV1E_RECIPE:
                effective=rust_recipe(raw)
                need(sha(effective)==RAV1E_EFFECTIVE_RECIPE_SHA,"reviewed rav1e candidate recipe identity")
                (up/path).write_bytes(effective)
                recipe_records[path]["effective_sha256"]=sha(effective)
        for path in (KVAZAAR_RECIPE,DAV1D_RECIPE):
            effective=offline_subproject_recipe(path,read(up/path))
            need(sha(effective)==OFFLINE_RECIPE_SHAS[path],"reviewed offline subproject recipe identity")
            (up/path).write_bytes(effective)
            recipe_records[path]["effective_sha256"]=sha(effective)
        effective=lcms2_lgpl_recipe(read(up/LCMS2_RECIPE))
        need(sha(effective)==LCMS2_LGPL_RECIPE_SHA,"reviewed LGPL lcms2 recipe identity")
        (up/LCMS2_RECIPE).write_bytes(effective)
        recipe_records[LCMS2_RECIPE]["effective_sha256"]=sha(effective)
        if stage_consumer:
            import opus_default_off as opus_profile
            import opus_model_policy as opus
            effective=opus_profile.effective_recipe(read(up/opus.RECIPE))
            need(sha(effective)==opus_profile.EFFECTIVE_RECIPE_SHA,"reviewed default-off Opus recipe identity")
            (up/opus.RECIPE).write_bytes(effective)
            recipe_records[opus.RECIPE]["effective_sha256"]=sha(effective)
            import relink_smoke as relink
            effective=relink.gme_recipe(read(up/relink.GME_RECIPE))
            need(sha(effective)==relink.GME_EFFECTIVE_RECIPE_SHA,"reviewed LGPL GME default recipe identity")
            (up/relink.GME_RECIPE).write_bytes(effective)
            recipe_records[relink.GME_RECIPE]["effective_sha256"]=sha(effective)
        (up/"Dockerfile").write_bytes(generated.encode())
        names=top/"selected-stages.txt";names.write_text("".join(n+"\n" for n,_ in caches),encoding="ascii")
        acquisition=acquisition_script(read(up/"download.sh"),track_public_sources=stage_consumer);(up/"download.sh").write_bytes(acquisition.encode())
        for base,config in ((ACQUISITION_BASE,ACQUISITION_CONFIG),(BASE,BASE_CONFIG)):
            cmd(["docker","pull","--platform","linux/amd64",base],timeout=1800)
            need(cmd(["docker","image","inspect","--format","{{.Id}}",base],capture=True).decode().strip()==config,"pinned base config ID")
        base_evidence=top/"base-prefix-evidence";base_evidence.mkdir()
        cmd(["docker","run","--rm","--network","none","--mount",f"type=bind,src={here},dst=/observer.py,readonly",
             "--mount",f"type=bind,src={base_evidence},dst=/evidence",BASE,"python3","-B","/observer.py",
             "observe-base-prefix","/opt/ffbuild","/evidence/base-prefix.json"],timeout=180)
        base_raw=read(base_evidence/"base-prefix.json");base_inventory=json.loads(base_raw)
        acq_env={**gen_env,"RILLFRAME_STAGE_NAMES":str(names),"RILLFRAME_OBSERVER":str(here)}
        if stage_consumer:
            for public_file in ("windows/public_source_policy.py","windows/public-source-origin-pins.json","windows/special_source_policy.py","windows/glib_wrap_policy.py","windows/opus_model_policy.py","windows/opus_default_off.py","windows/lame_svn_policy.py","windows/lame-svn-source-pins.json"):
                need(read(work/public_file)==cmd(["git","-C",str(work),"show","HEAD:"+public_file],capture=True),"public source policy checkout drift")
            import public_source_policy as policy
            origin_pins=policy.public_pins(work/"windows/public-source-origin-pins.json")
            need(set(origin_pins["ordinary_git"])|set(origin_pins["unresolved_stages"])=={name for name,_ in caches},"public source stage policy coverage")
            cache_names=dict(caches)
            for name,pin in {**origin_pins["ordinary_git"],**origin_pins["recursive_git"],**origin_pins["custom_git"]}.items():
                need(cache_names[name]==pin["download_command_sha256"] and recipe_records[pin["recipe"]]["git_blob"]==pin["recipe_git_blob"],"public ordinary/recursive/custom recipe source pin drift")
            import opus_model_policy as opus
            need(cache_names[opus.STAGE]==opus.DOWNLOAD_SHA and recipe_records[opus.RECIPE]["git_blob"]==opus.RECIPE_BLOB
                 and recipe_records[opus.RECIPE].get("effective_sha256")==opus_profile.EFFECTIVE_RECIPE_SHA,"Opus pinned regeneration/default-off recipe drift")
            import lame_svn_policy as lame
            need(cache_names[lame.STAGE]==lame.DOWNLOAD_SHA and recipe_records[lame.RECIPE]["git_blob"]==lame.RECIPE_BLOB
                 and "effective_sha256" not in recipe_records[lame.RECIPE],"LAME pinned SVN regeneration recipe drift")
            lame.pristine_manifest(work/"windows/lame-svn-source-pins.json")
            acq_env.update(RILLFRAME_PUBLIC_SOURCE_OBSERVER=str(work/"windows/public_source_policy.py"),
                           RILLFRAME_PUBLIC_SOURCE_PINS=str(work/"windows/public-source-origin-pins.json"),
                           RILLFRAME_SPECIAL_SOURCE_OBSERVER=str(work/"windows/special_source_policy.py"),
                           RILLFRAME_GLIB_WRAP_OBSERVER=str(work/"windows/glib_wrap_policy.py"),
                           RILLFRAME_OPUS_MODEL_OBSERVER=str(work/"windows/opus_model_policy.py"),
                           RILLFRAME_LAME_SOURCE_OBSERVER=str(work/"windows/lame_svn_policy.py"),
                           RILLFRAME_LAME_SOURCE_PINS=str(work/"windows/lame-svn-source-pins.json"))
        cmd(["bash","download.sh"],cwd=up,env=acq_env,timeout=7200)
        cache_root=up/".cache/downloads";sources=[];total=0;public_witnesses={}
        for name,dh in caches:
            archive=cache_root/f"{name}_{dh}.tar.xz";row=file_identity(archive);total+=row["bytes"]
            need(total<=6*GIB,"source cache aggregate cap")
            m=json.loads(read(cache_root/f"rillframe-meta-{name}_{dh}.json"))
            need(m["stage"]==name and m["download_command_sha256"]==dh and m["complete_source_verified"] is False,"source acquisition witness")
            if name in RUST_STAGES:
                rust=m.get("cargo_vendor")
                need(type(rust) is dict and rust.get("source_commit")==RUST_STAGES[name][0]
                     and rust.get("tracked_lock_git_blob")==RUST_STAGES[name][1]
                     and rust.get("complete_source_verified") is False,"Rust acquisition witness")
            else:need(m.get("cargo_vendor") is None,"unrecognized Rust source observation")
            validate_submodule_witness(name,m)
            sources.append({**m,"cache_archive":archive.name,**row})
            if stage_consumer:
                witness_path=cache_root/f"rillframe-public-source-{name}_{dh}.json"
                witness_raw=read(witness_path);witness=json.loads(witness_raw,object_pairs_hook=unique_json_object)
                need(witness_raw==canonical(witness) and witness.get("stage")==name and witness.get("download_command_sha256")==dh
                     and witness.get("source_rights_reviewed") is False and witness.get("complete_corresponding_source_verified") is False,"public source witness identity")
                public_witnesses[archive.name]={"path":witness_path.name,"sha256":sha(witness_raw),"bytes":len(witness_raw)}
                # GLib has an exact generated acquisition metadata seam; if
                # a different member remains, fail before graph/runtime.
                if name=="10-glib":
                    import source_archive_member_manifest as acquisition_manifest
                    import public_source_policy as acquisition_policy
                    observed=acquisition_manifest.checked_manifest(archive,row["sha256"])
                    unknown=acquisition_policy.unknown_acquisition_rows(observed["members"],witness)
                    if unknown:
                        print("RF_UNKNOWN_ACQUISITION_PREFLIGHT 10-glib "+canonical(acquisition_policy.unknown_acquisition_diagnostic(unknown)).decode("ascii").strip(),flush=True)
                    need(not unknown,"GLib unknown source acquisition member; candidate blocked before graph")
                import public_source_notices as notice_policy
                # These exact vendor/embedded-root source witnesses have no
                # post-build omission transformations affecting notices.
                # Validate the same bounded selected notice policy early.
                if name in notice_policy.VENDOR_NOTICE_PROFILES or name in notice_policy.EMBEDDED_NOTICE_PROFILES:
                    if name in notice_policy.VENDOR_NOTICE_PROFILES:
                        need(witness.get("locked_vendor_members_verified") is True,"missing verified vendor notice witness")
                    notices,_=notice_policy.selected_notices(witness)
                    print(f"RF_PUBLIC_NOTICE_PREFLIGHT {name} count={len(notices)} "
                          f"bytes={sum(notice_policy.notice_size(r) for r in notices.values())}",flush=True)
        need(shutil.disk_usage(temp).free>=15*GIB,"insufficient scratch after source acquisition")
        observer_context=None;observer_plan=None;observer_collection=None;observer_receipts=None;observer_summary=None
        observer_bundle=None;graph_filename="Dockerfile"
        if observe_stages:
            from whole_stage_observer import prepare_context,verify_context
            run_identity={"recipe_revision":e["GITHUB_SHA"],"run_id":int(e["GITHUB_RUN_ID"]),"run_attempt":1,"candidate_version":e["RILLFRAME_CANDIDATE_VERSION"]}
            instrumented,observer_plan,observer_context=prepare_context(up,work,original,generated,recipe_records,sources,run_identity)
            graph_filename="Dockerfile.rillframe-observed"
            with (up/graph_filename).open("xb") as stream:stream.write(instrumented.encode("utf-8"))
            need(file_identity(up/graph_filename,4*1024**2)["sha256"]==observer_context["instrumented_graph_sha256"],"instrumented graph identity")
            verify_context(up,observer_context)
        iid=top/"image-id"
        from whole_export_monitor import monitor
        monitor(temp,lambda:cmd(["docker","buildx","build","--builder","default","--platform","linux/amd64","--no-cache","--network","none","--load",
             "--progress","plain","--iidfile",str(iid),"-f",graph_filename,"."],cwd=up,timeout=12600))
        for row in sources:
            actual=file_identity(cache_root/row["cache_archive"])
            need(actual["bytes"]==row["bytes"] and actual["sha256"]==row["sha256"],"fresh download archive changed during graph build")
        image=read(iid,80).decode().strip();need(IMAGE.fullmatch(image),"fresh local image ID")
        need(cmd(["docker","image","inspect","--format","{{.Id}}",image],capture=True).decode().strip()==image,"fresh image identity")
        need(shutil.disk_usage(temp).free>=5*GIB,"insufficient scratch before final runtime")
        if observe_stages:
            from whole_stage_observer import collect_image,verify_context
            verify_context(up,observer_context)
            need(file_identity(up/graph_filename,4*1024**2)["sha256"]==observer_context["instrumented_graph_sha256"],"instrumented graph changed during build")
            observer_bundle=top/"observer-evidence";observer_bundle.mkdir()
            observer_receipts,observer_collection=collect_image(up,image,observer_plan,observer_context,observer_bundle/"receipts")
        runtime_work=work;direct_runtime_receipt=None
        handoff_root=top/"local-handoff"
        if direct_offline_runtime:
            from whole_direct_runtime import run as run_direct
            runtime_work,direct_runtime_receipt=run_direct(work,temp,top,image,handoff_root=handoff_root if local_handoff_review is not None else None,consumer_relink=stage_consumer)
        else:
            renv={k:e[k] for k in ("GITHUB_ACTIONS","GITHUB_REPOSITORY","GITHUB_REF","GITHUB_EVENT_NAME","GITHUB_RUN_ID",
                                   "GITHUB_RUN_ATTEMPT","GITHUB_SHA","RILLFRAME_CANDIDATE_VERSION","GITHUB_WORKFLOW_REF")}
            renv.update(RILLFRAME_FRESH_PREFIX_IMAGE_ID=image,WINEPREFIX="/tmp/wine")
            flags=[part for k,v in renv.items() for part in ("-e",f"{k}={v}")]
            script="python3 -B windows/fresh_whole_prefix.py observe-prefix /opt/ffbuild prefix-before.json && bash build.sh && python3 -B windows/fresh_whole_prefix.py observe-prefix /opt/ffbuild prefix-after.json"
            mounts=["--mount",f"type=bind,src={work},dst=/workspace/producer"]
            expected_mounts={"/workspace/producer":str(work)}
            if local_handoff_review is not None:
                # No bytes leave this job or private runner-owned scratch here.
                need(shutil.disk_usage(temp).free>=25*GIB,"insufficient local handoff scratch capacity")
                handoff_root.mkdir()
                mounts.extend(["--mount",f"type=bind,src={handoff_root},dst=/handoff-stage"])
                expected_mounts["/handoff-stage"]=str(handoff_root)
                script+=" && python3 -B windows/whole_candidate_handoff.py stage-runtime"
            container=cmd(["docker","create","--name",f"rillframe-fresh-prefix-{e['GITHUB_RUN_ID']}",*mounts,
                           "-w","/workspace/producer",*flags,image,"bash","-c",script],capture=True).decode().strip()
            need(re.fullmatch(r"[0-9a-f]{64}",container),"owned final container ID")
            try:
                info=json.loads(cmd(["docker","inspect",container],capture=True))[0]
                need(info["Image"]==image and len(info["Mounts"])==len(expected_mounts)
                     and {m["Destination"]:m["Source"] for m in info["Mounts"]}==expected_mounts,
                     "actual runtime image or mount mismatch")
                cmd(["docker","start","-a",container],timeout=9000)
                state=json.loads(cmd(["docker","inspect",container],capture=True))[0]["State"]
                need(not state["Running"] and state["ExitCode"]==0,"whole runtime build failed")
            finally:cmd(["docker","rm","-f",container])
        before_raw=read(runtime_work/"prefix-before.json");after_raw=read(runtime_work/"prefix-after.json")
        before=json.loads(before_raw);after=json.loads(after_raw)
        require_lcms2_core_only(before);require_lcms2_core_only(after)
        opus_proof=None;gme_profile=None
        if stage_consumer:
            # Inspect the exact final immutable image, no host mount or network.
            run_image=["docker","run","--rm","--network","none",image]
            marker=cmd([*run_image,"cat","/opt/ffbuild/"+opus_profile.MARKER],capture=True)
            members=cmd([*run_image,"bash","-ce",'"${AR:-${FFBUILD_CROSS_PREFIX}ar}" t /opt/ffbuild/lib/libopus.a'],capture=True)
            archive_sha=cmd([*run_image,"sha256sum","/opt/ffbuild/"+opus_profile.ARCHIVE],capture=True).decode("ascii").split()[0]
            checked=opus_profile.verify(marker,members,archive_sha,before,after)
            opus_proof={"marker":marker.decode("ascii"),"archive_members":members.decode("ascii"),"verified":checked}
            gme_members=cmd([*run_image,"bash","-ce",'"${AR:-${FFBUILD_CROSS_PREFIX}ar}" t /opt/ffbuild/lib/libgme.a'],capture=True)
            gme_profile={"archive_members":gme_members.decode("ascii"),"verified":relink.gme_proof(gme_members,before,after)}


        out=runtime_work/"out";link=runtime_work/"review-evidence"
        candidate=json.loads(read(out/"build/fresh-candidate.json"))
        material_raw=read(out/"build/link-material-preservation.json");material=json.loads(material_raw)
        require_no_lcms2_plugin_link(material)
        toolchain_probe=None
        if stage_consumer:
            import toolchain_notices as tc
            for name in ("windows/toolchain_notices.py",*["windows/"+tc.ROOT+n for n in tc.PINS]):
                need(read(work/name)==cmd(["git","-C",str(work),"show","HEAD:"+name],capture=True),"toolchain notice checkout drift")
            linked=tc.linked_rows(material)
            raw=cmd(["docker","run","--rm","--network","none",image,"bash","-ce",tc.SCRIPT,"toolchain-probe",
                     *[row["path"] for row in linked]],capture=True,timeout=180)
            checked=tc.verify_probe(raw,material)
            toolchain_probe={"probe":raw.decode("ascii"),"verified":checked}

        binary=file_identity(out/"runtime/libmpv-2.dll")
        need(candidate["runtime_binary_sha256"]==binary["sha256"]==material["runtime_binary_sha256"]
             and candidate["recipe_revision"]==e["GITHUB_SHA"] and candidate["run_id"]==int(e["GITHUB_RUN_ID"])
             and candidate["run_attempt"]==1 and candidate["release_authorized"] is False
             and candidate["producer_link_intake_sha256"]==file_identity(link/"producer-link-intake.json")["sha256"]
             ==material["producer_link_intake_sha256"],"actual runtime candidate binding")
        consumption=bind_prefix(before,after,material,base_inventory)
        if observe_stages:
            from whole_stage_observer import review_observation
            observer_summary,resolution=review_observation(observer_plan,observer_receipts,observer_context,observer_collection,image,binary["sha256"],material_raw,base_raw,before_raw,after_raw)
            for name,value in (("context.json",observer_context),("stage-plan.json",observer_plan),("collection.json",observer_collection),
                               ("resolution.json",resolution),("summary.json",observer_summary)):
                write(observer_bundle/name,value)
        # The existing producer has already verified its complete SHA256SUMS
        # set. Bind that exact manifest and the candidate JSON without another
        # large scan on the default metadata-only lane.
        producer_checksums_sha=file_identity(out/"SHA256SUMS")["sha256"]
        candidate_manifest_sha=file_identity(out/"build/fresh-candidate.json")["sha256"]
        local_stage=None;local_review=None;consumer_package=None
        if local_handoff_review is not None:
            from whole_candidate_handoff import graph_stage,review_direct_stage
            original_recipe_archive=top/"original-upstream-recipe.tar"
            git("archive","--format=tar","--prefix=ffbuild-recipe/","--output="+str(original_recipe_archive),COMMIT)
            producer_recipe_archive=top/"original-producer-recipe.tar"
            producer_tree=cmd(["git","-C",str(work),"rev-parse",e["GITHUB_SHA"]+"^{tree}"],capture=True).decode().strip()
            need(HEX.fullmatch(producer_tree),"producer recipe tree identity")
            cmd(["git","-C",str(work),"archive","--format=tar","--prefix=producer-recipe/",
                "--output="+str(producer_recipe_archive),e["GITHUB_SHA"]],timeout=180)
            local_stage=graph_stage(handoff_root,up,sources,recipe_records,base_evidence/"base-prefix.json",
                runtime_work,original,sha(generated.encode()),sha(acquisition.encode()),
                {"base-prefix.json":sha(base_raw),"prefix-before.json":sha(before_raw),"prefix-after.json":sha(after_raw)},
                e,image,{"runtime_binary_sha256":binary["sha256"],"producer_output_checksums_sha256":producer_checksums_sha,
                    "candidate_manifest_sha256":candidate_manifest_sha,
                    "link_material_receipt_sha256":sha(material_raw),
                    "producer_link_intake_sha256":candidate["producer_link_intake_sha256"]},
                {"direct_build":Path("/work/producer/work/mpv/build" if direct_offline_runtime else "/workspace/producer/work/mpv/build"),
                    "opaque_ffbuild_prefix":Path("/opt/ffbuild"),"cross_toolchain":Path("/opt/ct-ng")},
                original_recipe_archive,tree,producer_recipe_archive,producer_tree,direct_runtime_receipt=direct_runtime_receipt,
                stage_observation=(observer_bundle,observer_summary) if observe_stages else None,
                public_source_witnesses=public_witnesses if stage_consumer else None,opus_profile_proof=opus_proof,toolchain_probe=toolchain_probe,gme_profile=gme_profile,sdk_export_root=top/"relink-sdk-export" if stage_consumer else None)
            # The hook receives the local byte tree before scratch cleanup.
            # Only the fixed reviewed callback can contribute uploaded metadata.
            # This module does not transfer underlying staged bytes.
            frozen_stage=canonical(local_stage)
            review_result=local_handoff_review(handoff_root,json.loads(frozen_stage))
            if local_handoff_review is review_direct_stage:
                need(type(review_result) is dict and review_result.get("status")=="OBSERVED_LOCAL_MEMBER_INVENTORIES_REVERIFIED",
                     "fixed local inventory review did not complete")
                local_review=review_result
                if observe_stages:
                    need(local_review.get("stage_observation_summary_sha256")==sha(canonical(observer_summary)),
                         "fixed local observer summary was not reverified")
                    source_notice=local_review.get("source_notice_index_review",{})
                    need(source_notice.get("status")=="LOCAL_SOURCE_NOTICE_LOCATORS_INDEXED_NOT_CORRESPONDENCE"
                         and source_notice.get("stage_observation_summary_sha256")==sha(canonical(observer_summary))
                         and source_notice.get("bytes_uploaded") is False
                         and source_notice.get("release_authorized") is False,"fixed local source notice index did not complete")
            need(read(handoff_root/"local-handoff.json")==frozen_stage,
                 "local handoff receipt changed during review")
        if stage_consumer:
            from consumer_package import stage_consumer_candidate
            need(local_review is not None and shutil.disk_usage(temp).free>=12*GIB,"consumer package staging requires local review and scratch")
            # Fixed caller-owned destination, no upload/publication. Preserve
            # generated ordinary package bytes for a later reviewed CI step.
            package_output=temp/f"rillframe-windows-consumer-{e['RILLFRAME_CANDIDATE_VERSION']}-{e['GITHUB_SHA']}"
            consumer_package=stage_consumer_candidate(handoff_root,local_stage,package_output,top/"source-companion",e)
        write(temp/"rillframe-whole-fresh-prefix-review.json",{
            "schema":"rillframe-windows-whole-fresh-prefix-review-v1","status":"ACTUAL_WHOLE_PREFIX_AND_RUNTIME_QUARANTINE_METADATA_ONLY",
            "recipe_revision":e["GITHUB_SHA"],"run_id":int(e["GITHUB_RUN_ID"]),"run_attempt":1,"candidate_version":e["RILLFRAME_CANDIDATE_VERSION"],
            "upstream_recipe_commit":COMMIT,"upstream_recipe_tree":tree,"upstream_recipe_git_blobs":PINS,
            "base_image":BASE,"base_index":BASE_INDEX,"base_config":BASE_CONFIG,"fresh_local_image_id":image,
            "acquisition_base_image":ACQUISITION_BASE,"acquisition_base_config":ACQUISITION_CONFIG,
            "original_generated_graph_sha256":sha(original.encode()),"pinned_generated_graph_sha256":sha(generated.encode()),
            "graph_stage_recipes":recipe_records,"selected_source_cache_archives":sources,"source_cache_bytes":total,
            "source_acquisition_recipe_sha256":sha(acquisition.encode()),"variant_build_no_cache":True,"variant_build_run_network_none":True,
            "runtime_direct_source_acquisition_network_isolated":False,"base_toolchain_full_source_verified":False,
            "runtime_build_network_none":direct_offline_runtime,"direct_runtime_receipt":direct_runtime_receipt,
            "base_prefix_observation":{"sha256":sha(base_raw),"payload_bytes":base_inventory["payload_bytes"],
                 "records":len(base_inventory["files"]),
                 "non_directory_records":sum(r["kind"]!="directory" for r in base_inventory["files"].values()),
                 "empty_or_directories_only":all(r["kind"]=="directory" for r in base_inventory["files"].values())},
            "fresh_prefix_before":{"sha256":sha(before_raw),"payload_bytes":before["payload_bytes"],"records":len(before["files"])},
            "prefix_after_runtime":{"sha256":sha(after_raw),"payload_bytes":after["payload_bytes"],"records":len(after["files"])},
            "actual_runtime_binary":binary,"producer_link_intake_sha256":candidate["producer_link_intake_sha256"],
            "link_material_receipt_sha256":sha(material_raw),"actual_prefix_consumption":consumption,
            "producer_output_checksums_sha256":producer_checksums_sha,"candidate_manifest_sha256":candidate_manifest_sha,
            "local_observed_byte_stage":local_stage,
            **({"local_consumer_package_set":consumer_package} if consumer_package is not None else {}),
            **({"local_stage_inventory_review":local_review} if local_review is not None else {}),
            **({"stage_ownership_observation":observer_summary} if observer_summary is not None else {}),
            "source_archive_bytes_uploaded":False,"prefix_bytes_uploaded":False,"runtime_bytes_uploaded":False,"relink_material_uploaded":False,
            "complete_corresponding_source_verified":False,"actual_link_closure_verified":False,"notice_completeness_verified":False,
            "distribution_rights_reviewed":False,"relink_verified":False,"release_authorized":False})
        print("whole prefix and actual runtime quarantine metadata completed")


def run_direct_offline_review(*, observe_stages=False, stage_consumer=False):
    from whole_candidate_handoff import review_direct_stage
    # Reject unexpected hosted environment before expensive acquisition.
    hosted(os.environ)
    need(os.environ.get("RUNNER_OS")=="Linux" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted",
         "direct local review requires GitHub-hosted Linux")
    need(type(stage_consumer) is bool and (not stage_consumer or observe_stages),"package mode requires stage observations")
    if stage_consumer:
        run(local_handoff_review=review_direct_stage,direct_offline_runtime=True,observe_stages=True,stage_consumer=True)
    elif observe_stages:
        run(local_handoff_review=review_direct_stage,direct_offline_runtime=True,observe_stages=True)
    else:
        run(local_handoff_review=review_direct_stage,direct_offline_runtime=True)


if __name__=="__main__":
    args=sys.argv[1:]
    if args==["run"]:run()
    elif args==["run-direct-offline-review"]:run_direct_offline_review()
    elif args==["run-direct-offline-observed-review"]:run_direct_offline_review(observe_stages=True)
    elif args==["run-direct-offline-observed-package"]:run_direct_offline_review(observe_stages=True,stage_consumer=True)
    elif len(args)==4 and args[0]=="observe-download":source_observation(Path(args[1]),args[2],args[3])
    elif len(args)==4 and args[0]=="observe-public-download":source_observation(Path(args[1]),args[2],args[3],public_policy=True)
    elif len(args)==3 and args[0]=="observe-prefix":prefix_inventory(Path(args[1]),Path(args[2]))
    elif len(args)==3 and args[0]=="observe-base-prefix":prefix_inventory(Path(args[1]),Path(args[2]),True)
    else:raise SystemExit("unsupported fresh whole producer operation")
