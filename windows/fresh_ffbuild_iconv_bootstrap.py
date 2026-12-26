"""Original offline libiconv autogen only; no target configure/make/link or publish."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import time
import fresh_ffbuild_source_stage as stage

MAX_NODES=60000
MAX_TOTAL=384*1024**2
MAX_DIFF=8*1024**2
MAX_LOG=16*1024**2

def need(ok,msg):stage.need(ok,msg)
def sha(b):return hashlib.sha256(b).hexdigest()

def validate_generated_links(rows,check=lambda:None):
    # The actual iconv directory is the graph boundary (not its parent).
    # Re-evaluate every component after symlink expansion; lexical checks
    # on each declared link alone cannot prevent chain + ".." escapes.
    links={p:e["target"] for p,e in rows.items() if e["kind"]=="symlink"}
    dirs={p for p,e in rows.items() if e["kind"]=="directory"}
    budget=0
    for target in links.values():stage.manifest.target_parts(target)
    for path,target in links.items():
        pending=target.split("/");current=path.split("/")[:-1];seen={path};hops=0
        while pending:
            check();budget+=1;need(budget<=2_000_000,"generated link resolution budget")
            part=pending.pop(0)
            if part==".":continue
            if part=="..":
                need(bool(current),"generated symlink escapes actual iconv root")
                current.pop();continue
            current.append(part);name="/".join(current)
            if name in links:
                hops+=1;need(hops<=64 and name not in seen,"cyclic generated link")
                seen.add(name);current.pop();pending=links[name].split("/")+pending
            elif pending:
                need(name in dirs,"generated link traverses non-directory")
            else:
                need(name in rows,"dangling generated symlink")
        need(bool(current) and "/".join(current) in rows and "/".join(current) not in links,
             "generated link resolves root or unresolved path")

def raise_walk_error(error):
    raise error

def snapshots(root,check=lambda:None, *, authentic_git=True):
    """Inventory generated source paths without following symlinks or VCS."""
    result={};total=0
    for parent,dirs,files in os.walk(root,followlinks=False,onerror=raise_walk_error):
        check();base=Path(parent)
        if base==root:
            if authentic_git:
                need(".git" in dirs and not (base/".git").is_symlink(),"authentic Git metadata absent")
                dirs.remove(".git")
            else: need(".git" not in dirs and ".git" not in files,"unexpected Git metadata")
        need(len(result)+len(dirs)+len(files)<=MAX_NODES,"generated discovery node limit")
        for name in list(dirs)+files:
            check();p=base/name;rel=p.relative_to(root).as_posix()
            stage.manifest.path_parts("sources/iconv/"+rel)
            s=p.lstat();mode=stat.S_IMODE(s.st_mode);need(mode<=0o777,"unexpected generated mode")
            need(rel not in result and len(result)<MAX_NODES,"generated node limit")
            row={"mode":mode}
            if stat.S_ISLNK(s.st_mode):
                need(s.st_nlink==1,"unexpected generated symlink hardlink count")
                if name in dirs:dirs.remove(name)
                target=os.readlink(p);stage.manifest.target_parts(target)
                raw=target.encode("utf-8",errors="strict")
                row.update(kind="symlink",target=target,bytes=len(raw),sha256=sha(raw))
            elif stat.S_ISDIR(s.st_mode):row["kind"]="directory"
            elif stat.S_ISREG(s.st_mode):
                need(s.st_nlink==1 and s.st_size<=stage.FILE_CAP,"unexpected generated links/size")
                total+=s.st_size;need(total<=MAX_TOTAL,"generated source byte bound")
                row.update(kind="file",bytes=s.st_size,sha256=stage.sha_file(p))
                w=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                need(w(p.lstat())==w(s),"generated source changed while hashing")
            else:raise ValueError("unexpected special generated file")
            result[rel]=row
    validate_generated_links(result,check)
    return result

def changes(before,after):
    rows=[]
    for p in sorted(set(before)|set(after)):
        a=before.get(p);b=after.get(p)
        if a!=b:
            rows.append({"path":p,"status":"added" if a is None else "deleted" if b is None else "modified","before":a,"after":b})
    return rows

# Exact Makefile.devel / autogen / libcharset / gnulib-tool audit requires
# these native generators. Probe executable identity and version, fail missing
# tools instead of installing or substituting historic automake names.
TOOLS=("git","sh","bash","make","autoconf","autoheader","automake-1.18","aclocal-1.18","gperf","patch",
       "python3","m4","perl","cc","gcc","sed","awk","grep","sort","find","cp","chmod","rm","mv","touch","diff","cmp","tar")
def tools(r,path):
    versions=[]
    for name in TOOLS:
        tool=shutil.which(name,path=r.env["PATH"])
        if tool is None:
            print("required generator/tool missing: "+name,file=sys.stderr)
            raise ValueError("required generator/tool missing")
        p=Path(tool).resolve(strict=True);need(p.is_absolute() and p.is_file() and os.access(p,os.X_OK),"generator tool identity mismatch")
        # Some standard shell/awk implementations do not support --version.
        # Record exact executable digest for those, not a guessed version.
        argv=[str(p),"--version"]
        if name in ("sh","awk"):version=None
        else:
            version=next((line.strip() for line in r.run(argv,path,cap=64*1024).decode("utf-8",errors="strict").splitlines() if line.strip()),"")[:512]
            need(bool(version),"empty generator version")
        versions.append({"name":name,"path":str(p),"sha256":stage.sha_file(p),"version":version})
    for name in ("automake-1.18","aclocal-1.18"):
        v=next(x["version"] for x in versions if x["name"]==name)
        need(re.search(r"\b1\.18(?:\.\d+)?\b",v or "") is not None,"original generator version unavailable")
    for name in ("autoconf","autoheader"):
        v=next(x["version"] for x in versions if x["name"]==name)
        m=re.search(r"\b2\.(\d+)(?:\.\d+)?\b",v or "")
        need(m is not None and 63<=int(m.group(1))<=73,"original autoconf version range unavailable")
    make=next(x["version"] for x in versions if x["name"]=="make");need(make.startswith("GNU Make"),"GNU Make required")
    cc=next(x["path"] for x in versions if x["name"]=="cc")
    target=r.run([cc,"-dumpmachine"],path,cap=4096).strip().decode()
    need("linux" in target and "mingw" not in target,"generator compiler must target guest not Windows")
    return {"tool_records":versions,"native_generator_compiler_target":target,
            "versions_not_supported_recorded_as_null":["sh","awk"]}

def run_bootstrap(r,source,output):
    # Use precisely the original GNU recipe's autogen segment. Runner's clean
    # environment carries no CC/CFLAGS/GMAKE and has no credential variables.
    args=["/bin/sh","-c","unset CC CFLAGS GMAKE; ./autogen.sh"]
    need(all(k not in r.env for k in ("CC","CFLAGS","GMAKE","GH_TOKEN","GITHUB_TOKEN")),"unexpected bootstrap environment")
    stdout=r.scratch/"bootstrap.stdout"
    r.run(args,source,target=stdout,cap=MAX_LOG)
    stderr=r.scratch/"cmd.stderr"
    a=stdout.read_bytes();b=stderr.read_bytes();need(len(a)+len(b)<=MAX_LOG,"bootstrap log bound")
    raw=stage.manifest.canonical_json({"stdout":{"bytes":len(a),"sha256":sha(a)},
        "stderr":{"bytes":len(b),"sha256":sha(b)},"argv":args,"exit_code":0})
    (output/"bootstrap-log.json").write_bytes(raw)
