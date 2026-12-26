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
import full_git_stage as stage
import libiconv_commit_metadata as meta
import libiconv_index_intake as intake
import libiconv_index_guest as index

EXPECTED_INDEX="3cf4cf112b807b3adf71735bc8b0dfba2d726b698dcff0e6aef507f1834cd6a5"
EXPECTED_PO="c27baaf0c15947b12ecdba95af012b9bd9e8b789"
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

def snapshots(root,check=lambda:None):
    """Inventory generated source paths without following symlinks or VCS."""
    result={};total=0
    for parent,dirs,files in os.walk(root,followlinks=False,onerror=raise_walk_error):
        check();base=Path(parent)
        if base==root:
            need(".git" in dirs and not (base/".git").is_symlink(),"authentic Git metadata absent")
            dirs.remove(".git")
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
    # Exact bytes in base64, never source archive or generated file payload.
    import base64
    log={"stdout":{"bytes":len(a),"sha256":sha(a),"base64":base64.b64encode(a).decode()},
         "stderr":{"bytes":len(b),"sha256":sha(b),"base64":base64.b64encode(b).decode()},
         "argv":args,"environment_removed":["CC","CFLAGS","GMAKE"]}
    raw=stage.manifest.canonical_json(log);need(len(raw)<=24*1024**2,"encoded log cap")
    (output/"bootstrap-log.json").write_bytes(raw)

def main():
    need(os.name=="posix" and os.getuid()>0 and sorted(p.name for p in Path("/sys/class/net").iterdir())==["lo"],"isolated guest required")
    evidence=Path("/evidence");st=Path("/stage");mr=(evidence/"staged.json").read_bytes();tr=(evidence/"full-git-trees.json").read_bytes()
    meta.stage_metadata_preflight(mr,tr)
    initial=stage.manifest.verify(str(st),str(evidence/"staged.json"),meta.STAGE_MANIFEST_SHA)
    initial_raw=stage.manifest.canonical_json(initial)
    need(initial_raw==(evidence/"host-stage-verification.json").read_bytes(),"host/guest stage mismatch")
    body=(evidence/"libiconv.commit-body").read_bytes();shallow=(evidence/"shallow").read_bytes()
    need(sha(body)==intake.BODY_SHA and sha(shallow)==intake.SHALLOW_SHA,"original metadata mismatch")
    work=Path("/work");scratch=work/"bootstrap-scratch";scratch.mkdir();out=Path("/out");r=stage.Runner(scratch,out)
    source=work/"iconv";shutil.copytree(st/"sources/iconv",source,symlinks=True)
    records=json.loads(tr,object_pairs_hook=meta.distinct)["repositories"]
    idx=index.reconstruct(r,source,records[0]["files"],body,shallow)
    need(idx["actual_git_index_sha256"]==EXPECTED_INDEX and idx["po_m4_index_blob"]==EXPECTED_PO,"prior verified index/baseline mismatch")
    # All audited script bytes are already pinned via stage metadata and actual stage manifest.
    tool=tools(r,source);(out/"tools.json").write_bytes(stage.manifest.canonical_json(tool))
    def check():need(time.monotonic()<r.deadline,"bootstrap evidence deadline")
    before=snapshots(source,check)
    run_bootstrap(r,source,out)
    after=snapshots(source,check)
    rows=changes(before,after);need(bool(rows),"no generated changes")
    # Revalidate Git baseline after generator; tracked generated files may
    # change but authentic index/HEAD/po.m4 and nested Git absence must not.
    need(r.run(stage.GIT+["rev-parse","HEAD"],source).strip().decode()==meta.COMMIT,"bootstrap altered HEAD")
    need(sha(r.run(stage.GIT+["ls-files","--stage","-z"],source))==EXPECTED_INDEX,"bootstrap altered original index")
    need(r.run(stage.GIT+["rev-parse",":srcm4/po.m4"],source).strip().decode()==EXPECTED_PO,"bootstrap altered po.m4 baseline")
    r.run(stage.GIT+["diff","--quiet","--no-ext-diff","--no-textconv","--","srcm4/po.m4"],source)
    r.run(stage.GIT+["fsck","--strict","--no-reflogs","HEAD"],source)
    need(not (source/"gnulib/.git").exists() and not (source/"gnulib/.git").is_symlink(),"nested Git metadata changed")
    # Explicitly verify known generator outputs but do not execute configure.
    for name in ("configure","libcharset/configure","config.h.in","srclib/Makefile.gnulib","srclib/Makefile.in"):
        need(name in after and after[name]["kind"]=="file","expected generated file missing")
    diff=stage.manifest.canonical_json({"schema":"libiconv-generated-path-diff-v1","before_count":len(before),"after_count":len(after),"changes":rows})
    need(len(diff)<=MAX_DIFF,"generated diff bound");(out/"generated-diff.json").write_bytes(diff)
    final=stage.manifest.canonical_json(stage.manifest.verify(str(st),str(evidence/"staged.json"),meta.STAGE_MANIFEST_SHA))
    need(final==initial_raw,"immutable stage changed")
    (out/"stage-verification.json").write_bytes(final)
    artifacts={p.name:{"bytes":p.stat().st_size,"sha256":stage.sha_file(p)} for p in sorted(out.iterdir())}
    receipt={"schema":"libiconv-original-offline-autogen-proof-v1","stage_manifest_sha256":meta.STAGE_MANIFEST_SHA,"stage_unchanged":True,
             "original_recipe_autogen_segment_executed":True,"original_index_verified":True,"original_index_sha256":EXPECTED_INDEX,
             "po_m4_baseline_verified":True,"nested_gnulib_git_absent":True,"generator_native_c_may_have_executed":True,
             "bootstrap_exit_code":0,"generated_path_changes":len(rows),"files":artifacts,
             "target_configure_performed":False,"target_compile_or_link_performed":False,"source_assembly_verified":False,
             "historical_binary_correspondence_verified":False,"relink_verified":False,"release_authorized":False}
    (out/"bootstrap-receipt.json").write_bytes(stage.manifest.canonical_json(receipt))
    names=["bootstrap-log.json","tools.json","generated-diff.json","stage-verification.json","bootstrap-receipt.json"]
    need(set(p.name for p in out.iterdir())==set(names) and stage.size(out)<=32*1024**2,"guest fixed output cap")
    # Only our fixed metadata/log files, no generated source payload or Git objects.
    import subprocess
    subprocess.run(["tar","--format=ustar","-C",str(out),"-cf","-",*names],check=True,timeout=30,env=r.env)

if __name__=="__main__":
    try:main()
    except (OSError,ValueError,RuntimeError,KeyError,StopIteration):
        raise SystemExit("original_offline_autogen_refused")
