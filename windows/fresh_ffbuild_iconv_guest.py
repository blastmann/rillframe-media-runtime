"""Offline guest seam for fresh same-run libiconv/libcharset; no caller enabled."""
import os
import errno
import stat
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import fresh_ffbuild_source_stage as stage
import fresh_ffbuild_source_consumer as consumer
import fresh_libiconv_index as index
import fresh_ffbuild_iconv_bootstrap as boot
import fresh_ffbuild_iconv_recipe as recipe
import fresh_ffbuild_iconv_diagnostics as diag

current_phase="guest_preflight"
def phase(value):
    global current_phase
    current_phase=value
    diag.breadcrumb(value)

def need(ok,msg):stage.need(ok,msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def record(raw):return {"bytes":len(raw),"sha256":sha(raw)}

def expected_copy(m):
    prefix="sources/iconv/"
    out={}
    for e in m["entries"]:
        if e["path"].startswith(prefix):
            rel=e["path"][len(prefix):]
            need(rel and ".git" not in rel.split("/"),"unexpected staged Git metadata")
            need(rel not in out,"duplicate copied source path")
            out[rel]={k:v for k,v in e.items() if k not in ("path","role")}
    need("gnulib" in out and out["gnulib"]["kind"]=="directory","missing nested gnulib")
    return out

def compare_copy(source,m,check=lambda:None):
    actual=boot.snapshots(source,check,authentic_git=False)
    expected=expected_copy(m)
    need(actual==expected,"complete copied iconv/gnulib source mismatch")
    return {"entries":len(actual),"sha256":sha(stage.manifest.canonical_json(actual)),"complete_manifest_path_mode_hash_match":True}

def verify_boundary():
    need(os.name=="posix" and os.getuid()>0,"nonroot Linux required")
    need(sorted(p.name for p in Path("/sys/class/net").iterdir())==["lo"],"isolated network namespace required")
    # Guest confirmation is necessary but not sufficient: a future host must
    # independently check exact Docker inspect before execution, image digest,
    # no capability/writable host bind, resource limits and all mount sources.
    rows=Path("/proc/self/mountinfo").read_text().splitlines()
    need(len(rows)<=1024,"mount table bound")
    mounts={}
    for row in rows:
        fields=row.split()
        need(len(fields)>=10,"invalid mount record")
        p=fields[4]
        if p in ("/","/stage","/evidence","/runner","/work","/tmp","/out"):
            need(p not in mounts,"duplicate mount point")
            mounts[p]=(set(fields[5].split(",")),fields[fields.index("-")+1])
    for p in ("/","/stage","/evidence","/runner"):
        need(p in mounts and "ro" in mounts[p][0],"read only mount required")
    for p in ("/work","/tmp","/out"):
        need(p in mounts and "rw" in mounts[p][0] and mounts[p][1]=="tmpfs","private tmpfs required")
    for p,cap in (("/work",512*1024**2),("/tmp",64*1024**2),("/out",32*1024**2)):
        info=os.statvfs(p);need(info.f_blocks*info.f_frsize<=cap,"scratch tmpfs cap")
    need(not any(k in os.environ for k in ("GH_TOKEN","GITHUB_TOKEN","ACTIONS_RUNTIME_TOKEN")),"unexpected guest credentials")

class ScratchDirectoryChurn(ValueError):
    """Only a same-volume ordinary child inode replacement is retryable."""


def scratch_directory_identity(path):
    info=path.lstat()
    need(stat.S_ISDIR(info.st_mode) and not getattr(info,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400),
         "guest scratch directory unsafe type")
    return (info.st_dev,info.st_ino,info.st_mode)


def check_scratch_roots(roots):
    for path,witness in roots.items():
        try:actual=scratch_directory_identity(path)
        except FileNotFoundError as exc:
            if exc.errno==errno.ENOENT:raise ValueError("guest scratch root missing") from None
            raise
        need(actual==witness,"guest scratch root identity changed")


def strict_scratch_size(root,deadline):
    """Complete sampled traversal; only ordinary child replacement retries."""
    def check():need(time.monotonic()<deadline,"proof deadline")
    def fail(exc):raise exc
    check()
    root_info=scratch_directory_identity(root)
    expected={root:root_info};visited=set();total=0
    def verify_dir(path):
        need(path in expected,"guest scratch sample unexpected directory")
        actual=scratch_directory_identity(path);old=expected[path]
        need(actual[0]==root_info[0],"guest scratch sample volume changed")
        if actual!=old:
            need(path!=root,"guest scratch root identity changed")
            need(actual[2]==old[2] and actual[1]!=old[1],"guest scratch sample directory changed")
            raise ScratchDirectoryChurn("ordinary child directory inode changed")
    def verify_chain(base):
        try:parts=base.relative_to(root).parts
        except ValueError:raise ValueError("guest scratch sample unexpected directory") from None
        p=root;verify_dir(p)
        for name in parts:
            need(name not in (".",".."),"guest scratch sample unexpected directory")
            p=p/name;verify_dir(p)
    def child(base,name):
        need(type(name) is str and name not in ("",".","..") and Path(name).parts==(name,),
             "guest scratch sample inconsistent entry")
        return base/name
    # onerror mandatory; no partial subtree silently omitted.
    for parent,dirs,files in os.walk(root,followlinks=False,onerror=fail):
        check();base=Path(parent)
        need(base not in visited,"guest scratch sample unexpected directory")
        verify_chain(base);visited.add(base)
        for name in list(dirs):
            check();verify_chain(base);p=child(base,name);info=p.lstat()
            need(info.st_dev==root_info[0],"guest scratch sample volume changed")
            if stat.S_ISLNK(info.st_mode):
                dirs.remove(name) # existing declared link, never traverse
            else:
                need(stat.S_ISDIR(info.st_mode) and p not in expected,"guest scratch sample inconsistent entry")
                need(not getattr(info,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400),
                     "guest scratch directory unsafe type")
                expected[p]=(info.st_dev,info.st_ino,info.st_mode)
        for name in files:
            check();verify_chain(base);info=child(base,name).lstat()
            need(info.st_dev==root_info[0],"guest scratch sample volume changed")
            need(not stat.S_ISDIR(info.st_mode),"guest scratch sample inconsistent entry")
            need(stat.S_ISLNK(info.st_mode) or not getattr(info,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400),
                 "guest scratch directory unsafe type")
            if stat.S_ISREG(info.st_mode):total+=info.st_size
    for p in expected:
        check();verify_chain(p)
    need(visited==set(expected),"guest scratch sample incomplete directory walk")
    return total


class GuestRunner(stage.Runner):
    def __init__(self,scratch,output):
        super().__init__(scratch,output)
        # Exact owned private mount roots were established by verify_boundary.
        # Pin their ordinary directory identities across the runner lifetime,
        # not merely within an individual resample.
        self.scratch_roots={p:scratch_directory_identity(p) for p in
                            (self.scratch,self.output,Path("/work"),Path("/tmp"),Path("/out"))}

    def verify_scratch_roots(self):
        check_scratch_roots(self.scratch_roots)

    def check(self):
        # Never accept partial counts. Only exact ENOENT under a still-valid
        # root, or a typed ordinary child inode replacement, retries the
        # entire original inherited and combined scratch sample.
        for attempt in range(3):
            need(time.monotonic()<self.deadline,"proof deadline")
            self.verify_scratch_roots()
            try:
                need(strict_scratch_size(self.scratch,self.deadline)+strict_scratch_size(self.output,self.deadline)<=stage.SCRATCH_CAP,"sampled scratch cap")
                need(sum(strict_scratch_size(p,self.deadline) for p in (Path("/work"),Path("/tmp"),Path("/out")))<=608*1024**2,"combined guest scratch limit")
                self.verify_scratch_roots()
                return
            except ScratchDirectoryChurn:
                self.verify_scratch_roots()
                if attempt==2:raise ValueError("guest scratch sample repeated directory churn") from None
                need(time.monotonic()<self.deadline,"proof deadline")
            except FileNotFoundError as exc:
                if exc.errno!=errno.ENOENT:raise diag.ScratchSampleIOError(exc.errno) from None
                self.verify_scratch_roots()
                if attempt==2:raise ValueError("guest scratch sample repeated ENOENT") from None
                need(time.monotonic()<self.deadline,"proof deadline")
            except OSError as exc:
                raise diag.ScratchSampleIOError(exc.errno) from None


def read(path,cap):
    need(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=cap,"guest evidence bound")
    return path.read_bytes()

def log_record(r,path):
    a=path.read_bytes();b=(r.scratch/"cmd.stderr").read_bytes()
    return {"stdout":record(a),"stderr":record(b),"exit_code":0}

def run():
    phase("guest_preflight")
    verify_boundary()
    need(len(sys.argv) in (2,3) and re.fullmatch("[0-9a-f]{64}",sys.argv[1]) and (len(sys.argv)==2 or sys.argv[2]=="capture-prefix"),"exact expected manifest digest required")
    capture_prefix=len(sys.argv)==3
    manifest_sha=sys.argv[1];ev=Path("/evidence");st=Path("/stage");runner=Path("/runner")
    if capture_prefix:
        import fresh_ffbuild_prefix_bundle as prefix
        import fresh_ffbuild_zlib_prefix_guest as mask
        ident=mask.load_identity(read(ev/"prefix-identity.json",64*1024),manifest_sha)
        def observe_mask():
            with Path("/proc/self/mountinfo").open("r",encoding="utf-8") as f:mounts=f.read(4*1024**2+1)
            return prefix.canonical(mask.mount_witness(mounts,ident,Path("/opt/ffbuild"),component="libiconv"))
        before_mask=observe_mask()
    phase("manifest_parse")
    mr=read(ev/"staged.json",stage.META_CAP)
    m=stage.manifest.parse_manifest(mr,manifest_sha)
    receipt=read(ev/"host-stage-verification.json",64*1024)
    def verify():
        return stage.manifest.canonical_json(stage.manifest.verify(str(st),str(ev/"staged.json"),manifest_sha))
    phase("stage_verify")
    need(verify()==receipt,"same-run stage witness mismatch")
    phase("source_index")
    tr=read(ev/"full-git-trees.json",stage.META_CAP)
    consumer.source_index(tr,m,runner)
    phase("commit_metadata")
    body=read(ev/"libiconv.commit-body",index.COMMIT_CAP)
    shallow=read(ev/"libiconv.shallow",41)
    _,_,_,commit,tree,_=stage.PROFILE[1]
    metadata=index.metadata(body,shallow,commit,tree)
    need(stage.manifest.canonical_json(metadata)==read(ev/"libiconv-commit-metadata.json",64*1024),"same-fetch commit metadata mismatch")
    work=Path("/work");out=Path("/out");scratch=work/"scratch";scratch.mkdir()
    r=GuestRunner(scratch,out)
    if capture_prefix:r.env.update(PKG_CONFIG_LIBDIR="/opt/ffbuild/lib/pkgconfig",PKG_CONFIG_PATH="")
    phase("copy_source")
    source=work/"iconv";shutil.copytree(st/"sources/iconv",source,symlinks=True)
    def check():need(time.monotonic()<r.deadline,"guest copy/snapshot deadline")
    copied=compare_copy(source,m,check)
    rows=consumer.load(tr)["repositories"][1]["files"]
    phase("reconstruct_index")
    idx=index.reconstruct(r,source,rows,body,shallow,commit,tree)
    # All source bytes were measured again, including nested gnulib. Git
    # reconstruction changes only .git; verify source again before autogen.
    phase("snapshot_before")
    before=boot.snapshots(source,check)
    need(before==expected_copy(m),"index reconstruction modified copied source")
    # Configure local Git for actual recipe invocations as well as helper commands.
    for key,value in (("core.hooksPath","/dev/null"),("protocol.allow","never"),("core.fsmonitor","false")):
        r.run(index.LOCAL_GIT+["config","--local",key,value],source)
    phase("generator_tools")
    generator=boot.tools(r,source)
    groff=Path(shutil.which("groff",path=r.env["PATH"]) or "/nonexistent").resolve(strict=True)
    extra={"name":"groff","path":str(groff),"sha256":stage.sha_file(groff),"version":r.run([str(groff),"--version"],source,cap=64*1024).decode().splitlines()[0],"prior_inventory_omitted":True}
    recipe.validate_groff(extra)
    phase("autogen")
    boot.run_bootstrap(r,source,out)
    phase("snapshot_after")
    after=boot.snapshots(source,check)
    phase("generated_diff")
    changes=boot.changes(before,after)
    need(bool(changes),"no generated files")
    for name in ("configure","libcharset/configure","config.h.in","srclib/Makefile.gnulib","srclib/Makefile.in"):
        need(name in after and after[name]["kind"]=="file","required generated input missing")
    # No historical generated-output hash or archive benchmark; evidence is
    # entirely from this candidate's authentic stage and actual generator.
    need(r.run(index.LOCAL_GIT+["rev-parse","HEAD"],source).strip().decode()==commit,"generator changed HEAD")
    need(sha(r.run(index.LOCAL_GIT+["ls-files","--stage","-z"],source))==idx["actual_git_index_sha256"],"generator changed authentic index")
    need(r.run(index.LOCAL_GIT+["rev-parse",":srcm4/po.m4"],source).strip().decode()==idx["po_m4_index_blob"],"po.m4 index changed")
    r.run(index.LOCAL_GIT+["diff","--quiet","--no-ext-diff","--no-textconv","--","srcm4/po.m4"],source)
    need(not (source/"gnulib/.git").exists() and not (source/"gnulib/.git").is_symlink(),"nested VCS metadata appeared")
    diff=stage.manifest.canonical_json({"schema":"fresh-libiconv-generated-path-diff-v1","before_count":len(before),"after_count":len(after),"changes":changes})
    need(len(diff)<=boot.MAX_DIFF,"generated diff cap")
    (out/"generated-diff.json").write_bytes(diff)
    phase("target_segment")
    suffix,wrapper=recipe.recipe_suffix(read(st/"recipes/20-libiconv.sh",1352))
    seg=scratch/"target-segment.sh";seg.write_bytes(wrapper)
    upstream=read(runner/"windows/fresh_ffbuild_iconv_run_stage.sh.txt",2201)
    install=work/"install";need(not install.exists(),"fresh install required")
    phase("target_context")
    context=recipe.target_context(r,source,install,os.environ,upstream)
    phase("target_recipe")
    rawlog=scratch/"target.log";r.run(["/bin/bash",str(seg)],source,target=rawlog,cap=8*1024**2)
    target_log=log_record(r,rawlog)
    phase("raw_archives")
    recipe.validate_install(install)
    archives={}
    for n in recipe.ARCHIVES:
        p=install/"opt/ffbuild/lib"/n;archives[n]={"raw":recipe.archive_metadata(r,p,source)}
        shutil.copyfile(p,out/("raw-"+n))
    if capture_prefix:
        # Capture before any exact FFBuild strip/ranlib postprocess. Bind both
        # archive observations to the raw output, never use postprocess bytes.
        raw_files,excluded=prefix.capture(install/"opt/ffbuild","libiconv")
        raw_digests={"lib/"+n:archives[n]["raw"]["sha256"] for n in recipe.ARCHIVES}
        for n in recipe.ARCHIVES:
            need(raw_files["lib/"+n]==read(out/("raw-"+n),8*1024**2),"prefix raw archive observation mismatch")
        payload=prefix.pack("libiconv",ident,raw_files,raw_digests,excluded)
        (out/"development-prefix.tar").write_bytes(payload)
    phase("postprocess")
    block=recipe.postprocess_projection(upstream);script=scratch/"postprocess.sh";script.write_bytes(recipe.observed_projection(upstream))
    postlog=scratch/"postprocess.log";r.run(["/bin/bash","-ex",str(script)],source,target=postlog,cap=1024*1024)
    post_log=log_record(r,postlog);recipe.validate_install(install)
    phase("post_archives")
    for n in recipe.ARCHIVES:
        p=install/"opt/ffbuild/lib"/n;post=recipe.archive_metadata(r,p,source);raw=archives[n]["raw"]
        need(post["ordered_members"]==raw["ordered_members"] and post["bytes"]<=raw["bytes"],"archive members changed or grew")
        need(post["bytes"]<raw["bytes"] or post["sha256"]==raw["sha256"],"equal-size archive changed")
        archives[n]["postprocess"]=post;shutil.copyfile(p,out/("post-"+n))
    phase("trace_validate")
    trace=recipe.parse_trace(read(scratch/"postprocess-trace.tsv",8192))
    observed=recipe.postprocess_observations(trace,archives)
    phase("stage_reverify")
    need(verify()==receipt,"immutable guest stage changed")
    if capture_prefix:
        need(observe_mask()==before_mask,"iconv empty prefix mask changed")
        for n in recipe.ARCHIVES:
            need(read(out/("raw-"+n),8*1024**2)==raw_files["lib/"+n],"exported raw archive changed")
        for name,data in raw_files.items():
            if name.endswith(".h"):
                need(prefix.read_regular(install/"opt/ffbuild"/name)==data,"development header changed after raw capture")
        (out/"prefix-mask.json").write_bytes(before_mask)
    result={"schema":"fresh-libiconv-component-guest-v1","stage_manifest_sha256":manifest_sha,
      "source_tree_receipt_sha256":sha(tr),"commit_metadata":metadata,"complete_copied_source":copied,
      "index":idx,"generator_tools":generator,"additional_generator_tool":extra,"target_context":context,
      "generated_diff":record(diff),"recipe_sha256":recipe.RECIPE_SHA,"original_suffix_sha256":sha(suffix),
      "wrapper_sha256":sha(wrapper),"postprocess_projection_sha256":sha(block),"target_log":target_log,"postprocess_log":post_log,
      "archives":archives,"postprocess_tool_trace":trace,"postprocess_observations":observed,
      "postprocess_observer_wrapper_sha256":sha(recipe.observed_projection(upstream)),
      "raw_post_link_semantic_equivalence_verified":False,"postprocess_promotion_authorized":False,"native_generator_c_may_have_executed":True,"target_recipe_observed":True,"source_stage_unchanged":True,
      "component_build_completed":True,"all_required_inputs_verified":False,"source_assembly_verified":False,
      "opaque_ffbuild_inputs_replaced":False,"complete_toolchain_source_verified":False,"historical_binary_correspondence_verified":False,
      "actual_link_closure_verified":False,"notice_completeness_verified":False,"relink_verified":False,"release_authorized":False}
    phase("finalize")
    files=sorted(out.iterdir())
    names={"generated-diff.json","bootstrap-log.json",*("raw-"+n for n in recipe.ARCHIVES),*("post-"+n for n in recipe.ARCHIVES)}
    if capture_prefix:names|={"development-prefix.tar","prefix-mask.json"}
    need({x.name for x in files}==names,"unexpected output file")
    result["files"]={p.name:{"bytes":p.stat().st_size,"sha256":stage.sha_file(p)} for p in files}
    (out/"component-guest.json").write_bytes(stage.manifest.canonical_json(result))
    need(stage.size(out)<=32*1024**2,"output bound")
    subprocess.run(["tar","--format=ustar","-C",str(out),"-cf","-",*sorted(names|{"component-guest.json"})],check=True,timeout=30,env=r.env)
if __name__=="__main__":
    try:run()
    except Exception as exc:
        diag.breadcrumb(current_phase,diag.reason(exc))
        raise SystemExit("fresh_iconv_component_guest_refused")
