"""Fixed leaf-A guest: one exact recipe and an empty read-only base, no release."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import fresh_ffbuild_iconv_guest as existing
import fresh_ffbuild_iconv_recipe as target
import fresh_ffbuild_prefix_bundle as prefix
import fresh_ffbuild_source_stage as stage
import fresh_ffbuild_source_consumer as intake
import fresh_ffbuild_libpng_guest as common
import fresh_ffbuild_zlib_prefix_guest as mask
import zlib_proof_boundary as boundary
import fresh_ffbuild_meson_diagnostics as meson_diag

COMPONENTS=("brotli","zstd","fribidi","libunibreak")
TOOLS={"brotli":("cmake","ninja","pkg-config"),
       "zstd":("cmake","ninja","sed","pkg-config"),
       "fribidi":("meson","ninja","sed","pkg-config"),
       "libunibreak":("make","autoconf","automake","libtoolize","pkg-config")}
TRUE=("source_stage_unchanged","empty_prefix_unchanged","actual_target_recipe_executed",
      "component_build_observed","development_prefix_observed","raw_archive_byte_binding_verified")
NEGATIVE=("source_assembly_verified","all_required_inputs_verified","actual_complete_toolchain_source_verified",
          "actual_link_closure_verified","notice_completeness_verified","relink_verified","release_authorized",
          "development_prefix_promotion_authorized","target_execution_performed","target_link_probe_observed",
          "opaque_ffbuild_inputs_replaced")
need=stage.need
sha=common.sha
canonical=common.canonical
read=common.read
material=common.material

def spec(component):
    need(type(component) is str and component in COMPONENTS,"fixed leaf-A component")
    row=stage.LEAF_A_COMPONENTS[COMPONENTS.index(component)]
    need(row["component"]==component and row["sources"]==[component] and tuple(row["planned_output_names"])==boundary.LEAF_A_ARCHIVES[component],"leaf recipe registry")
    return row

def selected_entries(m,component):
    p=spec(component)["staged_recipe"];s="sources/"+component
    return [e for e in m["entries"] if e["path"] in ("sources","recipes","tools",s,p)
            or e["path"].startswith((s+"/","tools/"))]

def copied_source(staged,m,work,component):
    recipe=spec(component)["staged_recipe"];root=work/"copy-stage";root.mkdir()
    for role in ("sources","recipes","tools"):(root/role).mkdir()
    shutil.copytree(staged/("sources/"+component),root/("sources/"+component),symlinks=True)
    shutil.copy2(staged/recipe,root/recipe)
    for n in (staged/"tools").iterdir():shutil.copy2(n,root/"tools"/n.name)
    observed=stage.manifest.capture(str(root),m["recipe_revision"])
    entries=selected_entries(m,component)
    expected=canonical(stage.manifest.manifest_from_entries(m["recipe_revision"],entries))
    need(observed==expected,"complete copied leaf source/recipe/tool mismatch")
    return root,{"sha256":sha(observed),"entries":len(entries),"complete_copy_verified":True}

def observe_mask(ident,component):
    with Path("/proc/self/mountinfo").open("r",encoding="utf-8") as f:raw=f.read(4*1024**2+1)
    return mask.mount_witness(raw,ident,Path("/opt/ffbuild"),component=component)

def extra_context(r,component):
    if component=="fribidi":
        path="/cross.meson" # exact original recipe path
    elif component in ("brotli","zstd"):
        path="/toolchain.cmake" # previously observed pinned OCI config env
        need(os.environ.get("FFBUILD_CMAKE_TOOLCHAIN")==path,"pinned image CMake toolchain path")
        r.env["FFBUILD_CMAKE_TOOLCHAIN"]=path
    else:return None
    b=read(Path(path),64*1024)
    return {"path":path,**material(b),"complete_toolchain_source_verified":False}

ZSTD_OVERLAY={"before":{"bytes":4096,"sha256":"7e3182d6dab7c9a11c69f16e70871691f60f7b48dbb46719d292a01c3f7b4a3a"},
              "after":{"bytes":4100,"sha256":"0fe0585bb6b5e1637a8fb9b5b192764f99a04357a1e9b33fc4b2bc4b1389bb2d"}}

def zstd_overlay(source,component):
    if component!="zstd":return None
    raw=read(source/"build/cmake/CMakeLists.txt",256*1024)
    need(raw.count(b"LANGUAGES C ")==1,"pinned zstd overlay input")
    actual={"before":material(raw),"after":material(raw.replace(b"LANGUAGES C ",b"LANGUAGES C CXX ",1))}
    need(actual==ZSTD_OVERLAY,"pinned zstd overlay bytes")
    return actual

def generator_tools(r,source,component):
    records=[]
    for name in TOOLS[component]:
        p=Path(shutil.which(name,path=r.env["PATH"]) or "/nonexistent").resolve(strict=True)
        need(p.is_file() and os.access(p,os.X_OK) and re.fullmatch(r"/(?:usr/bin|bin|usr/local/bin)/[A-Za-z0-9_.+-]+",str(p)) is not None,"leaf generator path")
        raw=r.run([str(p),"--version"],source,cap=64*1024)
        version=next((x.strip() for x in raw.decode("utf-8",errors="strict").splitlines() if x.strip()),"")
        need(target.bounded_text(version,512),"leaf generator version")
        records.append({"name":name,"path":str(p),"sha256":stage.sha_file(p),"version":version})
    return records

PHASES=("preflight","source_verify","empty_prefix","copy_source","tool_context","original_recipe","capture","reverify","finalize")
FAILURES={"pinned zstd overlay input":"zstd_overlay_input","pinned zstd overlay bytes":"zstd_overlay_bytes","actual zstd overlay mismatch":"zstd_overlay_output","unreviewed libunibreak alias":"unibreak_alias","pinned Brotli metadata":"brotli_metadata","pinned zstd metadata":"zstd_metadata","pinned FriBidi metadata":"fribidi_metadata","pinned libunibreak metadata":"unibreak_metadata","pinned leaf pkg-config template mismatch":"leaf_pc_template","unexpected or missing exact prefix paths":"leaf_install_paths","unreviewed development path":"leaf_extra_development_path","unexpected linked/special install object":"leaf_install_object","leaf prefix variables":"leaf_pc_variables","unreviewed leaf public flags":"leaf_pc_flags","unreviewed leaf private flags":"leaf_pc_private_flags","unreviewed leaf dependency":"leaf_pc_dependency","leaf version syntax":"leaf_pc_version","pinned image CMake toolchain path":"leaf_cmake_toolchain","leaf generator path":"leaf_generator_path","leaf generator version":"leaf_generator_version"}
# Fixed non-reproducing observations of the original FriBidi bash -x trace.
# Never return or print a source line, shell argv, path, environment or message.
FRIBIDI_STEPS=("unknown","mkdir_build","enter_build","meson_setup","ninja_compile","ninja_install","pkgconfig_edit")
FRIBIDI_HINTS=("unknown","multiple","meson_unknown_option","meson_missing_dependency","meson_cross_execution","meson_compiler","missing_tool","readonly_filesystem","no_space","permission_refused","ninja_subcommand_failed")
FRIBIDI_EXIT_MARK=b"RF_FRIBIDI_RECIPE_EXIT "
FRIBIDI_DETAIL_MARK=b"RF_FRESH_LEAF_A_RECIPE_DETAIL "
FRIBIDI_SHELL=r'''trap 'rf_recipe_status=$?; printf "RF_FRIBIDI_RECIPE_EXIT %s\n" "$rf_recipe_status" >&2; exit "$rf_recipe_status"' EXIT; source "$1"; ffbuild_dockerbuild'''


def recipe_shell(component):
    # Same original source/function execution, same -ex mode and status.
    # Only FriBidi gets an EXIT status observation; never rerun the command.
    return FRIBIDI_SHELL if component=="fribidi" else 'source "$1"; ffbuild_dockerbuild'


def fribidi_failure_detail(stdout,stderr):
    need(type(stdout) is bytes and len(stdout)<=8*1024**2 and type(stderr) is bytes and len(stderr)<=1024**2,"fixed recipe diagnostic byte bound")
    step="unknown";markers=[]
    for line in stderr.splitlines():
        if line.startswith(FRIBIDI_EXIT_MARK):
            markers.append(line.removeprefix(FRIBIDI_EXIT_MARK))
        if len(line)>4096:continue
        if line==b"+ mkdir build":step="mkdir_build"
        elif line==b"+ cd build":step="enter_build"
        elif line.startswith(b"+ meson "):step="meson_setup"
        elif re.fullmatch(rb"\+ ninja -j[1-9][0-9]{0,3}",line):step="ninja_compile"
        elif line==b"+ ninja install":step="ninja_install"
        elif line.startswith(b"+ sed -i "):step="pkgconfig_edit"
    code=None
    if len(markers)==1 and re.fullmatch(rb"[1-9][0-9]{0,2}",markers[0]) and int(markers[0])<=255:code=int(markers[0])
    # Hints are evidence of fixed observed error patterns, not a root-cause
    # conclusion. A conflicting observation collapses to `multiple`.
    hints=set()
    for line in (stdout+b"\n"+stderr).splitlines():
        if len(line)>4096:continue
        if b"ERROR: Unknown options:" in line or b"ERROR: Unknown option:" in line:hints.add("meson_unknown_option")
        if b"ERROR: Dependency " in line and b" not found" in line:hints.add("meson_missing_dependency")
        if b"Can not run test applications in this cross environment" in line or b"cannot run test executable" in line:hints.add("meson_cross_execution")
        if b"ERROR: Unknown compiler" in line or b"cannot compile programs" in line:hints.add("meson_compiler")
        if b"Program " in line and b"not found or not executable" in line:hints.add("missing_tool")
        if b"Read-only file system" in line:hints.add("readonly_filesystem")
        if b"No space left on device" in line:hints.add("no_space")
        if b"Permission denied" in line:hints.add("permission_refused")
        if b"ninja: build stopped: subcommand failed" in line:hints.add("ninja_subcommand_failed")
    hint=next(iter(hints)) if len(hints)==1 else "multiple" if hints else "unknown"
    return {"step":step,"recipe_exit_code":code,"observed_hint":hint}


def emit_fribidi_failure(scratch,log):
    try:stdout=read(log,8*1024**2)
    except Exception:stdout=b""  # no stdout hint; still inspect bounded stderr
    try:detail=fribidi_failure_detail(stdout,read(scratch/"cmd.stderr",1024**2))
    except Exception:detail={"step":"unknown","recipe_exit_code":None,"observed_hint":"unknown"}
    print(FRIBIDI_DETAIL_MARK.decode("ascii")+canonical(detail).decode("ascii").strip(),file=sys.stderr,flush=True)


phase_now="preflight"
def phase(n):
    global phase_now
    need(n in PHASES,"fixed leaf phase");phase_now=n
    print("RF_FRESH_LEAF_A_PHASE "+n,file=sys.stderr,flush=True)

def run():
    phase("preflight");need(len(sys.argv)==3 and re.fullmatch("[0-9a-f]{64}",sys.argv[2]) is not None,"fixed leaf arguments")
    component,digest=sys.argv[1:];row=spec(component);names=row["planned_output_names"]
    existing.verify_boundary()
    st=Path("/stage");ev=Path("/evidence");work=Path("/work");out=Path("/out")
    phase("source_verify");m=stage.manifest.parse_manifest(read(ev/"staged.json",32*1024**2),digest)
    ident=mask.load_identity(read(ev/"prefix-identity.json",64*1024),digest)
    need(ident["producer_revision"]==m["recipe_revision"],"leaf stage identity")
    def witness():return canonical(stage.manifest.verify(str(st),str(ev/"staged.json"),digest))
    before=witness();need(before==read(ev/"host-stage-verification.json",64*1024),"stage witness mismatch")
    phase("empty_prefix");mount=observe_mask(ident,component)
    phase("copy_source");copy,copied=copied_source(st,m,work,component);source=copy/("sources/"+component)
    scratch=work/"scratch";scratch.mkdir();r=existing.GuestRunner(scratch,out)
    phase("tool_context");upstream=read(Path("/runner/windows/fresh_ffbuild_iconv_run_stage.sh.txt"),2201)
    install=work/"install";need(not install.exists(),"fresh install required")
    context=target.target_context(r,source,install,os.environ,upstream)
    extra=extra_context(r,component);r.env.update(PKG_CONFIG_LIBDIR="/opt/ffbuild/lib/pkgconfig",PKG_CONFIG_PATH="",PKG_CONFIG_SYSROOT_DIR="")
    inv=generator_tools(r,source,component)
    meson_ctx=None
    if component in meson_diag.COMPONENTS:
        try:
            meson_ctx=meson_diag.context(r.env,read(Path("/cross.meson"),64*1024),inv)
            need(meson_ctx["cross_file"]["material"]=={k:extra[k] for k in ("bytes","sha256")},"Meson diagnostics cross-file identity")
        except Exception:meson_ctx=None
    phase("original_recipe");recipe=copy/row["staged_recipe"]
    need(sha(read(recipe,4096))==row["recipe_sha256"],"exact pinned leaf recipe")
    overlay=zstd_overlay(source,component)
    log=scratch/"recipe.log"
    try:r.run(["/bin/bash","-ex","-c",recipe_shell(component),"_",str(recipe)],source,target=log,cap=8*1024**2)
    except ValueError as exc:
        if component=="fribidi" and exc.args==("bounded command failed",):
            emit_fribidi_failure(scratch,log)
            if meson_ctx is not None:meson_diag.emit(component,source,meson_ctx)
        raise
    if overlay is not None:need(material(read(source/"build/cmake/CMakeLists.txt",256*1024))==overlay["after"],"actual zstd overlay mismatch")
    recipe_log={"stdout":material(log.read_bytes()),"stderr":material((scratch/"cmd.stderr").read_bytes()),"exit_code":0}
    phase("capture");root=install/"opt/ffbuild";data,excluded=prefix.capture(root,component)
    archives={};digests={}
    for name in names:
        p="lib/"+name;arc=target.archive_metadata(r,root/p,source);raw=data[p]
        need(sha(raw)==arc["sha256"] and prefix.read_regular(root/p)==raw,"leaf raw archive changed")
        archives[name]=arc;digests[p]=arc["sha256"];(out/("raw-"+name)).write_bytes(raw)
    packed=prefix.pack(component,ident,data,digests,excluded)
    (out/"development-prefix.tar").write_bytes(packed)
    phase("reverify");need(witness()==before and observe_mask(ident,component)==mount,"immutable source or empty prefix changed")
    after_data,after_excluded=prefix.capture(root,component)
    need(after_data==data and after_excluded==excluded,"leaf captured prefix changed")
    rec={"schema":"fresh-leaf-a-component-guest-v1","component":component,"identity":ident,"stage_manifest_sha256":digest,
         "prefix_mount":mount,"copied_source":copied,"original_recipe_sha256":row["recipe_sha256"],"target_context":context,
         "extra_toolchain":extra,"zstd_overlay":overlay,"generator_tools":inv,"original_recipe_log":recipe_log,"scratch_monitor":r.monitor_receipt(),
         "raw_archives":archives,"development_prefix_sha256":sha(packed),"files":{n:material(read(out/n,boundary.LEAF_LIMITS[component][n])) for n in (*("raw-"+name for name in names),"development-prefix.tar")},
         **{k:True for k in TRUE},**{k:False for k in NEGATIVE}}
    phase("finalize");(out/"component-guest.json").write_bytes(canonical(rec))
    need(stage.size(out)<=32*1024**2,"output bound")
    subprocess.run(["tar","--format=ustar","-C",str(out),"-cf","-",*sorted(boundary.LEAF_LIMITS[component])],check=True,timeout=30,env=r.env)

if __name__=="__main__":
    try:run()
    except Exception as exc:
        print("RF_FRESH_LEAF_A_REFUSED "+phase_now+" "+(FAILURES.get(str(exc),existing.diag.reason(exc)) if type(exc) is ValueError else existing.diag.reason(exc)),file=sys.stderr,flush=True)
        raise SystemExit("fresh_leaf_a_guest_refused")
