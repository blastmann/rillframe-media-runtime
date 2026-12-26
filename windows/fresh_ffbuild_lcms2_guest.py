"""Fixed LCMS2 guest: one exact recipe and an empty read-only base, no release."""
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

COMPONENTS=("lcms2",)
TOOLS={"lcms2":("meson","ninja","pkg-config")}
TRUE=("source_stage_unchanged","empty_prefix_unchanged","actual_target_recipe_executed",
      "component_build_observed","development_prefix_observed","raw_archive_byte_binding_verified")
NEGATIVE=("source_assembly_verified","all_required_inputs_verified","actual_complete_toolchain_source_verified",
          "actual_link_closure_verified","notice_completeness_verified","relink_verified","release_authorized",
          "development_prefix_promotion_authorized","target_execution_performed","target_link_probe_observed",
          "opaque_ffbuild_inputs_replaced","plugin_redistribution_rights_verified","plugin_notice_completeness_verified","plugin_link_closure_verified")
need=stage.need
sha=common.sha
canonical=common.canonical
read=common.read
material=common.material

def spec(component):
    need(type(component) is str and component in COMPONENTS,"fixed LCMS2 component")
    row=stage.LEAF_C_COMPONENTS[0]
    need(row["component"]==component and row["sources"]==[component] and tuple(row["planned_output_names"])==boundary.LCMS_ARCHIVES,"leaf recipe registry")
    return row

NOTICE_CANDIDATES=("LICENSE","plugins/fast_float/COPYING.GPL3","plugins/threaded/COPYING.GPL3","utils/jpgicc/LICENSE_iccjpeg")
def notice_materials(m):
    entries={e["path"]:e for e in m["entries"]}
    result={}
    for n in NOTICE_CANDIDATES:
        e=entries.get("sources/lcms2/"+n)
        need(type(e) is dict and e.get("kind")=="file" and type(e.get("bytes")) is int and 0<e["bytes"]<=256*1024 and
             type(e.get("sha256")) is str and re.fullmatch("[0-9a-f]{64}",e["sha256"]),"LCMS2 source notice candidate identity")
        result[n]={"bytes":e["bytes"],"sha256":e["sha256"]}
    return result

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
    need(component=="lcms2","fixed LCMS2 toolchain")
    path="/cross.meson"
    return {"path":path,**material(read(Path(path),64*1024)),"complete_toolchain_source_verified":False}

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
FAILURES={"LCMS2 source notice candidate identity":"lcms2_notice_material_identity","unexpected or missing exact prefix paths":"lcms2_install_paths",
          "unreviewed development path":"lcms2_extra_development_path","unexpected linked/special install object":"lcms2_install_object",
          "pinned LCMS variables":"lcms2_pc_variables","pinned LCMS metadata":"lcms2_pc_metadata",
          "pinned LCMS core and plugin flags":"lcms2_plugin_flags","unreviewed LCMS private flags":"lcms2_private_flags",
          "leaf generator path":"lcms2_generator_path","leaf generator version":"lcms2_generator_version"}
phase_now="preflight"
def phase(n):
    global phase_now
    need(n in PHASES,"fixed leaf phase");phase_now=n
    print("RF_FRESH_LCMS2_PHASE "+n,file=sys.stderr,flush=True)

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
    log=scratch/"recipe.log"
    try:r.run(["/bin/bash","-ex","-c",'source "$1"; ffbuild_dockerbuild',"_",str(recipe)],source,target=log,cap=8*1024**2)
    except ValueError as exc:
        if exc.args==("bounded command failed",) and meson_ctx is not None:meson_diag.emit(component,source,meson_ctx)
        raise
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
    rec={"schema":"fresh-lcms2-component-guest-v1","component":component,"identity":ident,"stage_manifest_sha256":digest,
         "prefix_mount":mount,"plugin_notice_materials":notice_materials(m),"copied_source":copied,"original_recipe_sha256":row["recipe_sha256"],"target_context":context,
         "extra_toolchain":extra,"generator_tools":inv,"original_recipe_log":recipe_log,"scratch_monitor":r.monitor_receipt(),
         "raw_archives":archives,"development_prefix_sha256":sha(packed),"files":{n:material(read(out/n,boundary.LEAF_LIMITS[component][n])) for n in (*("raw-"+name for name in names),"development-prefix.tar")},
         **{k:True for k in TRUE},**{k:False for k in NEGATIVE}}
    phase("finalize");(out/"component-guest.json").write_bytes(canonical(rec))
    need(stage.size(out)<=32*1024**2,"output bound")
    subprocess.run(["tar","--format=ustar","-C",str(out),"-cf","-",*sorted(boundary.LEAF_LIMITS[component])],check=True,timeout=30,env=r.env)

if __name__=="__main__":
    try:run()
    except Exception as exc:
        print("RF_FRESH_LCMS2_REFUSED "+phase_now+" "+(FAILURES.get(str(exc),existing.diag.reason(exc)) if type(exc) is ValueError else existing.diag.reason(exc)),file=sys.stderr,flush=True)
        raise SystemExit("fresh_lcms2_guest_refused")
