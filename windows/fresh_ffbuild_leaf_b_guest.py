"""Fixed leaf-B guest: one exact recipe and an empty read-only base, no release."""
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

COMPONENTS=("ogg","gmp","libsamplerate")
TOOLS={"ogg":("make","autoconf","automake","libtoolize","pkg-config"),
       "gmp":("make","autoconf","automake","libtoolize","pkg-config"),
       "libsamplerate":("make","cmake","pkg-config")}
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
    need(type(component) is str and component in COMPONENTS,"fixed leaf-B component")
    row=stage.LEAF_B_COMPONENTS[COMPONENTS.index(component)]
    need(row["component"]==component and row["sources"]==[component] and len(row["planned_output_names"])==1,"leaf recipe registry")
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
    # Actual pinned OCI config 8618bd6b... (17,438 bytes) names this fixed
    # CMake toolchain path; record the observed file, not a full source claim.
    if component!="libsamplerate":return None
    path="/toolchain.cmake"
    need(os.environ.get("FFBUILD_CMAKE_TOOLCHAIN")==path,"pinned image CMake toolchain path")
    b=read(Path(path),64*1024);r.env["FFBUILD_CMAKE_TOOLCHAIN"]=path
    return {"path":path,**material(b),"complete_toolchain_source_verified":False}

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
FAILURES={"pinned leaf pkg-config template mismatch":"leaf_pc_template","unexpected or missing exact prefix paths":"leaf_install_paths","unreviewed development path":"leaf_extra_development_path","unexpected linked/special install object":"leaf_install_object","leaf prefix variables":"leaf_pc_variables","unreviewed leaf public flags":"leaf_pc_flags","unreviewed leaf private flags":"leaf_pc_private_flags","unreviewed leaf dependency":"leaf_pc_dependency","leaf version syntax":"leaf_pc_version","pinned image CMake toolchain path":"leaf_cmake_toolchain","leaf generator path":"leaf_generator_path","leaf generator version":"leaf_generator_version"}
phase_now="preflight"
def phase(n):
    global phase_now
    need(n in PHASES,"fixed leaf phase");phase_now=n
    print("RF_FRESH_LEAF_B_PHASE "+n,file=sys.stderr,flush=True)

def run():
    phase("preflight");need(len(sys.argv)==3 and re.fullmatch("[0-9a-f]{64}",sys.argv[2]) is not None,"fixed leaf arguments")
    component,digest=sys.argv[1:];row=spec(component);name=row["planned_output_names"][0]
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
    phase("original_recipe");recipe=copy/row["staged_recipe"]
    need(sha(read(recipe,4096))==row["recipe_sha256"],"exact pinned leaf recipe")
    log=scratch/"recipe.log"
    r.run(["/bin/bash","-ex","-c",'source "$1"; ffbuild_dockerbuild',"_",str(recipe)],source,target=log,cap=8*1024**2)
    recipe_log={"stdout":material(log.read_bytes()),"stderr":material((scratch/"cmd.stderr").read_bytes()),"exit_code":0}
    phase("capture");root=install/"opt/ffbuild";data,excluded=prefix.capture(root,component)
    p="lib/"+name;arc=target.archive_metadata(r,root/p,source);raw=data[p]
    need(sha(raw)==arc["sha256"] and prefix.read_regular(root/p)==raw,"leaf raw archive changed")
    packed=prefix.pack(component,ident,data,{p:arc["sha256"]},excluded)
    (out/("raw-"+name)).write_bytes(raw);(out/"development-prefix.tar").write_bytes(packed)
    phase("reverify");need(witness()==before and observe_mask(ident,component)==mount,"immutable source or empty prefix changed")
    need(all(prefix.read_regular(root/p)==b for p,b in data.items()),"leaf captured prefix changed")
    rec={"schema":"fresh-leaf-b-component-guest-v1","component":component,"identity":ident,"stage_manifest_sha256":digest,
         "prefix_mount":mount,"copied_source":copied,"original_recipe_sha256":row["recipe_sha256"],"target_context":context,
         "extra_toolchain":extra,"generator_tools":inv,"original_recipe_log":recipe_log,"scratch_monitor":r.monitor_receipt(),
         "raw_archive":arc,"development_prefix_sha256":sha(packed),"files":{n:material(read(out/n,boundary.LEAF_LIMITS[component][n])) for n in ("raw-"+name,"development-prefix.tar")},
         **{k:True for k in TRUE},**{k:False for k in NEGATIVE}}
    phase("finalize");(out/"component-guest.json").write_bytes(canonical(rec))
    need(stage.size(out)<=32*1024**2,"output bound")
    subprocess.run(["tar","--format=ustar","-C",str(out),"-cf","-",*sorted(boundary.LEAF_LIMITS[component])],check=True,timeout=30,env=r.env)

if __name__=="__main__":
    try:run()
    except Exception as exc:
        print("RF_FRESH_LEAF_B_REFUSED "+phase_now+" "+(FAILURES.get(str(exc),existing.diag.reason(exc)) if type(exc) is ValueError else existing.diag.reason(exc)),file=sys.stderr,flush=True)
        raise SystemExit("fresh_leaf_b_guest_refused")
