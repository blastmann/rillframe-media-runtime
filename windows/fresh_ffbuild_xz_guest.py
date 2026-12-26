"""Fixed same-run XZ recipe and raw development-prefix proof; no target execution."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import fresh_ffbuild_libpng_guest as common
import fresh_ffbuild_iconv_guest as existing
import fresh_ffbuild_iconv_recipe as target
import fresh_ffbuild_prefix_bundle as prefix
import fresh_ffbuild_source_stage as stage
import fresh_ffbuild_source_consumer as intake
import archive_compare

RECIPE_SHA=stage.XZ_COMPONENT["recipe_sha256"]
GROUP=stage.XZ_GROUP
TOOLS=("autopoint","libtoolize","aclocal","autoconf","autoheader","automake","make","m4","perl","bash","pkg-config","gettext","msgfmt")
OUTPUT_LIMITS={"raw-liblzma.a":8*1024**2,"development-prefix.tar":18*1024**2,"component-guest.json":256*1024}
NEGATIVE=("source_assembly_verified","all_required_inputs_verified","actual_complete_toolchain_source_verified",
          "actual_link_closure_verified","notice_completeness_verified","relink_verified","release_authorized",
          "development_prefix_promotion_authorized","target_execution_performed","target_link_probe_observed",
          "xz_archive_iconv_dependency_linked_verified","opaque_ffbuild_inputs_replaced")
TRUE=("source_stage_unchanged","prefix_unchanged","actual_target_recipe_executed","component_build_observed",
      "original_ffbuild_prefix_masked_for_xz","development_prefix_observed","raw_archive_byte_binding_verified")
def need(ok,msg):stage.need(ok,msg)
sha=common.sha
canonical=common.canonical
read=common.read
material=common.material

def dependency_identity(d,p,digest,stage_digest,revision):
    need(type(p) is dict and set(p)=={"schema","identity","components","files","readonly_mount_verified","downstream_component_link_proof_verified","release_authorized"} and
         p["schema"]=="fresh-ffbuild-merged-base-prefix-v1" and p["components"]==["libiconv","zlib"] and
         all(p[k] is False for k in ("readonly_mount_verified","downstream_component_link_proof_verified","release_authorized")),"exact base prefix fields")
    i=p["identity"];prefix.identity(i)
    need(sha(canonical(p))==digest and i["stage_manifest_sha256"]==stage_digest and i["producer_revision"]==revision,"base prefix identity")
    fields={"schema","source_group","source_artifact_id","source_artifact_sha256","stage_manifest_sha256","materialized_prefix_manifest_sha256",
            "zlib_dependency","iconv_dependency","same_run_base_dependency_intake_verified","actual_xz_mount_verified","xz_build_performed","actual_link_closure_verified","release_authorized"}
    need(type(d) is dict and set(d)==fields and d["schema"]=="fresh-xz-base-dependency-intake-v1" and d["source_group"] in (GROUP,stage.FOUNDATION_GROUP) and
         d["same_run_base_dependency_intake_verified"] is True and all(d[k] is False for k in ("actual_xz_mount_verified","xz_build_performed","actual_link_closure_verified","release_authorized")) and
         all(d[k]==i[k] for k in ("source_artifact_id","source_artifact_sha256","stage_manifest_sha256")) and d["materialized_prefix_manifest_sha256"]==digest,"exact base dependency intake")
    z=d["zlib_dependency"];iv=d["iconv_dependency"]
    need(type(z) is dict and z.get("schema")=="fresh-xz-zlib-dependency-intake-v1" and z.get("source_group")==d["source_group"] and
         all(z.get(k)==i[k] for k in ("source_artifact_id","source_artifact_sha256","stage_manifest_sha256")) and
         z["raw_zlib_archive_sha256"]==p["files"]["lib/libz.a"]["sha256"] and z.get("same_run_dependency_intake_verified") is True and
         all(z.get(k) is False for k in ("actual_xz_mount_verified","xz_build_performed","actual_link_closure_verified","release_authorized")),"zlib base witness")
    need(type(iv) is dict and set(iv)=={"iconv_artifact_id","iconv_artifact_sha256","iconv_candidate_receipt_sha256","iconv_development_prefix_sha256","raw_iconv_archive_digests"} and
         iv["raw_iconv_archive_digests"]=={"lib/"+n:p["files"]["lib/"+n]["sha256"] for n in target.ARCHIVES},"iconv base witness")
    ids=(i["source_artifact_id"],z["zlib_artifact_id"],iv["iconv_artifact_id"])
    need(all(type(n) is int and 0<n<10**18 for n in ids) and len(set(ids))==3,"base dependency artifact IDs")
    for row,role in ((z,"zlib"),(iv,"iconv")):
        for suffix in ("_artifact_sha256","_candidate_receipt_sha256","_development_prefix_sha256"):
            need(type(row[role+suffix]) is str and re.fullmatch("[0-9a-f]{64}",row[role+suffix]),"base dependency artifact digest")
    return i

def observe_mount(expected):
    with Path("/proc/self/mountinfo").open("r",encoding="utf-8") as f:raw=f.read(4*1024**2+1)
    return common.prefix_mount(raw,Path("/opt/ffbuild"),expected,base=True)

def tools(r,source):
    records=[]
    for name in TOOLS:
        p=Path(shutil.which(name,path=r.env["PATH"]) or "/nonexistent").resolve(strict=True)
        need(p.is_file() and os.access(p,os.X_OK) and str(p).startswith(("/usr/bin/","/bin/","/usr/local/bin/","/opt/ct-ng/bin/")),"generator tool "+name)
        version=common.generator_version(r.run([str(p),"--version"],source,cap=64*1024),name)
        records.append({"name":name,"path":str(p),"sha256":stage.sha_file(p),"version":version})
    return records

PHASES=("preflight","source_verify","base_prefix","copy_source","tool_context","original_recipe","capture","reverify","finalize")
REASONS={"exact base prefix fields":"base_prefix_fields","base prefix identity":"base_prefix_identity","exact base dependency intake":"base_dependency",
         "zlib base witness":"zlib_base","iconv base witness":"iconv_base","pinned xz pkg-config template mismatch":"xz_pc_template",
         "pinned xz pkg-config variables":"xz_pc_paths","unreviewed xz private flags":"xz_pc_private_flags","unexpected or missing exact prefix paths":"xz_install_paths"}
REASONS.update({"generator tool "+n:"generator_tool_"+n.replace("-","_") for n in TOOLS})
REASONS.update({"generator version "+n:"generator_version_"+n.replace("-","_") for n in TOOLS})
phase_now="preflight"
def phase(n):
    global phase_now
    need(n in PHASES,"fixed xz phase");phase_now=n
    print("RF_FRESH_XZ_PHASE "+n,file=sys.stderr,flush=True)
def reason(exc):
    if type(exc) is ValueError and len(exc.args)==1 and type(exc.args[0]) is str and exc.args[0] in REASONS:return REASONS[exc.args[0]]
    return existing.diag.reason(exc)

def run():
    phase("preflight");need(len(sys.argv)==3 and all(re.fullmatch("[0-9a-f]{64}",x) for x in sys.argv[1:]),"fixed xz arguments")
    existing.verify_boundary()
    digest,pd=sys.argv[1:];st=Path("/stage");ev=Path("/evidence");work=Path("/work");out=Path("/out")
    phase("source_verify");raw=read(ev/"staged.json",32*1024**2);m=stage.manifest.parse_manifest(raw,digest)
    def witness():return canonical(stage.manifest.verify(str(st),str(ev/"staged.json"),digest))
    before=witness();need(before==read(ev/"host-stage-verification.json",64*1024),"stage witness mismatch")
    phase("base_prefix");p=intake.load(read(ev/"prefix-manifest.json",128*1024));d=intake.load(read(ev/"dependency-intake.json",128*1024))
    ident=dependency_identity(d,p,pd,digest,m["recipe_revision"]);mount=observe_mount(p)
    phase("copy_source");copy,copied=common.copied_source(st,m,work,component="xz");source=copy/"sources/xz"
    scratch=work/"scratch";scratch.mkdir();r=existing.GuestRunner(scratch,out)
    phase("tool_context");upstream=read(Path("/runner/windows/fresh_ffbuild_iconv_run_stage.sh.txt"),2201)
    install=work/"install";need(not install.exists(),"fresh install required")
    context=target.target_context(r,source,install,os.environ,upstream)
    r.env.update(PKG_CONFIG_LIBDIR="/opt/ffbuild/lib/pkgconfig",PKG_CONFIG_PATH="",PKG_CONFIG_SYSROOT_DIR="")
    inv=tools(r,source)
    phase("original_recipe");recipe=copy/"recipes/25-xz.sh";need(sha(read(recipe,831))==RECIPE_SHA,"exact pinned XZ recipe")
    log=scratch/"recipe.log";r.run(["/bin/bash","-ex","-c",'source "$1"; ffbuild_dockerbuild',"_",str(recipe)],source,target=log,cap=8*1024**2)
    recipe_log={"stdout":material(log.read_bytes()),"stderr":material((scratch/"cmd.stderr").read_bytes()),"exit_code":0}
    phase("capture");root=install/"opt/ffbuild";data,excluded=prefix.capture(root,"xz")
    arc=target.archive_metadata(r,root/"lib/liblzma.a",source)
    rawlib=data["lib/liblzma.a"];need(sha(rawlib)==arc["sha256"] and prefix.read_regular(root/"lib/liblzma.a")==rawlib,"XZ raw archive changed")
    packed=prefix.pack("xz",ident,data,{"lib/liblzma.a":arc["sha256"]},excluded)
    (out/"raw-liblzma.a").write_bytes(rawlib);(out/"development-prefix.tar").write_bytes(packed)
    phase("reverify");need(witness()==before and observe_mount(p)==mount,"immutable source or base prefix changed")
    need(prefix.read_regular(root/"lib/liblzma.a")==rawlib and read(out/"raw-liblzma.a",8*1024**2)==rawlib,"XZ raw archive changed")
    rec={"schema":"fresh-xz-component-guest-v1","identity":ident,"stage_manifest_sha256":digest,"base_dependency":d,
         "prefix_mount":mount,"copied_source":copied,"original_recipe_sha256":RECIPE_SHA,"target_context":context,"generator_tools":inv,
         "original_recipe_log":recipe_log,"scratch_monitor":r.monitor_receipt(),"raw_archive":arc,"development_prefix_sha256":sha(packed),
         "files":{n:material(read(out/n,OUTPUT_LIMITS[n])) for n in ("raw-liblzma.a","development-prefix.tar")},
         **{k:True for k in TRUE},**{k:False for k in NEGATIVE}}
    phase("finalize");(out/"component-guest.json").write_bytes(canonical(rec))
    need(stage.size(out)<=32*1024**2,"output bound")
    subprocess.run(["tar","--format=ustar","-C",str(out),"-cf","-",*sorted(OUTPUT_LIMITS)],check=True,timeout=30,env=r.env)
if __name__=="__main__":
    try:run()
    except Exception as exc:
        print("RF_FRESH_XZ_REFUSED "+phase_now+" "+reason(exc),file=sys.stderr,flush=True)
        raise SystemExit("fresh_xz_component_guest_refused")
