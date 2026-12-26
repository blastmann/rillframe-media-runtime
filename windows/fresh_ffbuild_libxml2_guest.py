"""Fixed same-run XML2 recipe and raw development-prefix proof; no target execution."""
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

RECIPE_SHA=stage.LEAF_C_COMPONENTS[1]["recipe_sha256"]
GROUP=stage.LEAF_C_GROUP
TOOLS=common.TOOL_NAMES
OUTPUT_LIMITS={"raw-libxml2.a":8*1024**2,"development-prefix.tar":18*1024**2,"component-guest.json":256*1024}
NEGATIVE=("source_assembly_verified","all_required_inputs_verified","actual_complete_toolchain_source_verified",
          "actual_link_closure_verified","notice_completeness_verified","relink_verified","release_authorized",
          "development_prefix_promotion_authorized","target_execution_performed","target_link_probe_observed",
          "libxml2_archive_iconv_dependency_linked_verified","libxml2_archive_zlib_dependency_linked_verified","libxml2_archive_xz_dependency_linked_verified","opaque_ffbuild_inputs_replaced")
TRUE=("source_stage_unchanged","prefix_unchanged","actual_target_recipe_executed","component_build_observed",
      "original_ffbuild_prefix_masked_for_libxml2","development_prefix_observed","raw_archive_byte_binding_verified")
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
            "zlib_dependency","iconv_dependency","same_run_base_dependency_intake_verified","actual_libxml2_mount_verified","libxml2_build_performed","actual_link_closure_verified","release_authorized"}
    need(type(d) is dict and set(d)==fields and d["schema"]=="fresh-libxml2-base-dependency-intake-v1" and d["source_group"]==GROUP and
         d["same_run_base_dependency_intake_verified"] is True and all(d[k] is False for k in ("actual_libxml2_mount_verified","libxml2_build_performed","actual_link_closure_verified","release_authorized")) and
         all(d[k]==i[k] for k in ("source_artifact_id","source_artifact_sha256","stage_manifest_sha256")) and d["materialized_prefix_manifest_sha256"]==digest,"exact base dependency intake")
    z=d["zlib_dependency"];iv=d["iconv_dependency"]
    need(type(z) is dict and z.get("schema")=="fresh-libxml2-zlib-dependency-intake-v1" and z.get("source_group")==d["source_group"] and
         all(z.get(k)==i[k] for k in ("source_artifact_id","source_artifact_sha256","stage_manifest_sha256")) and
         z["raw_zlib_archive_sha256"]==p["files"]["lib/libz.a"]["sha256"] and z.get("same_run_dependency_intake_verified") is True and
         all(z.get(k) is False for k in ("actual_libxml2_mount_verified","libxml2_build_performed","actual_link_closure_verified","release_authorized")),"zlib base witness")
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
         "zlib base witness":"zlib_base","iconv base witness":"iconv_base","pinned libxml2 static metadata":"libxml2_pc_template","XML2 configured feature mismatch":"libxml2_configured_feature","XML2 unexpected XZ feature":"libxml2_unexpected_xz","XML2 effective macro mismatch":"libxml2_effective_macro_mismatch","XML2 configured header structure":"libxml2_header_structure","XML2 effective macro receipt":"libxml2_macro_receipt",
         "pinned libxml2 pkg-config variables":"libxml2_pc_paths","unreviewed libxml2 private flags":"libxml2_pc_private_flags","unexpected or missing exact prefix paths":"libxml2_install_paths"}
REASONS.update({"generator tool "+n:"generator_tool_"+n.replace("-","_") for n in TOOLS})
REASONS.update({"generator version "+n:"generator_version_"+n.replace("-","_") for n in TOOLS})
phase_now="preflight"
def phase(n):
    global phase_now
    need(n in PHASES,"fixed libxml2 phase");phase_now=n
    print("RF_FRESH_LIBXML2_PHASE "+n,file=sys.stderr,flush=True)
def reason(exc):
    if type(exc) is ValueError and len(exc.args)==1 and type(exc.args[0]) is str and exc.args[0] in REASONS:return REASONS[exc.args[0]]
    return existing.diag.reason(exc)

# Pinned generated header template Git blob f7ed8a93703f613ea21ecfbde622bbe92e878ddf.
# Structural checks are supplemental: the effective macro state comes from
# actual target GCC preprocessing of the generated installed header.
FEATURE_MACROS={"LIBXML_ICONV_ENABLED":"1","LIBXML_ICU_ENABLED":"0","LIBXML_ZLIB_ENABLED":"0"}
FORBIDDEN_MACROS={"LIBXML_XZ_ENABLED","LIBXML_LZMA_ENABLED"}
HEADER_GUARD="__XML_VERSION_H__"
PROBE_SOURCE=b"#include <libxml/xmlversion.h>\n"
PROBE_ARGS=("-E","-dM","-nostdinc","-I","/work/install/opt/ffbuild/include/libxml2","-x","c","-")
PROBE_CAP=1024**2

def structural_features(raw):
    need(type(raw) is bytes and 0<len(raw)<=512*1024 and b"\0" not in raw,"XML2 configured header bound")
    text=raw.decode("utf-8","strict").replace("\r\n","\n")
    stack=[];seen={};guard=0;includes=[]
    for line in text.splitlines():
        match=re.match(r"^\s*#\s*([A-Za-z_]+)\b(.*)$",line)
        if not match:continue
        action,arg=match[1],match[2].strip()
        if action in ("if","ifdef","ifndef"):stack.append((action,arg))
        elif action in ("elif","else"):
            need(bool(stack),"XML2 conditional directive mismatch");stack[-1]=(action,arg)
        elif action=="endif":
            need(bool(stack),"XML2 conditional directive mismatch");stack.pop()
        elif action in ("define","undef"):
            name=re.match(r"[A-Za-z_][A-Za-z0-9_]*",arg)
            if not name:continue
            name=name[0]
            if name==HEADER_GUARD:
                need(action=="define" and arg==HEADER_GUARD and stack==[("ifndef",HEADER_GUARD)],"XML2 header guard mismatch")
                guard+=1
            if name in FORBIDDEN_MACROS:raise ValueError("XML2 unexpected XZ feature")
            if name in FEATURE_MACROS:
                need(action=="define" and arg==name and name not in seen and stack==[("ifndef",HEADER_GUARD),("if",FEATURE_MACROS[name])],"XML2 configured feature mismatch")
                seen[name]=FEATURE_MACROS[name]
        elif action=="include":includes.append(arg)
    need(not stack and guard==1 and seen==FEATURE_MACROS and includes==["<libxml/xmlexports.h>"],"XML2 configured header structure")
    return True

def effective_macros(raw):
    need(type(raw) is bytes and 0<len(raw)<=PROBE_CAP and b"\0" not in raw,"XML2 preprocessor output bound")
    result={}
    for line in raw.decode("utf-8","strict").splitlines():
        m=re.match(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)(.*)$",line)
        if not m or m[1] not in set(FEATURE_MACROS)|FORBIDDEN_MACROS:continue
        need(m[1] not in result and not m[2].strip(),"XML2 invalid effective macro")
        result[m[1]]=""
    need(result=={"LIBXML_ICONV_ENABLED":""},"XML2 effective macro mismatch")
    return result

def compiler(context):
    rows=[x for x in context["target_tool_records"] if x["name"]==target.PREFIX+"gcc"]
    need(len(rows)==1,"XML2 target compiler identity")
    row=rows[0]
    target.tool_record(row,target.PREFIX+"gcc",re.escape("/opt/ct-ng/bin/"+target.PREFIX+"gcc"))
    need(row["sha256"]==target.KNOWN_TOOLS["gcc"],"XML2 pinned compiler checksum")
    return row

def observe_features(r,source,root,data,context):
    need(root==Path("/work/install/opt/ffbuild"),"XML2 fixed preprocessor include root")
    header=data["include/libxml2/libxml/xmlversion.h"];structural_features(header)
    row=compiler(context);path=Path(row["path"])
    need(stage.sha_file(path)==row["sha256"],"XML2 pinned compiler checksum")
    probe=r.scratch/"xml-features-probe.c";probe.write_bytes(PROBE_SOURCE)
    for name in ("xmlversion.h","xmlexports.h"):
        rel="include/libxml2/libxml/"+name
        need(prefix.read_regular(root/rel)==data[rel],"XML2 preprocessor header changed")
    raw=r.run([row["path"],*PROBE_ARGS],source,stdin=probe,cap=PROBE_CAP)
    need(read(probe,len(PROBE_SOURCE))==PROBE_SOURCE and stage.sha_file(path)==row["sha256"],"XML2 preprocessor input/tool changed")
    for name in ("xmlversion.h","xmlexports.h"):
        rel="include/libxml2/libxml/"+name
        need(prefix.read_regular(root/rel)==data[rel],"XML2 preprocessor header changed")
    return {"schema":"fresh-libxml2-effective-macros-v1","compiler":row,"arguments":list(PROBE_ARGS),
            "probe_source":material(PROBE_SOURCE),"stdout":material(raw),"observed_definitions":effective_macros(raw),
            "stdout_retained":False,"stdout_independently_rehashed":False,"target_execution_performed":False}

def configured_features(raw,preprocessor,context):
    structural_features(raw)
    need(type(preprocessor) is dict and set(preprocessor)=={"schema","compiler","arguments","probe_source","stdout","observed_definitions","stdout_retained","stdout_independently_rehashed","target_execution_performed"} and
         preprocessor["schema"]=="fresh-libxml2-effective-macros-v1" and preprocessor["compiler"]==compiler(context) and
         preprocessor["arguments"]==list(PROBE_ARGS) and preprocessor["probe_source"]==material(PROBE_SOURCE) and
         preprocessor["observed_definitions"]=={"LIBXML_ICONV_ENABLED":""} and
         all(preprocessor[k] is False for k in ("stdout_retained","stdout_independently_rehashed","target_execution_performed")),"XML2 effective macro receipt")
    out=preprocessor["stdout"]
    need(type(out) is dict and set(out)=={"bytes","sha256"} and type(out["bytes"]) is int and 0<out["bytes"]<=PROBE_CAP and
         type(out["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",out["sha256"]),"XML2 bounded preprocessor observation")
    return {"xmlversion_header":material(raw),"iconv_enabled":True,"zlib_enabled":False,"icu_enabled":False,
            "xz_feature_declared":False,"effective_macro_state_observed":True}

def run():
    phase("preflight");need(len(sys.argv)==3 and all(re.fullmatch("[0-9a-f]{64}",x) for x in sys.argv[1:]),"fixed libxml2 arguments")
    existing.verify_boundary()
    digest,pd=sys.argv[1:];st=Path("/stage");ev=Path("/evidence");work=Path("/work");out=Path("/out")
    phase("source_verify");raw=read(ev/"staged.json",32*1024**2);m=stage.manifest.parse_manifest(raw,digest)
    def witness():return canonical(stage.manifest.verify(str(st),str(ev/"staged.json"),digest))
    before=witness();need(before==read(ev/"host-stage-verification.json",64*1024),"stage witness mismatch")
    phase("base_prefix");p=intake.load(read(ev/"prefix-manifest.json",128*1024));d=intake.load(read(ev/"dependency-intake.json",128*1024))
    ident=dependency_identity(d,p,pd,digest,m["recipe_revision"]);mount=observe_mount(p)
    phase("copy_source");copy,copied=common.copied_source(st,m,work,component="libxml2");source=copy/"sources/libxml2"
    scratch=work/"scratch";scratch.mkdir();r=existing.GuestRunner(scratch,out)
    phase("tool_context");upstream=read(Path("/runner/windows/fresh_ffbuild_iconv_run_stage.sh.txt"),2201)
    install=work/"install";need(not install.exists(),"fresh install required")
    context=target.target_context(r,source,install,os.environ,upstream)
    r.env.update(PKG_CONFIG_LIBDIR="/opt/ffbuild/lib/pkgconfig",PKG_CONFIG_PATH="",PKG_CONFIG_SYSROOT_DIR="")
    inv=tools(r,source)
    phase("original_recipe");recipe=copy/"recipes/25-libxml2.sh";need(sha(read(recipe,4096))==RECIPE_SHA,"exact pinned XML2 recipe")
    log=scratch/"recipe.log";r.run(["/bin/bash","-ex","-c",'source "$1"; ffbuild_dockerbuild',"_",str(recipe)],source,target=log,cap=8*1024**2)
    recipe_log={"stdout":material(log.read_bytes()),"stderr":material((scratch/"cmd.stderr").read_bytes()),"exit_code":0}
    phase("capture");root=install/"opt/ffbuild";data,excluded=prefix.capture(root,"libxml2")
    pp=observe_features(r,source,root,data,context)
    feature=configured_features(data["include/libxml2/libxml/xmlversion.h"],pp,context)
    config_log=material(read(source/"config.log",8*1024**2))
    arc=target.archive_metadata(r,root/"lib/libxml2.a",source)
    rawlib=data["lib/libxml2.a"];need(sha(rawlib)==arc["sha256"] and prefix.read_regular(root/"lib/libxml2.a")==rawlib,"XML2 raw archive changed")
    packed=prefix.pack("libxml2",ident,data,{"lib/libxml2.a":arc["sha256"]},excluded)
    (out/"raw-libxml2.a").write_bytes(rawlib);(out/"development-prefix.tar").write_bytes(packed)
    phase("reverify");need(witness()==before and observe_mount(p)==mount,"immutable source or base prefix changed")
    after_data,after_excluded=prefix.capture(root,"libxml2")
    need(after_data==data and after_excluded==excluded and read(out/"raw-libxml2.a",8*1024**2)==rawlib,"XML2 raw prefix changed")
    rec={"schema":"fresh-libxml2-component-guest-v1","identity":ident,"stage_manifest_sha256":digest,"base_dependency":d,
         "prefix_mount":mount,"configured_features":feature,"effective_macro_observation":pp,"config_log":config_log,"copied_source":copied,"original_recipe_sha256":RECIPE_SHA,"target_context":context,"generator_tools":inv,
         "original_recipe_log":recipe_log,"scratch_monitor":r.monitor_receipt(),"raw_archive":arc,"development_prefix_sha256":sha(packed),
         "files":{n:material(read(out/n,OUTPUT_LIMITS[n])) for n in ("raw-libxml2.a","development-prefix.tar")},
         **{k:True for k in TRUE},**{k:False for k in NEGATIVE}}
    phase("finalize");(out/"component-guest.json").write_bytes(canonical(rec))
    need(stage.size(out)<=32*1024**2,"output bound")
    subprocess.run(["tar","--format=ustar","-C",str(out),"-cf","-",*sorted(OUTPUT_LIMITS)],check=True,timeout=30,env=r.env)
if __name__=="__main__":
    try:run()
    except Exception as exc:
        print("RF_FRESH_LIBXML2_REFUSED "+phase_now+" "+reason(exc),file=sys.stderr,flush=True)
        raise SystemExit("fresh_libxml2_component_guest_refused")
