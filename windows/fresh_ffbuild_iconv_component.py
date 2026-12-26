"""Same-run source -> pinned isolated libiconv component proof host."""
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import archive_compare
import fresh_ffbuild_source_consumer as intake
import fresh_ffbuild_iconv_guest as guest
import fresh_ffbuild_iconv_recipe as recipe
import fresh_ffbuild_iconv_bootstrap as boot
import fresh_ffbuild_component_host as host
import zlib_proof_boundary as boundary
import fresh_ffbuild_iconv_diagnostics as diag

current_phase="request"
last_docker=None
guest_observation=None
cleanup_failed=False
failed_docker_rc=None

def phase(value):
    global current_phase
    current_phase=value

OUT="fresh-ffbuild-iconv-component-out"
EVIDENCE=("staged.json","full-git-trees.json","libiconv.commit-body","libiconv.shallow",
          "libiconv-commit-metadata.json")
RUNNER_FILES=("fresh_ffbuild_source_stage.py","staged_source_manifest.py","fresh_ffbuild_source_consumer.py",
              "fresh_libiconv_index.py","fresh_ffbuild_iconv_guest.py","fresh_ffbuild_iconv_bootstrap.py",
              "fresh_ffbuild_iconv_recipe.py","fresh_ffbuild_iconv_run_stage.sh.txt","archive_compare.py","fresh_ffbuild_iconv_diagnostics.py")
NEGATIVE=("all_required_inputs_verified","source_assembly_verified","opaque_ffbuild_inputs_replaced",
          "complete_toolchain_source_verified","historical_binary_correspondence_verified","actual_link_closure_verified",
          "notice_completeness_verified","relink_verified","release_authorized",
          "raw_post_link_semantic_equivalence_verified","postprocess_promotion_authorized")
TRUE=("native_generator_c_may_have_executed","target_recipe_observed","source_stage_unchanged","component_build_completed")
GUEST_FIELDS={"schema","stage_manifest_sha256","source_tree_receipt_sha256","commit_metadata","complete_copied_source",
              "index","generator_tools","additional_generator_tool","target_context","generated_diff","recipe_sha256",
              "original_suffix_sha256","wrapper_sha256","postprocess_projection_sha256","target_log","postprocess_log",
              "scratch_monitor","archives","postprocess_tool_trace","postprocess_observations","postprocess_observer_wrapper_sha256","files",*NEGATIVE,*TRUE}

def need(ok,msg):intake.need(ok,msg)
def sha(b):return intake.sha(b)
def record(b):return {"bytes":len(b),"sha256":sha(b)}
def canonical(obj):return intake.stage.manifest.canonical_json(obj)
def load(b):return intake.load(b)

def log_record(x,cap):
    need(type(x) is dict and set(x)=={"stdout","stderr","exit_code"} and type(x["exit_code"]) is int and x["exit_code"]==0,"log record")
    total=0
    for k in ("stdout","stderr"):
        a=x[k]
        need(type(a) is dict and set(a)=={"bytes","sha256"} and type(a["bytes"]) is int and 0<=a["bytes"]<=cap and
             type(a["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",a["sha256"]),"log digest/length")
        if a["bytes"]==0:need(a["sha256"]==sha(b""),"empty log digest")
        total+=a["bytes"]
    need(total<=cap,"combined log cap")

def validate_archive(b,a):
    names=[x["name"] for x in archive_compare.parse_archive(b,sha(b))["members"]]
    need(a=={**record(b),"ordered_members":names,"coff_amd64_count":len(names)} and bool(names),"strict raw archive receipt")

def validate_diff(raw):
    doc=load(raw)
    need(type(doc) is dict and set(doc)=={"schema","before_count","after_count","changes"} and doc["schema"]=="fresh-libiconv-generated-path-diff-v1","generated diff schema")
    before,after=doc["before_count"],doc["after_count"]
    need(type(before) is int and type(after) is int and 0<before<=boot.MAX_NODES and 0<after<=boot.MAX_NODES,"generated diff counts")
    rows=doc["changes"];need(type(rows) is list and 0<len(rows)<=boot.MAX_NODES,"generated diff count")
    seen=[];delta=0
    for x in rows:
        need(type(x) is dict and set(x)=={"path","status","before","after"},"generated row schema")
        intake.stage.manifest.path_parts("sources/iconv/"+x["path"])
        need(".git" not in x["path"].split("/"),"unexpected VCS path")
        seen.append(x["path"]);a,b=x["before"],x["after"]
        need(a!=b and x["status"]==("added" if a is None else "deleted" if b is None else "modified"),"generated diff status")
        delta+=int(a is None)-int(b is None)
        for value in (a,b):
            if value is None:continue
            need(type(value) is dict and value["kind"] in ("file","directory","symlink"),"generated path type")
            fields={"kind","mode"}|({"bytes","sha256"} if value["kind"]!="directory" else set())|({"target"} if value["kind"]=="symlink" else set())
            need(set(value)==fields and type(value["mode"]) is int and 0<=value["mode"]<=0o777,"generated row mode")
            if value["kind"]!="directory":
                need(type(value["bytes"]) is int and 0<=value["bytes"]<=intake.stage.FILE_CAP and re.fullmatch("[0-9a-f]{64}",value["sha256"]),"generated row digest")
            if value["kind"]=="symlink":
                intake.stage.manifest.target_parts(value["target"]);data=value["target"].encode()
                need(value["bytes"]==len(data) and value["sha256"]==sha(data),"generated link digest")
    need(seen==sorted(set(seen)) and after==before+delta,"generated path order or count")
    return doc

# Exact paths of the three uutils multicall tools observed on the same
# pinned OCI image. Public autogen proof run51912875057, artifact17898109093:
# ZIP SHA256 8a242270dfd9b92dc43c2ee417574094bcf0d9ba19754c9a5fadb4f5e386cce8
# tools.json SHA256 254a9689be4c92c74af8df18bc4ec52c18138c52c1e731099fcf6c84a24e3b74.
# No generic /usr/lib allowance and no claim of historical binary equivalence.
UUTILS_TOOL_SHA="f84e76ea4da1e0c4e92254bd0d7dccdabe2c8b3098e734f27997dae3ee5d8e02"
UUTILS_TOOLS={n:("/usr/lib/cargo/bin/coreutils/"+n,UUTILS_TOOL_SHA,n+" (uutils coreutils) 0.10.0")
             for n in ("sort","chmod","touch")}

def validate_generator_record(n,r):
    need(type(r) is dict and set(r)=={"name","path","sha256","version"} and r["name"]==n and
         type(r["path"]) is str and all(32<=ord(c)<127 for c in r["path"]) and len(r["path"])<=512 and
         type(r["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",r["sha256"]),"generator tool record")
    path=r["path"]
    if n in UUTILS_TOOLS:
        need((path,r["sha256"],r["version"])==UUTILS_TOOLS[n],"generator uutils identity mismatch")
    else:
        need(path.startswith(("/usr/bin/","/bin/","/usr/local/bin/")),"generator tool path mismatch")
    need(r["version"] is None if n in ("sh","awk") else recipe.bounded_text(r["version"],512),"generator tool version")
    return r

def validate_scratch_monitor(row):
    fixed={"schema":"fresh-guest-scratch-monitor-v1","live_allocation_guard":"kernel_tmpfs_and_statvfs",
           "logical_scan_scope":"quiescent_before_after_drained_command","mount_caps":guest.LIVE_MOUNT_CAPS,
           "aggregate_allocated_cap":guest.LIVE_TOTAL_CAP,"quiescent_logical_cap":608*1024**2,
           "inherited_logical_cap":intake.stage.SCRATCH_CAP,"per_child_file_size_cap":intake.stage.FILE_CAP,
           "continuous_logical_byte_bound_verified":False}
    counters={"live_samples","quiescent_samples","peak_observed_allocated_bytes","drained_commands"}
    need(type(row) is dict and set(row)==set(fixed)|counters and canonical({k:row[k] for k in fixed})==canonical(fixed),
         "scratch monitor policy mismatch")
    need(all(type(row[k]) is int and 0<=row[k] for k in counters) and
         0<row["drained_commands"]<=row["live_samples"]<=100000 and row["quiescent_samples"]==2*row["drained_commands"] and
         row["peak_observed_allocated_bytes"]<=guest.LIVE_TOTAL_CAP,"scratch monitor observation mismatch")
    return row


def validate_guest(files,source_receipt,m,tree_receipt,metadata,stage_dir,runner):
    rec=load(files["component-guest.json"])
    validate_scratch_monitor(rec["scratch_monitor"])
    need(type(rec) is dict and set(rec)==GUEST_FIELDS and rec["schema"]=="fresh-libiconv-component-guest-v1","guest receipt schema")
    need(all(rec[k] is False for k in NEGATIVE) and all(rec[k] is True for k in TRUE),"unexpected completion claim")
    need(rec["stage_manifest_sha256"]==source_receipt["stage_manifest_sha256"] and
         rec["source_tree_receipt_sha256"]==sha(tree_receipt) and rec["commit_metadata"]==metadata,"guest source identity mismatch")
    expected=guest.expected_copy(m)
    need(rec["complete_copied_source"]=={"entries":len(expected),"sha256":sha(canonical(expected)),"complete_manifest_path_mode_hash_match":True},"copied source witness mismatch")
    local=dict(source_receipt["libiconv_index"]);local.pop("git_tool_sha256");local.pop("git_version")
    need(rec["index"]==local,"guest authentic Git index mismatch")
    mats={n:record(b) for n,b in files.items() if n!="component-guest.json"}
    need(rec["files"]==mats and rec["generated_diff"]==record(files["generated-diff.json"]),"guest material mismatch")
    diff=validate_diff(files["generated-diff.json"])
    need(diff["before_count"]==len(expected),"generated source baseline count mismatch")
    generated=dict(expected)
    for x in diff["changes"]:
        path=x["path"];need(generated.get(path)==x["before"],"generated diff before identity mismatch")
        if x["after"] is None:del generated[path]
        else:generated[path]=x["after"]
    need(len(generated)==diff["after_count"],"generated diff reconstructed count")
    for path,row in generated.items():
        if "/" in path:need(generated.get(path.rsplit("/",1)[0],{}).get("kind")=="directory","generated parent not directory")
    boot.validate_generated_links(generated)
    for path in ("configure","libcharset/configure","config.h.in","srclib/Makefile.gnulib","srclib/Makefile.in"):
        need(generated.get(path,{}).get("kind")=="file","required generated path absent")
    logs=load(files["bootstrap-log.json"])
    need(type(logs) is dict and set(logs)=={"stdout","stderr","argv","exit_code"} and logs["argv"]==["/bin/sh","-c","unset CC CFLAGS GMAKE; ./autogen.sh"],"original bootstrap command")
    log_record({k:logs[k] for k in ("stdout","stderr","exit_code")},boot.MAX_LOG)
    log_record(rec["target_log"],9*1024**2);log_record(rec["postprocess_log"],2*1024**2)
    inv=rec["generator_tools"]
    need(type(inv) is dict and set(inv)=={"tool_records","native_generator_compiler_target","versions_not_supported_recorded_as_null"} and
         inv["native_generator_compiler_target"]=="x86_64-linux-gnu" and inv["versions_not_supported_recorded_as_null"]==["sh","awk"],"generator context")
    need(type(inv["tool_records"]) is list and len(inv["tool_records"])==len(boot.TOOLS),"generator tool count")
    for n,r in zip(boot.TOOLS,inv["tool_records"],strict=True):
        validate_generator_record(n,r)
    recipe.validate_groff(rec["additional_generator_tool"])
    upstream=(runner/"windows/fresh_ffbuild_iconv_run_stage.sh.txt").read_bytes()
    recipe.validate_target_context(rec["target_context"],upstream)
    suffix,wrapper=recipe.recipe_suffix((stage_dir/"recipes/20-libiconv.sh").read_bytes())
    need(rec["recipe_sha256"]==recipe.RECIPE_SHA and rec["original_suffix_sha256"]==sha(suffix) and
         rec["wrapper_sha256"]==sha(wrapper) and rec["postprocess_projection_sha256"]==sha(recipe.postprocess_projection(upstream)),"exact recipe projection")
    need(type(rec["archives"]) is dict and set(rec["archives"])==set(recipe.ARCHIVES),"archive set")
    for n in recipe.ARCHIVES:
        a=rec["archives"][n];need(type(a) is dict and set(a)=={"raw","postprocess"},"archive roles")
        validate_archive(files["raw-"+n],a["raw"]);validate_archive(files["post-"+n],a["postprocess"])
        raw,post=a["raw"],a["postprocess"]
        need(raw["ordered_members"]==post["ordered_members"] and post["bytes"]<=raw["bytes"] and
             (post["bytes"]<raw["bytes"] or post["sha256"]==raw["sha256"]),"archive postprocess mismatch")
    need(rec["postprocess_observer_wrapper_sha256"]==sha(recipe.observed_projection(upstream)),"exact postprocess observation wrapper")
    need(rec["postprocess_observations"]==recipe.postprocess_observations(rec["postprocess_tool_trace"],rec["archives"]),"raw/post tool observation mismatch")
    return rec

def prefix_profile(group):
    return {intake.stage.BASE_GROUP:"libiconv_prefix",intake.stage.XZ_GROUP:"libiconv_prefix_xz",intake.stage.FOUNDATION_GROUP:"libiconv_prefix_foundation",intake.stage.LEAF_C_GROUP:"libiconv_prefix_leaf_c"}[group]

def verify_prefix_receipt(ident,pin,files,container,*,group=intake.stage.BASE_GROUP):
    need(group in (intake.stage.BASE_GROUP,intake.stage.XZ_GROUP,intake.stage.FOUNDATION_GROUP,intake.stage.LEAF_C_GROUP),"fixed iconv prefix source group")
    import fresh_ffbuild_prefix_bundle as prefix
    import fresh_ffbuild_zlib_prefix_guest as mask
    expected={**ident,"source_artifact_id":pin["id"],"source_artifact_sha256":pin["digest"],"stage_manifest_sha256":pin["manifest_sha256"]}
    prefix.identity(expected)
    need(container.get("component_profile")==prefix_profile(group) and
         container.get("bind_targets_readonly_rprivate")==sorted(("/stage","/evidence","/runner","/opt/ffbuild")) and
         type(container.get("writable_host_bind_count")) is int and container["writable_host_bind_count"]==0,"missing exact iconv prefix mask")
    witness=mask.validate_mask(files["prefix-mask.json"],expected,component="libiconv")
    digests={"lib/"+n:sha(files["raw-"+n]) for n in recipe.ARCHIVES}
    manifest,content=prefix.parse(files["development-prefix.tar"],"libiconv",expected,digests)
    for n in recipe.ARCHIVES:
        need(content["lib/"+n]==files["raw-"+n],"prefix archive differs from raw output")
    return {"development_prefix_manifest":manifest,"development_prefix_sha256":sha(files["development-prefix.tar"]),
            "prefix_mask_observation_sha256":sha(files["prefix-mask.json"]),
            "original_ffbuild_prefix_masked_for_libiconv":witness["guest_readonly_mount_observed"] and witness["empty"],
            "development_prefix_observed":True,"downstream_link_proof_verified":False,
            "postprocess_promotion_authorized":False}

def build_receipt(ident,pin,source,files,published,rec,container,tool,*,capture_prefix=False,group=intake.stage.BASE_GROUP):
    need(group==intake.stage.BASE_GROUP or (group in (intake.stage.XZ_GROUP,intake.stage.FOUNDATION_GROUP,intake.stage.LEAF_C_GROUP) and capture_prefix),"fixed iconv source group and scope")
    need(source.get("source_group")==group if group!=intake.stage.BASE_GROUP else source.get("source_group") is None,"iconv source group mismatch")
    name="rillframe-media-windows-iconv-candidate-"+ident["candidate_version"]+"-"+ident["producer_revision"]
    final={"schema":"fresh-ffbuild-libiconv-component-candidate-v1",**ident,"component":"libiconv+libcharset","artifact_name":name,
           "status":"LIBICONV_COMPONENTS_BUILT_NOT_LINKED_OR_RELEASED","source_artifact_id":pin["id"],
           "source_artifact_sha256":pin["digest"],"stage_manifest_sha256":pin["manifest_sha256"],
           "source_intake_sha256":sha(canonical(source)),"image_manifest":host.IMAGE.split("@",1)[1],"image_config":host.CONFIG,
           "runner_files":tool,"files":{n:record(b) for n,b in published.items()},"archives":rec["archives"],"postprocess_observations":rec["postprocess_observations"],
           "source_zip_bytes_verified":True,"same_run_build_consumed":True,"readonly_guest_mount_verified":True,
           "host_stage_unchanged":True,"guest_stage_verified_and_unchanged":True,"full_runtime_built":False,**{k:False for k in NEGATIVE}}
    if capture_prefix:
        final.update(schema="fresh-ffbuild-libiconv-component-candidate-v2",status="LIBICONV_RAW_DEVELOPMENT_PREFIX_BUILT_NOT_LINKED_OR_RELEASED",
                     **verify_prefix_receipt(ident,pin,files,container,group=group))
    if group!=intake.stage.BASE_GROUP:final["source_group"]=group
    return final


def build(work,cwd,ident,pin,raw,source,*,capture_prefix=False,group=intake.stage.BASE_GROUP):
    need(type(capture_prefix) is bool,"exact iconv prefix profile")
    need(group==intake.stage.BASE_GROUP or (group in (intake.stage.XZ_GROUP,intake.stage.FOUNDATION_GROUP,intake.stage.LEAF_C_GROUP) and capture_prefix),"fixed iconv source group and scope")
    need(source.get("source_group")==group if group!=intake.stage.BASE_GROUP else source.get("source_group") is None,"iconv source group mismatch")
    profile=prefix_profile(group) if capture_prefix else "libiconv"
    global last_docker,guest_observation,cleanup_failed,failed_docker_rc
    phase("prepare_evidence")
    need(source["status"]=="SOURCE_STAGE_AND_LOCAL_INDEX_VERIFIED_NOT_BUILT" and
         all(source.get(k)==v for k,v in ident.items()) and source["source_artifact_id"]==pin["id"] and
         source["source_artifact_sha256"]==pin["digest"] and source["stage_manifest_sha256"]==pin["manifest_sha256"] and
         all(source[k] is True for k in ("source_zip_bytes_verified","source_group_materialized_verified","libiconv_authentic_index_reconstruction_verified","source_stage_unchanged_after_index")),"unverified same-run intake")
    stage=work/"stage";manifest=work/"staged.json";evidence=work/"evidence";evidence.mkdir()
    zipped=intake.unzip(raw,pin);del raw
    materials={n:zipped[n] for n in EVIDENCE};del zipped
    before=canonical(intake.stage.manifest.verify(str(stage),str(manifest),pin["manifest_sha256"]))
    materials["host-stage-verification.json"]=before
    if capture_prefix:
        import fresh_ffbuild_prefix_bundle as prefix
        prefix_id={**ident,"source_artifact_id":pin["id"],"source_artifact_sha256":pin["digest"],"stage_manifest_sha256":pin["manifest_sha256"]}
        prefix.identity(prefix_id)
        materials["prefix-identity.json"]=canonical(prefix_id)
        mask_root=work/"empty-prefix";mask_root.mkdir()
    need(materials["staged.json"]==manifest.read_bytes(),"manifest mismatch")
    for n,b in materials.items():(evidence/n).write_bytes(b)
    phase("prepare_runner")
    runner=work/"runner";(runner/"windows").mkdir(parents=True)
    tool={}
    for n in RUNNER_FILES+(("fresh_ffbuild_prefix_bundle.py","fresh_ffbuild_zlib_prefix_guest.py") if capture_prefix else ()):
        b=boundary.read_regular(cwd/"windows"/n,512*1024);p=runner/"windows"/n;p.write_bytes(b);tool[n]=record(b)
    need(shutil.disk_usage(work).free>=12*1024**3,"hosted disk floor")
    d=host.Docker(work);last_docker=d
    phase("image_manifest")
    oci=d.run(["manifest","inspect",host.IMAGE],60);host.check_oci(oci)
    phase("image_pull")
    d.run(["pull","--platform","linux/amd64",host.IMAGE],300)
    phase("image_verify")
    need(d.run(["image","inspect","--format","{{.Id}}",host.IMAGE],30).decode().strip()==host.CONFIG,"image config identity")
    need(d.run(["image","inspect","--format","{{.Architecture}}/{{.Os}}",host.IMAGE],30).decode().strip()=="amd64/linux","image platform")
    size=d.run(["image","inspect","--format","{{.Size}}",host.IMAGE],30).decode().strip()
    need(size.isdigit() and 0<int(size)<=host.IMAGE_CAP and shutil.disk_usage(work).free>=2*1024**3,"image/disk cap")
    user=f"{os.getuid()}:{os.getgid()}";need(os.getuid()>0 and os.getgid()>0,"nonroot runner")
    args=["create","--pull","never","--platform","linux/amd64","--network","none","--read-only","--cap-drop","ALL",
          "--security-opt","no-new-privileges","--log-driver","none","--ipc","private","--user",user,"--memory","2g","--cpus","2","--pids-limit","128"]
    for target,options in boundary.TMPFS.items():args+=["--tmpfs",target+":"+options]
    for src,dst in ((stage,"/stage"),(evidence,"/evidence"),(runner,"/runner")):args+=["--mount",host.bind(src,dst)]
    if capture_prefix:args+=["--mount",host.bind(mask_root,"/opt/ffbuild")]
    args+=["--entrypoint","/usr/bin/python3",host.IMAGE,"-B","/runner/windows/fresh_ffbuild_iconv_guest.py",pin["manifest_sha256"]]
    if capture_prefix:args.append({"libiconv_prefix_xz":"capture-prefix-base-xz","libiconv_prefix_foundation":"capture-prefix-foundation","libiconv_prefix_leaf_c":"capture-prefix-leaf-c","libiconv_prefix":"capture-prefix"}[profile])
    phase("container_create")
    cid=d.run(args,30).decode().strip();need(re.fullmatch("[0-9a-f]{64}",cid),"exact container ID")
    try:
        phase("container_inspect")
        container=boundary.exact_boundary(host.strict_json(d.run(["inspect",cid],30)),cid,host.CONFIG,user,stage,evidence,runner,pin["manifest_sha256"],profile=profile,prefix_root=mask_root if capture_prefix else None)
        phase("guest_execute")
        try:
            output=d.run(["start","-a",cid],600,boundary.MAX_STREAM)
        except Exception:
            # Snapshot bounded stdout/stderr metadata before another Docker
            # command overwrites the shared files. No raw text is emitted.
            failed_docker_rc=d.last_returncode
            guest_observation=diag.capture_guest(work,failed_docker_rc)
            try:
                observed=d.run(["inspect","--format","{{.State.Status}}/{{.State.ExitCode}}",cid],30)
                guest_observation["container_exit_code"]=diag.observe_exit(observed)
            except Exception:
                pass
            raise
        guest_observation=diag.capture_guest(work,d.last_returncode)
        phase("guest_exit")
        # Preserve the existing exact success gate; additionally bind observed
        # stopped status for diagnostics. No guest outcome inferred from CLI.
        result=d.run(["inspect","--format","{{.State.Status}}/{{.State.ExitCode}}",cid],30)
        guest_observation["container_exit_code"]=diag.observe_exit(result)
        need(guest_observation["container_exit_code"]==0,"iconv container exit")
    except Exception:
        if failed_docker_rc is None and current_phase!="guest_execute":
            failed_docker_rc=d.last_returncode
        try:d.cleanup(cid)
        except Exception:cleanup_failed=True
        raise
    else:
        phase("container_cleanup")
        try:d.cleanup(cid)
        except Exception:
            cleanup_failed=True
            raise
    phase("output_verify")
    files=boundary.parse_output(output,profile=profile)
    phase("stage_reverify")
    after=canonical(intake.stage.manifest.verify(str(stage),str(manifest),pin["manifest_sha256"]))
    need(before==after,"host stage changed")
    for n,b in materials.items():need(boundary.read_regular(evidence/n,len(b))==b,"evidence changed")
    for n,r in tool.items():need(record(boundary.read_regular(runner/"windows"/n,512*1024))==r,"guest runner changed")
    phase("result_validate")
    m=intake.stage.manifest.parse_manifest(materials["staged.json"],pin["manifest_sha256"])
    rec=validate_guest(files,source,m,materials["full-git-trees.json"],load(materials["libiconv-commit-metadata.json"]),stage,runner)
    published={**files,"source-intake.json":canonical(source),"container-boundary.json":canonical(container),
               "oci-manifest.json":oci,"stage-post-verify.json":after}
    if capture_prefix:need(mask_root.is_dir() and not mask_root.is_symlink() and not any(mask_root.iterdir()),"host empty prefix mask changed")
    final=build_receipt(ident,pin,source,files,published,rec,container,tool,capture_prefix=capture_prefix,group=group)
    published["receipt.json"]=canonical(final)
    need(sum(map(len,published.values()))<=36*1024**2,"component artifact bound")
    phase("result_move")
    out=cwd/OUT;out.mkdir(exist_ok=False)
    for n,b in published.items():
        with (out/n).open("xb") as f:f.write(b)
    return final

def main():
    phase("request")
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux","hosted proof only")
    ident,pin=intake.request_identity(os.environ)
    selection=os.environ.get("CAPTURE_ICONV_PREFIX","false");need(selection in ("true","false"),"exact iconv prefix profile")
    group=intake.stage.source_group_from_env(os.environ)
    need(group==intake.stage.BASE_GROUP or (group in (intake.stage.XZ_GROUP,intake.stage.FOUNDATION_GROUP,intake.stage.LEAF_C_GROUP) and selection=="true"),"fixed iconv source group and scope")
    phase("artifact_download")
    token=os.environ.pop("GH_TOKEN","");raw=intake.download(ident,pin,token);del token
    tmp=Path(os.environ["RUNNER_TEMP"]);intake.stage.no_symlink_chain(tmp)
    need(shutil.disk_usage(tmp).free>=13*1024**3,"initial disk floor")
    with tempfile.TemporaryDirectory(prefix="fresh-iconv-component-",dir=tmp) as d:
        cwd=Path.cwd();work=Path(d)
        phase("prepare_group")
        source=intake.prepare_group(raw,ident,pin,cwd,work,group=group)
        result=build(work,cwd,ident,pin,raw,source,capture_prefix=selection=="true",group=group)
        print(canonical({"artifact_name":result["artifact_name"],"status":result["status"],"release_authorized":False}).decode().strip())
if __name__=="__main__":
    try:main()
    except Exception as exc:
        # Only a fixed, bounded diagnostic object. No raw exception or
        # command logs, paths, source content, credentials or signed URLs.
        import sys
        rc=failed_docker_rc if failed_docker_rc is not None else (last_docker.last_returncode if last_docker is not None else None)
        if current_phase=="guest_execute" and guest_observation is not None:rc=guest_observation["docker_cli_exit_code"]
        print(canonical(diag.failure(current_phase,diag.reason(exc),guest_observation,cleanup_failed,rc)).decode().strip(),file=sys.stderr,flush=True)
        raise SystemExit("fresh_iconv_component_refused")
