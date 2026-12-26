"""Hosted same-run LCMS2 component candidate; exact matrix names, nonrelease."""
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import fresh_ffbuild_libpng_component as prior
import fresh_ffbuild_component_host as host
import fresh_ffbuild_source_consumer as intake
import fresh_ffbuild_prefix_bundle as prefix
import fresh_ffbuild_iconv_component as iconv
import fresh_ffbuild_iconv_recipe as target
import fresh_ffbuild_lcms2_guest as guest
import fresh_ffbuild_zlib_prefix_guest as mask
import fresh_ffbuild_zlib_component as zlib
import zlib_proof_boundary as boundary
import fresh_ffbuild_meson_diagnostics as meson_diag

OUT="fresh-ffbuild-lcms2-component-out"
# Explicit portable metadata-only public artifact; raw GPL plugin builds
# remain in bounded job-owned scratch and are never uploaded.
PUBLIC_LIMITS={"component-guest.json":256*1024,"source-intake.json":128*1024,
               "container-boundary.json":64*1024,"oci-manifest.json":1024**2,
               "stage-post-verify.json":64*1024,"receipt.json":512*1024}
RUNNER_FILES=prior.RUNNER_FILES+("fresh_ffbuild_lcms2_guest.py","fresh_ffbuild_zlib_prefix_guest.py","zlib_proof_boundary.py","fresh_ffbuild_meson_diagnostics.py")
FIELDS={"schema","component","identity","stage_manifest_sha256","prefix_mount","plugin_notice_materials","copied_source","original_recipe_sha256",
        "target_context","extra_toolchain","generator_tools","original_recipe_log","scratch_monitor","raw_archives","development_prefix_sha256","files",*guest.TRUE,*guest.NEGATIVE}
need=intake.need
sha=guest.sha
canonical=guest.canonical
material=guest.material

def candidate_name(component,ident):
    guest.spec(component)
    return "rillframe-media-windows-leaf-c-"+component+"-metadata-candidate-"+ident["candidate_version"]+"-"+ident["producer_revision"]

def group_identity(env):
    need(env.get("RILLFRAME_SOURCE_GROUP")==intake.stage.LEAF_C_GROUP,"exact LCMS2 source group")
    return intake.request_identity(env)

def validate_guest_metadata(component,r,ident,pin,m,cwd):
    row=guest.spec(component);names=row["planned_output_names"]
    need(type(r) is dict and set(r)==FIELDS and r["schema"]=="fresh-lcms2-component-guest-v1" and r["component"]==component,"leaf guest schema")
    need(all(r[k] is True for k in guest.TRUE) and all(r[k] is False for k in guest.NEGATIVE),"leaf guest claims")
    i=zlib.prefix_identity(ident,pin)
    need(r["identity"]==i and r["stage_manifest_sha256"]==pin["manifest_sha256"],"leaf source identity")
    mask.validate_mask(canonical(r["prefix_mount"]),i,component=component)
    need(r["plugin_notice_materials"]==guest.notice_materials(m),"LCMS2 notice candidate material binding")
    entries=guest.selected_entries(m,component)
    expected=canonical(intake.stage.manifest.manifest_from_entries(m["recipe_revision"],entries))
    need(r["copied_source"]=={"sha256":sha(expected),"entries":len(entries),"complete_copy_verified":True} and r["original_recipe_sha256"]==row["recipe_sha256"],"leaf copied source/recipe")
    target.validate_target_context(r["target_context"],(cwd/"windows/fresh_ffbuild_iconv_run_stage.sh.txt").read_bytes())
    extra=r["extra_toolchain"]
    need(component=="lcms2" and type(extra) is dict and set(extra)=={"path","bytes","sha256","complete_toolchain_source_verified"} and extra["path"]=="/cross.meson" and type(extra["bytes"]) is int and 0<extra["bytes"]<=64*1024 and re.fullmatch("[0-9a-f]{64}",extra["sha256"]) and extra["complete_toolchain_source_verified"] is False,"LCMS2 toolchain record")
    inv=r["generator_tools"];need(type(inv) is list and len(inv)==len(guest.TOOLS[component]),"leaf tool count")
    for n,rec in zip(guest.TOOLS[component],inv,strict=True):
        target.tool_record(rec,n,r"/(?:usr/bin|bin|usr/local/bin)/[A-Za-z0-9_.+-]+")
    iconv.log_record(r["original_recipe_log"],8*1024**2)
    iconv.validate_scratch_monitor(r["scratch_monitor"])
    need(type(r["raw_archives"]) is dict and set(r["raw_archives"])==set(names),"exact leaf raw archive names")
    return i

def checked_material(row,maximum):
    need(type(row) is dict and set(row)=={"bytes","sha256"} and type(row["bytes"]) is int and
         0<row["bytes"]<=maximum and type(row["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",row["sha256"]),"LCMS2 bounded material metadata")
    return row

def validate_metadata_manifest(r,pm,i):
    names=boundary.LCMS_ARCHIVES
    raw_files=r["files"];expected_names={"raw-"+n for n in names}|{"development-prefix.tar"}
    need(type(raw_files) is dict and set(raw_files)==expected_names,"LCMS2 exact raw material observations")
    for n,v in raw_files.items():checked_material(v,boundary.LEAF_LIMITS["lcms2"][n])
    need(r["development_prefix_sha256"]==raw_files["development-prefix.tar"]["sha256"],"LCMS2 prefix TAR metadata")
    need(type(pm) is dict and set(pm)=={"schema","component","identity","archive_role","files","raw_archive_digests","payload_bytes","excluded_install_entry_count","development_paths_only",*prefix.FALSE_FIELDS} and
         pm["schema"]=="fresh-ffbuild-development-prefix-v1" and pm["component"]=="lcms2" and pm["identity"]==i and pm["archive_role"]=="raw_install" and
         pm["development_paths_only"] is True and all(pm[k] is False for k in prefix.FALSE_FIELDS),"LCMS2 exact prefix metadata")
    prefix.profile("lcms2",pm["files"]);total=0
    for n,row in pm["files"].items():
        need(type(row) is dict and set(row)=={"bytes","sha256","mode"} and type(row["mode"]) is int and row["mode"]==0o644,"LCMS2 prefix metadata mode")
        checked_material({k:v for k,v in row.items() if k!="mode"},64*1024 if n.endswith(".pc") else prefix.MAX_FILE)
        total+=row["bytes"]
    need(type(pm["payload_bytes"]) is int and pm["payload_bytes"]==total and total<=prefix.MAX_PAYLOAD and
         type(pm["excluded_install_entry_count"]) is int and 0<=pm["excluded_install_entry_count"]<=prefix.MAX_SCAN,"LCMS2 bounded metadata counts")
    need(pm["raw_archive_digests"]=={"lib/"+n:raw_files["raw-"+n]["sha256"] for n in names},"LCMS2 exact archive digest metadata")
    for n in names:
        a=r["raw_archives"][n]
        need(type(a) is dict and set(a)=={"bytes","sha256","ordered_members","coff_amd64_count"} and
             {k:a[k] for k in ("bytes","sha256")}==raw_files["raw-"+n] and
             {k:pm["files"]["lib/"+n][k] for k in ("bytes","sha256")}==raw_files["raw-"+n],"LCMS2 raw archive metadata binding")
        members=a["ordered_members"]
        need(type(members) is list and 0<len(members)<=1024 and type(a["coff_amd64_count"]) is int and a["coff_amd64_count"]==len(members) and
             all(type(v) is str and 0<len(v)<=512 and all(32<=ord(c)<127 for c in v) and "/" not in v and chr(92) not in v for v in members),"LCMS2 archive member metadata")
    return pm

def validate_public_metadata(files,ident,pin,m,cwd):
    need(set(files)==set(PUBLIC_LIMITS),"LCMS2 public metadata member set")
    need(all(type(b) is bytes and 0<len(b)<=PUBLIC_LIMITS[n] for n,b in files.items()),"LCMS2 public metadata bound")
    r=intake.load(files["component-guest.json"]);i=validate_guest_metadata("lcms2",r,ident,pin,m,cwd)
    receipt=intake.load(files["receipt.json"])
    pm=validate_metadata_manifest(r,receipt["development_prefix_manifest"],i)
    return r,pm

def validate_guest(component,files,ident,pin,m,cwd):
    row=guest.spec(component);names=row["planned_output_names"]
    need(set(files)==set(boundary.LEAF_LIMITS[component]),"exact leaf candidate outputs")
    r=intake.load(files["component-guest.json"]);i=validate_guest_metadata(component,r,ident,pin,m,cwd)
    raw={n:files["raw-"+n] for n in names}
    for n,b in raw.items():iconv.validate_archive(b,r["raw_archives"][n])
    pm,data=prefix.parse(files["development-prefix.tar"],component,i,{"lib/"+n:sha(b) for n,b in raw.items()})
    need(all(data["lib/"+n]==b for n,b in raw.items()) and r["development_prefix_sha256"]==sha(files["development-prefix.tar"]),"leaf raw prefix binding")
    need(r["files"]=={n:material(b) for n,b in files.items() if n!="component-guest.json"},"leaf material set")
    validate_metadata_manifest(r,pm,i)
    return r,pm

def validate_boundary(component,container,digest):
    # Aggregate validates sanitized exact shape; the candidate job independently
    # inspects the real not-yet-started container before it executes.
    need(type(container) is dict,"leaf boundary shape")
    cid=container.get("container_id");user=container.get("nonroot_user")
    need(type(cid) is str and re.fullmatch("[0-9a-f]{64}",cid) and type(user) is str and re.fullmatch("[1-9][0-9]*:[1-9][0-9]*",user),"leaf container identity")
    expected={"schema":"zlib-container-boundary-v2","container_id":cid,"image_config":host.CONFIG,"nonroot_user":user,
              "network_mode":"none","readonly_root":True,"privileged":False,"cap_drop":["ALL"],"no_new_privileges":True,
              "log_driver":"none","memory_bytes":2*1024**3,"nano_cpus":2_000_000_000,"pids_limit":128,"tmpfs":boundary.TMPFS,
              "bind_targets_readonly_rprivate":["/evidence","/opt/ffbuild","/runner","/stage"],"writable_host_bind_count":0,
              "expected_stage_manifest_sha256":digest,"component_profile":component}
    need(canonical(container)==canonical(expected),"leaf bounded host receipt")

def make_receipt(component,ident,pin,declared,tools,r,pm):
    return {"schema":"fresh-ffbuild-lcms2-component-candidate-v1",**ident,"component":component,"source_group":intake.stage.LEAF_C_GROUP,
            "artifact_name":candidate_name(component,ident),"status":"LCMS2_METADATA_ONLY_RAW_BUILD_OBSERVED_NOT_DISTRIBUTED_OR_RELEASED",
            "source_artifact_id":pin["id"],"source_artifact_sha256":pin["digest"],"stage_manifest_sha256":pin["manifest_sha256"],
            "image_manifest":host.IMAGE.split("@",1)[1],"image_config":host.CONFIG,"runner_files":tools,
            "files":{n:material(b) for n,b in declared.items()},"raw_material_observations":r["files"],"development_prefix_manifest":pm,"raw_archives":r["raw_archives"],"plugin_notice_materials":r["plugin_notice_materials"],
            "source_zip_bytes_verified":True,"readonly_guest_mount_verified":True,"full_runtime_built":False,
            "in_job_raw_bytes_validated":True,"raw_payload_uploaded":False,"aggregate_independent_raw_rehash_verified":False,
            **{k:True for k in guest.TRUE},**{k:False for k in guest.NEGATIVE}}

def build(component,work,cwd,ident,pin,source,m,witness):
    guest.spec(component)
    stage=work/"stage";manifest=work/"staged.json";prefix_root=work/"empty-prefix";prefix_root.mkdir()
    need(shutil.disk_usage(work).free>=12*1024**3,"leaf hosted scratch")
    ev=work/"evidence";ev.mkdir();evidence={"staged.json":manifest.read_bytes(),"host-stage-verification.json":witness,
                                          "prefix-identity.json":canonical(zlib.prefix_identity(ident,pin))}
    for n,b in evidence.items():(ev/n).write_bytes(b)
    runner=work/"runner";(runner/"windows").mkdir(parents=True);tools={}
    for n in RUNNER_FILES:
        b=boundary.read_regular(cwd/"windows"/n,512*1024);(runner/"windows"/n).write_bytes(b);tools[n]=material(b)
    d=host.Docker(work);oci=d.run(["manifest","inspect",host.IMAGE],60);host.check_oci(oci)
    d.run(["pull","--platform","linux/amd64",host.IMAGE],300)
    need(d.run(["image","inspect","--format","{{.Id}}",host.IMAGE],30).decode().strip()==host.CONFIG,"image config identity")
    need(d.run(["image","inspect","--format","{{.Architecture}}/{{.Os}}",host.IMAGE],30).decode().strip()=="amd64/linux","image platform")
    size=d.run(["image","inspect","--format","{{.Size}}",host.IMAGE],30).decode().strip()
    need(size.isdigit() and 0<int(size)<=host.IMAGE_CAP and shutil.disk_usage(work).free>=2*1024**3,"image/disk bound")
    user=f"{os.getuid()}:{os.getgid()}";need(os.getuid()>0 and os.getgid()>0,"nonroot runner")
    args=["create","--pull","never","--platform","linux/amd64","--network","none","--read-only","--cap-drop","ALL",
          "--security-opt","no-new-privileges","--log-driver","none","--ipc","private","--user",user,"--memory","2g","--cpus","2","--pids-limit","128"]
    for n,opts in boundary.TMPFS.items():args+=["--tmpfs",n+":"+opts]
    for src,dst in ((stage,"/stage"),(ev,"/evidence"),(runner,"/runner"),(prefix_root,"/opt/ffbuild")):args+=["--mount",host.bind(src,dst)]
    args+=["--entrypoint","/usr/bin/python3",host.IMAGE,"-B","/runner/windows/fresh_ffbuild_lcms2_guest.py",component,pin["manifest_sha256"]]
    cid=d.run(args,30).decode().strip();need(re.fullmatch("[0-9a-f]{64}",cid),"exact container ID")
    try:
        container=boundary.exact_boundary(host.strict_json(d.run(["inspect",cid],30)),cid,host.CONFIG,user,stage,ev,runner,pin["manifest_sha256"],profile=component,prefix_root=prefix_root)
        validate_boundary(component,container,pin["manifest_sha256"])
        try:output=d.run(["start","-a",cid],600,boundary.MAX_STREAM)
        except Exception:
            # Sanitized, closed phase names and codes only; no raw logs.
            p=None;reason=None;raw=b""
            try:
                raw=boundary.read_regular(work/"command.err",1024**2)
                for line in raw.splitlines():
                    if line.startswith(b"RF_FRESH_LCMS2_PHASE "):
                        value=line.removeprefix(b"RF_FRESH_LCMS2_PHASE ").decode("ascii")
                        if value in guest.PHASES:p=value
                    elif line.startswith(b"RF_FRESH_LCMS2_REFUSED "):
                        a,b=line.removeprefix(b"RF_FRESH_LCMS2_REFUSED ").decode("ascii").split(" ")
                        if a==p and b in set(guest.FAILURES.values())|guest.existing.diag.ERRORS:reason=b
            except Exception:p=reason=None
            print(canonical({"schema":"fresh-lcms2-component-failure-v2","component":component,"phase":p,"reason":reason,"docker_cli_exit_code":d.last_returncode,"meson_detail":meson_diag.from_stderr(raw,component) if p=="original_recipe" and reason=="bounded_command_failed" else None,"release_authorized":False}).decode().strip(),file=sys.stderr)
            raise
        need(d.run(["inspect","--format","{{.State.ExitCode}}",cid],30).decode().strip()=="0","component container exit")
    finally:d.cleanup(cid)
    files=boundary.parse_output(output,profile=component)
    after=canonical(intake.stage.manifest.verify(str(stage),str(manifest),pin["manifest_sha256"]))
    need(after==witness and not any(prefix_root.iterdir()) and not prefix_root.is_symlink(),"immutable source/empty prefix changed")
    for n,b in evidence.items():need(boundary.read_regular(ev/n,len(b))==b,"guest evidence changed")
    for n,r in tools.items():need(material(boundary.read_regular(runner/"windows"/n,512*1024))==r,"guest runner changed")
    r,pm=validate_guest(component,files,ident,pin,m,cwd)
    declared={"component-guest.json":files["component-guest.json"],"source-intake.json":canonical(source),"container-boundary.json":canonical(container),"oci-manifest.json":oci,"stage-post-verify.json":after}
    final=make_receipt(component,ident,pin,declared,tools,r,pm);declared["receipt.json"]=canonical(final)
    need(set(declared)==set(PUBLIC_LIMITS) and all(0<len(b)<=PUBLIC_LIMITS[n] for n,b in declared.items()),"LCMS2 metadata-only artifact bound")
    out=cwd/OUT;out.mkdir(exist_ok=False)
    for n,b in declared.items():
        with (out/n).open("xb") as f:f.write(b)
    return final

def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux","hosted proof only")
    component="lcms2";guest.spec(component)
    ident,pin=group_identity(os.environ);token=os.environ.pop("GH_TOKEN","");raw=intake.download(ident,pin,token);del token
    tmp=Path(os.environ["RUNNER_TEMP"]);intake.stage.no_symlink_chain(tmp);need(shutil.disk_usage(tmp).free>=13*1024**3,"initial disk floor")
    with tempfile.TemporaryDirectory(prefix="fresh-lcms2-component-",dir=tmp) as d:
        work=Path(d);cwd=Path.cwd()
        source=intake.prepare_group(raw,ident,pin,cwd,work,group=intake.stage.LEAF_C_GROUP);del raw
        m=intake.stage.manifest.parse_manifest((work/"staged.json").read_bytes(),pin["manifest_sha256"])
        witness=canonical(intake.stage.manifest.verify(str(work/"stage"),str(work/"staged.json"),pin["manifest_sha256"]))
        final=build(component,work,cwd,ident,pin,source,m,witness)
        print(canonical({"artifact_name":final["artifact_name"],"status":final["status"],"release_authorized":False}).decode().strip())

if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("fresh_lcms2_component_refused")
