"""Hosted same-run leaf-A component candidate; exact matrix names, nonrelease."""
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
import fresh_ffbuild_leaf_a_guest as guest
import fresh_ffbuild_zlib_prefix_guest as mask
import fresh_ffbuild_zlib_component as zlib
import zlib_proof_boundary as boundary
import fresh_ffbuild_meson_diagnostics as meson_diag

OUT="fresh-ffbuild-leaf-a-component-out"
RUNNER_FILES=prior.RUNNER_FILES+("fresh_ffbuild_leaf_a_guest.py","fresh_ffbuild_zlib_prefix_guest.py","zlib_proof_boundary.py","fresh_ffbuild_meson_diagnostics.py")
FIELDS={"schema","component","identity","stage_manifest_sha256","prefix_mount","copied_source","original_recipe_sha256",
        "target_context","extra_toolchain","zstd_overlay","generator_tools","original_recipe_log","scratch_monitor","raw_archives","development_prefix_sha256","files",*guest.TRUE,*guest.NEGATIVE}
need=intake.need
sha=guest.sha
canonical=guest.canonical
material=guest.material

def candidate_name(component,ident):
    guest.spec(component)
    return "rillframe-media-windows-leaf-a-"+component+"-candidate-"+ident["candidate_version"]+"-"+ident["producer_revision"]

def group_identity(env):
    need(env.get("RILLFRAME_SOURCE_GROUP")==intake.stage.LEAF_A_GROUP,"exact leaf-A source group")
    return intake.request_identity(env)

def validate_guest(component,files,ident,pin,m,cwd):
    row=guest.spec(component);names=row["planned_output_names"]
    need(set(files)==set(boundary.LEAF_LIMITS[component]),"exact leaf candidate outputs")
    r=intake.load(files["component-guest.json"])
    need(type(r) is dict and set(r)==FIELDS and r["schema"]=="fresh-leaf-a-component-guest-v1" and r["component"]==component,"leaf guest schema")
    need(all(r[k] is True for k in guest.TRUE) and all(r[k] is False for k in guest.NEGATIVE),"leaf guest claims")
    i=zlib.prefix_identity(ident,pin)
    need(r["identity"]==i and r["stage_manifest_sha256"]==pin["manifest_sha256"],"leaf source identity")
    mask.validate_mask(canonical(r["prefix_mount"]),i,component=component)
    entries=guest.selected_entries(m,component)
    expected=canonical(intake.stage.manifest.manifest_from_entries(m["recipe_revision"],entries))
    need(r["copied_source"]=={"sha256":sha(expected),"entries":len(entries),"complete_copy_verified":True} and r["original_recipe_sha256"]==row["recipe_sha256"],"leaf copied source/recipe")
    target.validate_target_context(r["target_context"],(cwd/"windows/fresh_ffbuild_iconv_run_stage.sh.txt").read_bytes())
    extra=r["extra_toolchain"]
    if component in ("brotli","zstd","fribidi"):
        expected_path="/cross.meson" if component=="fribidi" else "/toolchain.cmake"
        need(type(extra) is dict and set(extra)=={"path","bytes","sha256","complete_toolchain_source_verified"} and extra["path"]==expected_path and type(extra["bytes"]) is int and 0<extra["bytes"]<=64*1024 and re.fullmatch("[0-9a-f]{64}",extra["sha256"]) and extra["complete_toolchain_source_verified"] is False,"leaf toolchain record")
    else:need(extra is None,"unexpected CMake toolchain")
    overlay=r["zstd_overlay"]
    if component=="zstd":
        # Source-stage exact original file identity and retained recipe's literal sed.
        orig=next(e for e in entries if e["path"]=="sources/zstd/build/cmake/CMakeLists.txt")
        need(overlay==guest.ZSTD_OVERLAY and overlay["before"]=={"bytes":orig["bytes"],"sha256":orig["sha256"]},"zstd exact pinned overlay material")
    else:need(overlay is None,"unexpected recipe overlay")
    inv=r["generator_tools"];need(type(inv) is list and len(inv)==len(guest.TOOLS[component]),"leaf tool count")
    for n,rec in zip(guest.TOOLS[component],inv,strict=True):
        target.tool_record(rec,n,r"/(?:usr/bin|bin|usr/local/bin)/[A-Za-z0-9_.+-]+")
    iconv.log_record(r["original_recipe_log"],8*1024**2)
    iconv.validate_scratch_monitor(r["scratch_monitor"])
    need(type(r["raw_archives"]) is dict and set(r["raw_archives"])==set(names),"exact leaf raw archive names")
    raw={n:files["raw-"+n] for n in names}
    for n,b in raw.items():iconv.validate_archive(b,r["raw_archives"][n])
    pm,data=prefix.parse(files["development-prefix.tar"],component,i,{"lib/"+n:sha(b) for n,b in raw.items()})
    need(all(data["lib/"+n]==b for n,b in raw.items()) and r["development_prefix_sha256"]==sha(files["development-prefix.tar"]),"leaf raw prefix binding")
    need(r["files"]=={n:material(b) for n,b in files.items() if n!="component-guest.json"},"leaf material set")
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
    return {"schema":"fresh-ffbuild-leaf-a-component-candidate-v1",**ident,"component":component,"source_group":intake.stage.LEAF_A_GROUP,
            "artifact_name":candidate_name(component,ident),"status":"LEAF_A_RAW_DEVELOPMENT_PREFIX_BUILT_NOT_TARGET_LINKED_OR_RELEASED",
            "source_artifact_id":pin["id"],"source_artifact_sha256":pin["digest"],"stage_manifest_sha256":pin["manifest_sha256"],
            "image_manifest":host.IMAGE.split("@",1)[1],"image_config":host.CONFIG,"runner_files":tools,
            "files":{n:material(b) for n,b in declared.items()},"development_prefix_manifest":pm,"raw_archives":r["raw_archives"],
            "source_zip_bytes_verified":True,"readonly_guest_mount_verified":True,"full_runtime_built":False,
            **{k:True for k in guest.TRUE},**{k:False for k in guest.NEGATIVE}}

def failure_observation(raw,component,returncode):
    phase=None;reason=None;details=[]
    try:
        need(type(raw) is bytes and len(raw)<=1024**2,"fixed leaf failure byte bound")
        for line in raw.splitlines():
            if line.startswith(b"RF_FRESH_LEAF_A_PHASE "):
                value=line.removeprefix(b"RF_FRESH_LEAF_A_PHASE ").decode("ascii")
                if value in guest.PHASES:phase=value
            elif line.startswith(b"RF_FRESH_LEAF_A_REFUSED "):
                a,b=line.removeprefix(b"RF_FRESH_LEAF_A_REFUSED ").decode("ascii").split(" ")
                if a==phase and b in set(guest.FAILURES.values())|guest.existing.diag.ERRORS:reason=b
            elif line.startswith(guest.FRIBIDI_DETAIL_MARK):
                data=line.removeprefix(guest.FRIBIDI_DETAIL_MARK)
                try:
                    need(len(data)<=256,"fixed recipe detail bound")
                    details.append(host.strict_json(data))
                except Exception:details.append(None)
    except Exception:phase=reason=None;details=[]
    detail=None
    if component=="fribidi" and phase=="original_recipe" and reason=="bounded_command_failed" and len(details)==1:
        item=details[0]
        if (type(item) is dict and set(item)=={"step","recipe_exit_code","observed_hint"} and item["step"] in guest.FRIBIDI_STEPS and
            item["observed_hint"] in guest.FRIBIDI_HINTS and (item["recipe_exit_code"] is None or type(item["recipe_exit_code"]) is int and 1<=item["recipe_exit_code"]<=255)):
            detail=item
    return {"schema":"fresh-leaf-a-component-failure-v3","component":component,"phase":phase,"reason":reason,"docker_cli_exit_code":returncode,"fribidi_detail":detail,"meson_detail":meson_diag.from_stderr(raw,component) if phase=="original_recipe" and reason=="bounded_command_failed" else None,"release_authorized":False}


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
    args+=["--entrypoint","/usr/bin/python3",host.IMAGE,"-B","/runner/windows/fresh_ffbuild_leaf_a_guest.py",component,pin["manifest_sha256"]]
    cid=d.run(args,30).decode().strip();need(re.fullmatch("[0-9a-f]{64}",cid),"exact container ID")
    try:
        container=boundary.exact_boundary(host.strict_json(d.run(["inspect",cid],30)),cid,host.CONFIG,user,stage,ev,runner,pin["manifest_sha256"],profile=component,prefix_root=prefix_root)
        validate_boundary(component,container,pin["manifest_sha256"])
        try:output=d.run(["start","-a",cid],600,boundary.MAX_STREAM)
        except Exception:
            # Closed phase/status observations only, never raw guest logs.
            try:raw=boundary.read_regular(work/"command.err",1024**2)
            except Exception:raw=b""
            print(canonical(failure_observation(raw,component,d.last_returncode)).decode().strip(),file=sys.stderr)
            raise
        need(d.run(["inspect","--format","{{.State.ExitCode}}",cid],30).decode().strip()=="0","component container exit")
    finally:d.cleanup(cid)
    files=boundary.parse_output(output,profile=component)
    after=canonical(intake.stage.manifest.verify(str(stage),str(manifest),pin["manifest_sha256"]))
    need(after==witness and not any(prefix_root.iterdir()) and not prefix_root.is_symlink(),"immutable source/empty prefix changed")
    for n,b in evidence.items():need(boundary.read_regular(ev/n,len(b))==b,"guest evidence changed")
    for n,r in tools.items():need(material(boundary.read_regular(runner/"windows"/n,512*1024))==r,"guest runner changed")
    r,pm=validate_guest(component,files,ident,pin,m,cwd)
    declared={**files,"source-intake.json":canonical(source),"container-boundary.json":canonical(container),"oci-manifest.json":oci,"stage-post-verify.json":after}
    final=make_receipt(component,ident,pin,declared,tools,r,pm);declared["receipt.json"]=canonical(final)
    need(sum(map(len,declared.values()))<=35*1024**2,"leaf artifact bound")
    out=cwd/OUT;out.mkdir(exist_ok=False)
    for n,b in declared.items():
        with (out/n).open("xb") as f:f.write(b)
    return final

def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux","hosted proof only")
    component=os.environ.get("LEAF_COMPONENT");guest.spec(component)
    ident,pin=group_identity(os.environ);token=os.environ.pop("GH_TOKEN","");raw=intake.download(ident,pin,token);del token
    tmp=Path(os.environ["RUNNER_TEMP"]);intake.stage.no_symlink_chain(tmp);need(shutil.disk_usage(tmp).free>=13*1024**3,"initial disk floor")
    with tempfile.TemporaryDirectory(prefix="fresh-leaf-a-component-",dir=tmp) as d:
        work=Path(d);cwd=Path.cwd()
        source=intake.prepare_group(raw,ident,pin,cwd,work,group=intake.stage.LEAF_A_GROUP);del raw
        m=intake.stage.manifest.parse_manifest((work/"staged.json").read_bytes(),pin["manifest_sha256"])
        witness=canonical(intake.stage.manifest.verify(str(work/"stage"),str(work/"staged.json"),pin["manifest_sha256"]))
        final=build(component,work,cwd,ident,pin,source,m,witness)
        print(canonical({"artifact_name":final["artifact_name"],"status":final["status"],"release_authorized":False}).decode().strip())

if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("fresh_leaf_a_component_refused")
