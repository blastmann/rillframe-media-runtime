"""Exact XML2 candidate consumes authenticated same-run zlib+iconv raw prefix."""
from __future__ import annotations
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import fresh_ffbuild_libpng_component as prior
import fresh_ffbuild_source_consumer as intake
import fresh_ffbuild_prefix_bundle as prefix
import fresh_ffbuild_libxml2_dependency as dependency
import fresh_ffbuild_libxml2_guest as guest
import fresh_ffbuild_iconv_component as iconv
import fresh_ffbuild_iconv_recipe as target
import fresh_ffbuild_component_host as host
import zlib_proof_boundary as boundary
OUT="fresh-ffbuild-libxml2-component-out"
RUNNER_FILES=prior.RUNNER_FILES+("fresh_ffbuild_libxml2_guest.py",)
FIELDS={"schema","identity","stage_manifest_sha256","base_dependency","prefix_mount","configured_features","effective_macro_observation","config_log","copied_source","original_recipe_sha256",
        "target_context","generator_tools","original_recipe_log","scratch_monitor","raw_archive","development_prefix_sha256","files",*guest.TRUE,*guest.NEGATIVE}
def need(ok,msg):intake.need(ok,msg)
sha=guest.sha
canonical=guest.canonical
material=guest.material

def failure(raw):
    p=None;r=None
    for line in raw.splitlines(keepends=True):
        if not line.startswith((b"RF_FRESH_LIBXML2_PHASE ",b"RF_FRESH_LIBXML2_REFUSED ")):continue
        try:parts=line[:-1].decode("ascii").split(" ") if line.endswith(b"\n") else []
        except UnicodeError:parts=[]
        if parts and parts[0]=="RF_FRESH_LIBXML2_PHASE" and len(parts)==2 and parts[1] in guest.PHASES and r is None and guest.PHASES.index(parts[1])==(0 if p is None else guest.PHASES.index(p)+1):p=parts[1]
        elif parts and parts[0]=="RF_FRESH_LIBXML2_REFUSED" and len(parts)==3 and parts[1]==p and r is None and parts[2] in set(guest.REASONS.values())|guest.existing.diag.ERRORS:r=parts[2]
        else:return {"status":"INVALID","phase":None,"reason":None}
    return {"status":"OBSERVED" if p else "NOT_OBSERVED","phase":p,"reason":r}

def validate_guest(files,ident,source_pin,dep,pm,witness,m,runner):
    need(set(files)==set(guest.OUTPUT_LIMITS),"XML2 output set")
    r=intake.load(files["component-guest.json"])
    need(type(r) is dict and set(r)==FIELDS and r["schema"]=="fresh-libxml2-component-guest-v1","XML2 guest schema")
    need(all(r[k] is True for k in guest.TRUE) and all(r[k] is False for k in guest.NEGATIVE),"XML2 guest completion claims")
    expected_i=dependency.zdep.zlib.prefix_identity(ident,source_pin)
    need(r["identity"]==pm["identity"]==expected_i and r["stage_manifest_sha256"]==source_pin["manifest_sha256"] and canonical(r["base_dependency"])==canonical(dep),"XML2 source/dependency identity")
    guest.dependency_identity(dep,pm,sha(canonical(pm)),source_pin["manifest_sha256"],m["recipe_revision"])
    mount=r["prefix_mount"]
    need(type(mount) is dict and type(mount.get("mount_id")) is int and 0<mount["mount_id"]<2**31 and
         canonical(mount)==canonical({"mount_id":mount["mount_id"],"mount_target":"/opt/ffbuild","guest_readonly_mount_observed":True,"prefix_witness":witness}),"XML2 mount receipt")
    entries=guest.common.selected_entries(m,component="libxml2")
    rec=canonical(intake.stage.manifest.manifest_from_entries(m["recipe_revision"],entries))
    need(r["copied_source"]=={"sha256":sha(rec),"entries":len(entries),"complete_copy_verified":True} and r["original_recipe_sha256"]==guest.RECIPE_SHA,"XML2 copied source/recipe")
    target.validate_target_context(r["target_context"],(runner/"windows/fresh_ffbuild_iconv_run_stage.sh.txt").read_bytes())
    inv=r["generator_tools"];need(type(inv) is list and len(inv)==len(guest.TOOLS),"XML2 tool count")
    for n,row in zip(guest.TOOLS,inv,strict=True):
        need(type(row) is dict and type(row.get("path")) is str and row["path"].startswith(("/usr/bin/","/bin/","/usr/local/bin/","/opt/ct-ng/bin/")),"XML2 tool path")
        target.tool_record(row,n,r"/(?:usr/bin|bin|usr/local/bin|opt/ct-ng/bin)/[A-Za-z0-9_.+-]+")
    iconv.log_record(r["original_recipe_log"],8*1024**2)
    iconv.validate_scratch_monitor(r["scratch_monitor"])
    raw=files["raw-libxml2.a"];iconv.validate_archive(raw,r["raw_archive"])
    pm2,contents=prefix.parse(files["development-prefix.tar"],"libxml2",expected_i,{"lib/libxml2.a":sha(raw)})
    need(r["configured_features"]==guest.configured_features(contents["include/libxml2/libxml/xmlversion.h"],r["effective_macro_observation"],r["target_context"]),"XML2 actual configured feature receipt")
    record=r["config_log"]
    need(type(record) is dict and set(record)=={"bytes","sha256"} and type(record["bytes"]) is int and 0<record["bytes"]<=8*1024**2 and type(record["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",record["sha256"]),"XML2 config log observation")
    need(contents["lib/libxml2.a"]==raw and r["development_prefix_sha256"]==sha(files["development-prefix.tar"]),"XML2 raw archive/prefix bytes")
    need(r["files"]=={n:material(b) for n,b in files.items() if n!="component-guest.json"},"XML2 material set")
    return r,pm2

def candidate_receipt(ident,source_pin,zpin,ipin,dep,tools,declared,pm2,r):
    final={"schema":"fresh-ffbuild-libxml2-component-candidate-v1",**ident,"component":"libxml2","source_group":dep["source_group"],
           "artifact_name":"rillframe-media-windows-leaf-c-libxml2-candidate-"+ident["candidate_version"]+"-"+ident["producer_revision"],
           "status":"XML2_RAW_DEVELOPMENT_PREFIX_BUILT_NOT_TARGET_LINKED_OR_RELEASED",
           "source_artifact_id":source_pin["id"],"source_artifact_sha256":source_pin["digest"],"stage_manifest_sha256":source_pin["manifest_sha256"],
           "zlib_artifact_id":zpin["id"],"zlib_artifact_sha256":zpin["digest"],"iconv_artifact_id":ipin["id"],"iconv_artifact_sha256":ipin["digest"],
           "image_manifest":host.IMAGE.split("@",1)[1],"image_config":host.CONFIG,"runner_files":tools,
           "files":{n:material(b) for n,b in declared.items()},"development_prefix_manifest":pm2,"raw_archive":r["raw_archive"],
           "source_zip_bytes_verified":True,"same_run_base_prefix_verified":True,"readonly_guest_mount_verified":True,"full_runtime_built":False,
           **{k:True for k in guest.TRUE},**{k:False for k in guest.NEGATIVE}}
    return final

def build(work,cwd,ident,source_pin,zpin,ipin,source,dep,pm,witness):
    stage=work/"stage";manifest=work/"staged.json";prefix_root=work/"base-prefix"
    before=prefix.verify_materialized_base(prefix_root,pm);pd=sha(canonical(pm))
    need(before["manifest_sha256"]==pd and shutil.disk_usage(work).free>=12*1024**3,"XML2 hosted scratch or prefix bound")
    ev=work/"evidence";ev.mkdir();evidence={"staged.json":manifest.read_bytes(),"host-stage-verification.json":witness,
                                        "prefix-manifest.json":canonical(pm),"dependency-intake.json":canonical(dep)}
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
    args+=["--entrypoint","/usr/bin/python3",host.IMAGE,"-B","/runner/windows/fresh_ffbuild_libxml2_guest.py",source_pin["manifest_sha256"],pd]
    cid=d.run(args,30).decode().strip();need(re.fullmatch("[0-9a-f]{64}",cid),"exact container ID")
    try:
        container=boundary.exact_boundary(host.strict_json(d.run(["inspect",cid],30)),cid,host.CONFIG,user,stage,ev,runner,source_pin["manifest_sha256"],profile="libxml2",prefix_root=prefix_root,prefix_digest=pd)
        try:output=d.run(["start","-a",cid],600,boundary.MAX_STREAM)
        except Exception:
            try:observed=failure(boundary.read_regular(work/"command.err",1024**2))
            except Exception:observed={"status":"NOT_OBSERVED","phase":None,"reason":None}
            print(canonical({"schema":"fresh-libxml2-component-failure-v1","guest":observed,"docker_cli_exit_code":d.last_returncode,"release_authorized":False}).decode().strip(),file=sys.stderr)
            raise
        need(d.run(["inspect","--format","{{.State.ExitCode}}",cid],30).decode().strip()=="0","component container exit")
    except Exception:
        try:d.cleanup(cid)
        except Exception:print("fresh_libxml2_container_cleanup_failed",file=sys.stderr)
        raise
    else:d.cleanup(cid)
    files=boundary.parse_output(output,profile="libxml2")
    after=canonical(intake.stage.manifest.verify(str(stage),str(manifest),source_pin["manifest_sha256"]))
    need(after==witness and prefix.verify_materialized_base(prefix_root,pm)==before,"immutable source/base prefix changed")
    for n,b in evidence.items():need(boundary.read_regular(ev/n,len(b))==b,"guest evidence changed")
    for n,r in tools.items():need(material(boundary.read_regular(runner/"windows"/n,512*1024))==r,"guest runner changed")
    m=intake.stage.manifest.parse_manifest(evidence["staged.json"],source_pin["manifest_sha256"])
    r,pm2=validate_guest(files,ident,source_pin,dep,pm,before,m,runner)
    declared={**files,"source-intake.json":canonical(source),"dependency-intake.json":canonical(dep),"prefix-manifest.json":canonical(pm),
              "container-boundary.json":canonical(container),"oci-manifest.json":oci,"stage-post-verify.json":after,"prefix-post-verify.json":canonical(before)}
    final=candidate_receipt(ident,source_pin,zpin,ipin,dep,tools,declared,pm2,r)
    declared["receipt.json"]=canonical(final);need(sum(map(len,declared.values()))<=35*1024**2,"XML2 artifact bound")
    out=cwd/OUT;out.mkdir(exist_ok=False)
    for n,b in declared.items():
        with (out/n).open("xb") as f:f.write(b)
    return final

def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux","hosted proof only")
    ident,sp,zp,ip=dependency.request_identity(os.environ)
    token=os.environ.pop("GH_TOKEN","");raw=intake.download(ident,sp,token);zraw=dependency.zdep.download(ident,zp,token);iraw=dependency.download_iconv(ident,ip,token);del token
    tmp=Path(os.environ["RUNNER_TEMP"]);intake.stage.no_symlink_chain(tmp);need(shutil.disk_usage(tmp).free>=13*1024**3,"initial disk floor")
    with tempfile.TemporaryDirectory(prefix="fresh-libxml2-component-",dir=tmp) as d:
        work=Path(d);cwd=Path.cwd()
        group=intake.stage.source_group_from_env(os.environ)
        source=intake.prepare_group(raw,ident,sp,cwd,work,group=group)
        zipped=intake.unzip(raw,sp);del raw
        tr=zipped["full-git-trees.json"];metadata=intake.load(zipped["libiconv-commit-metadata.json"]);del zipped
        m=intake.stage.manifest.parse_manifest((work/"staged.json").read_bytes(),sp["manifest_sha256"])
        witness=canonical(intake.stage.manifest.verify(str(work/"stage"),str(work/"staged.json"),sp["manifest_sha256"]))
        pm,dep=dependency.prepare(zraw,iraw,ident,sp,zp,ip,source,witness,m,tr,metadata,work/"stage",cwd,work/"base-prefix");del zraw,iraw
        final=build(work,cwd,ident,sp,zp,ip,source,dep,pm,witness)
        print(canonical({"artifact_name":final["artifact_name"],"status":final["status"],"release_authorized":False}).decode().strip())
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("fresh_libxml2_component_refused")
