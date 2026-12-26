"""Same-run isolated libpng component candidate; no runtime or release."""
from __future__ import annotations
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import archive_compare
import fresh_ffbuild_source_consumer as intake
import fresh_ffbuild_prefix_bundle as prefix
import fresh_ffbuild_libpng_dependency as dependency
import fresh_ffbuild_libpng_guest as guest
import fresh_ffbuild_iconv_recipe as target_recipe
import fresh_ffbuild_component_host as host
import zlib_proof_boundary as boundary

OUT="fresh-ffbuild-libpng-component-out"
RUNNER_FILES=("fresh_ffbuild_source_stage.py","fresh_ffbuild_source_consumer.py","fresh_libiconv_index.py","staged_source_manifest.py",
              "archive_compare.py","fresh_ffbuild_prefix_bundle.py","fresh_ffbuild_iconv_guest.py","fresh_ffbuild_iconv_bootstrap.py",
              "fresh_ffbuild_iconv_recipe.py","fresh_ffbuild_iconv_diagnostics.py","fresh_ffbuild_iconv_run_stage.sh.txt",
              "fresh_ffbuild_libpng_guest.py","link_evidence.py","archive_evidence.py")
TRUE=("source_stage_unchanged","prefix_unchanged","actual_target_recipe_executed","component_build_observed",
      "target_link_probe_observed","probe_input_bytes_unchanged","original_ffbuild_prefix_masked_for_libpng")
FIELDS={"schema","identity","stage_manifest_sha256","zlib_dependency","prefix_mount","copied_source","original_recipe_sha256",
        "original_recipe_log","target_context","generator_tools","zlib_pkgconfig_discovery","installed_development_observation",
        "probe_source_sha256","probe_link_map","probe_link_trace","probe_pe_sha256","probe_pe_format","files",*TRUE,*guest.NEGATIVE}
def need(ok,msg):intake.need(ok,msg)
def sha(b):return intake.sha(b)
def canonical(o):return intake.stage.manifest.canonical_json(o)
def material(b):return {"bytes":len(b),"sha256":sha(b)}

def safe_failure(raw):
    phase=None;step=None;reason=None
    for line in raw.splitlines(keepends=True):
        if not line.startswith((b"RF_FRESH_LIBPNG_PHASE ",b"RF_FRESH_LIBPNG_REFUSED ",b"RF_FRESH_LIBPNG_RECIPE_STEP ")):continue
        try:parts=line[:-1].decode("ascii").split(" ") if line.endswith(bytes([10])) else []
        except UnicodeError:parts=[]
        if not parts:return {"status":"INVALID","phase":None,"recipe_step":None,"reason":None}
        if parts[0]=="RF_FRESH_LIBPNG_PHASE" and len(parts)==2 and parts[1] in guest.PHASES and reason is None and step is None and guest.PHASES.index(parts[1])==(0 if phase is None else guest.PHASES.index(phase)+1):
            phase=parts[1]
        elif parts[0]=="RF_FRESH_LIBPNG_RECIPE_STEP" and len(parts)==2 and phase=="original_recipe" and step is None and reason is None and parts[1] in ("NOT_OBSERVED","AUTOGEN","CONFIGURE","MAKE","INSTALL"):
            step=parts[1]
        elif parts[0]=="RF_FRESH_LIBPNG_REFUSED" and len(parts)==3 and phase==parts[1] and reason is None and parts[2] in set(guest.REASONS.values())|guest.existing_guest.diag.ERRORS:
            reason=parts[2]
        else:return {"status":"INVALID","phase":None,"recipe_step":None,"reason":None}
    return {"status":"OBSERVED" if phase else "NOT_OBSERVED","phase":phase,"recipe_step":step,"reason":reason}

def validate_guest(files,ident,source_pin,dependency_receipt,expected_prefix,prefix_witness,m,runner,zlib_raw):
    need(set(files)==set(guest.OUTPUT_LIMITS),"exact libpng output set")
    rec=intake.load(files["component-guest.json"])
    need(type(rec) is dict and set(rec)==FIELDS and rec["schema"]=="fresh-libpng-component-guest-v1","libpng receipt schema")
    need(all(rec[k] is True for k in TRUE) and all(rec[k] is False for k in guest.NEGATIVE),"unexpected libpng completion claim")
    need(rec["identity"]==expected_prefix["identity"]==zlib_identity(ident,source_pin) and rec["stage_manifest_sha256"]==source_pin["manifest_sha256"] and
         canonical(rec["zlib_dependency"])==canonical(dependency_receipt),"guest source/dependency identity mismatch")
    mount=rec["prefix_mount"]
    need(type(mount) is dict and type(mount.get("mount_id")) is int and 0<mount["mount_id"]<2**31,"guest prefix mount identity")
    need(canonical(mount)==canonical({"mount_id":mount["mount_id"],"mount_target":"/opt/ffbuild","guest_readonly_mount_observed":True,
                                    "prefix_witness":prefix_witness}),"guest prefix witness mismatch")
    entries=guest.selected_entries(m)
    copy=canonical(intake.stage.manifest.manifest_from_entries(m["recipe_revision"],entries))
    need(rec["copied_source"]=={"sha256":sha(copy),"entries":len(entries),"complete_copy_verified":True},"guest source copy mismatch")
    need(rec["original_recipe_sha256"]==guest.RECIPE_SHA and rec["probe_source_sha256"]==sha(guest.PROBE),"guest exact recipe/probe mismatch")
    # The exact source recipe and stage manifest were verified independently
    # by source intake; raw trace logs are not uploaded, only bounded hashes.
    logs=rec["original_recipe_log"]
    need(type(logs) is dict and set(logs)=={"stdout","stderr","exit_code"} and type(logs["exit_code"]) is int and logs["exit_code"]==0,"recipe log receipt")
    for k,cap in (("stdout",8*1024**2),("stderr",1024**2)):
        x=logs[k];need(type(x) is dict and set(x)=={"bytes","sha256"} and type(x["bytes"]) is int and 0<=x["bytes"]<=cap and
            type(x["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",x["sha256"]),"recipe log digest bound")
        if x["bytes"]==0:need(x["sha256"]==sha(b""),"empty recipe log digest mismatch")
    upstream=(runner/"windows/fresh_ffbuild_iconv_run_stage.sh.txt").read_bytes()
    target_recipe.validate_target_context(rec["target_context"],upstream)
    inv=rec["generator_tools"];need(type(inv) is list and len(inv)==len(guest.TOOL_NAMES),"generator tool count")
    for n,row in zip(guest.TOOL_NAMES,inv,strict=True):
        need(type(row) is dict and set(row)=={"name","path","sha256","version"} and row["name"]==n and
             type(row["path"]) is str and row["path"].startswith(("/usr/bin/","/bin/","/usr/local/bin/","/opt/ct-ng/bin/")) and
             target_recipe.bounded_text(row["path"],512) and type(row["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",row["sha256"]) and
             target_recipe.bounded_text(row["version"],512),"generator tool identity")
    pc=rec["zlib_pkgconfig_discovery"];need(type(pc) is dict and set(pc)=={"version","pcfiledir","flags","tool"} and pc["tool"]==inv[-1] and
         pc["version"]=="1.4.0.1-motley" and pc["pcfiledir"]=="/opt/ffbuild/lib/pkgconfig" and type(pc["flags"]) is list and
         len(pc["flags"])<=5 and set(pc["flags"])=={"-I/opt/ffbuild/include","-L/opt/ffbuild/lib","-lz"},"zlib pkg-config discovery receipt")
    installed=rec["installed_development_observation"]
    need(type(installed) is dict and set(installed)=={"canonical_files","observed_relative_aliases","excluded_install_entries","ordinary_amd64_archive_members","alias_promotion_authorized"} and
         installed["alias_promotion_authorized"] is False and type(installed["excluded_install_entries"]) is int and
         0<=installed["excluded_install_entries"]<=4096,"libpng install observation schema")
    need(installed["canonical_files"]=={n:material(files[f]) for n,f in guest.CANONICAL.items()},"canonical libpng files mismatch")
    aliases=installed["observed_relative_aliases"]
    need(type(aliases) is dict and all(k in guest.ALIASES and v==guest.ALIASES[k] for k,v in aliases.items()),"libpng relative alias observation mismatch")
    prefix.pc_metadata(files["libpng18.pc"],component="libpng")
    for line in ("Name: libpng","Version: "+guest.VERSION,"Requires.private: zlib >= 1.2.8","Libs: -L${libdir} -lpng18"):
        need(line in files["libpng18.pc"].decode("utf-8","strict").splitlines(),"libpng pkg-config template mismatch")
    arc=files["raw-libpng18.a"];parsed=archive_compare.parse_archive(arc,sha(arc))
    need(type(installed["ordinary_amd64_archive_members"]) is int and installed["ordinary_amd64_archive_members"]==len(parsed["members"]),"libpng archive member count")
    need(canonical(rec["probe_link_map"])==canonical(guest.link_map(files["probe-link.map"],files["raw-libpng18.a"],zlib_raw)),"probe selected link map mismatch")
    trace=files["probe-link.trace"]
    lines=trace.decode("utf-8","strict").splitlines()
    for path in (guest.PNG_ARCHIVE,guest.Z_ARCHIVE):
        need(any(line==path or re.fullmatch(re.escape(path)+r"\([A-Za-z0-9_.+-]+\)",line) for line in lines),"explicit component absent from actual linker trace")
    need(rec["probe_link_trace"]==material(trace) and rec["probe_pe_format"]=="pei-x86-64" and
         type(rec["probe_pe_sha256"]) is str and re.fullmatch("[0-9a-f]{64}",rec["probe_pe_sha256"]),"probe output observation")
    need(rec["files"]=={n:material(b) for n,b in files.items() if n!="component-guest.json"},"libpng output materials mismatch")
    return rec

def zlib_identity(ident,source_pin):return dependency.zlib.prefix_identity(ident,source_pin)

def candidate_receipt(ident,source_pin,zlib_pin,dep_receipt,runner_hash,published,files):
    final={"schema":"fresh-ffbuild-libpng-component-candidate-v1",**ident,"component":"libpng","source_group":dep_receipt["source_group"],
           "artifact_name":"rillframe-media-windows-libpng-candidate-"+ident["candidate_version"]+"-"+ident["producer_revision"],
           "status":"LIBPNG_DEPENDENT_COMPONENT_BUILT_NOT_RUNTIME_OR_RELEASE","source_artifact_id":source_pin["id"],"source_artifact_sha256":source_pin["digest"],
           "stage_manifest_sha256":source_pin["manifest_sha256"],"zlib_artifact_id":zlib_pin["id"],"zlib_artifact_sha256":zlib_pin["digest"],
           "image_manifest":host.IMAGE.split("@",1)[1],"image_config":host.CONFIG,"runner_files":runner_hash,
           "files":{n:material(b) for n,b in published.items()},"raw_libpng_archive_sha256":sha(files["raw-libpng18.a"]),
           "source_zip_bytes_verified":True,"same_run_zlib_prefix_verified":True,"readonly_guest_mount_verified":True,
           "original_ffbuild_prefix_masked_for_libpng":True,"actual_target_recipe_observed":True,"target_link_probe_observed":True,
           "probe_input_bytes_unchanged_observed":True,"probe_pe_byte_rehash_verified":False,"full_runtime_built":False,**{k:False for k in guest.NEGATIVE}}
    return final

def build(work,cwd,ident,source_pin,zlib_pin,source_receipt,dep_receipt,expected_prefix,stage_witness):
    stage=work/"stage";manifest=work/"staged.json";prefix_root=work/"zlib-prefix"
    before=prefix.verify_materialized(prefix_root,expected_prefix)
    prefix_digest=sha(canonical(expected_prefix))
    need(before["manifest_sha256"]==prefix_digest,"dependency content manifest mismatch")
    need(shutil.disk_usage(work).free>=12*1024**3,"hosted scratch floor")
    ev=work/"evidence";ev.mkdir();evidence={"staged.json":manifest.read_bytes(),"host-stage-verification.json":stage_witness,
              "zlib-prefix.json":canonical(expected_prefix),"zlib-dependency.json":canonical(dep_receipt)}
    for n,b in evidence.items():(ev/n).write_bytes(b)
    runner=work/"runner";(runner/"windows").mkdir(parents=True);runner_hash={}
    for n in RUNNER_FILES:
        b=boundary.read_regular(cwd/"windows"/n,512*1024);(runner/"windows"/n).write_bytes(b);runner_hash[n]=material(b)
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
    args+=["--entrypoint","/usr/bin/python3",host.IMAGE,"-B","/runner/windows/fresh_ffbuild_libpng_guest.py",source_pin["manifest_sha256"],prefix_digest]
    cid=d.run(args,30).decode().strip();need(re.fullmatch("[0-9a-f]{64}",cid),"exact container ID")
    try:
        container=boundary.exact_boundary(host.strict_json(d.run(["inspect",cid],30)),cid,host.CONFIG,user,stage,ev,runner,source_pin["manifest_sha256"],
                                          profile="libpng",prefix_root=prefix_root,prefix_digest=prefix_digest)
        try:output=d.run(["start","-a",cid],600,boundary.MAX_STREAM)
        except Exception:
            rc=d.last_returncode
            try:observed=safe_failure(boundary.read_regular(work/"command.err",1024**2))
            except Exception:observed={"status":"NOT_OBSERVED","phase":None,"recipe_step":None,"reason":None}
            print(canonical({"schema":"fresh-libpng-component-failure-v1","guest":observed,"docker_cli_exit_code":rc,"release_authorized":False}).decode().strip(),file=sys.stderr)
            raise
        need(d.run(["inspect","--format","{{.State.ExitCode}}",cid],30).decode().strip()=="0","component container exit")
    except Exception:
        try:d.cleanup(cid)
        except Exception:print("fresh_libpng_container_cleanup_failed",file=sys.stderr)
        raise
    else:d.cleanup(cid)
    files=boundary.parse_output(output,profile="libpng")
    after=canonical(intake.stage.manifest.verify(str(stage),str(manifest),source_pin["manifest_sha256"]))
    need(after==stage_witness and prefix.verify_materialized(prefix_root,expected_prefix)==before,"immutable stage/dependency input changed")
    for n,b in evidence.items():need(boundary.read_regular(ev/n,len(b))==b,"guest evidence changed")
    for n,r in runner_hash.items():need(material(boundary.read_regular(runner/"windows"/n,512*1024))==r,"guest runner changed")
    m=intake.stage.manifest.parse_manifest(evidence["staged.json"],source_pin["manifest_sha256"])
    zlib_raw=prefix.read_regular(prefix_root/"lib/libz.a")
    need(sha(zlib_raw)==expected_prefix["files"]["lib/libz.a"]["sha256"],"host raw zlib dependency mismatch")
    rec=validate_guest(files,ident,source_pin,dep_receipt,expected_prefix,before,m,runner,zlib_raw)
    published={**files,"source-intake.json":canonical(source_receipt),"dependency-intake.json":canonical(dep_receipt),
               "prefix-manifest.json":canonical(expected_prefix),"container-boundary.json":canonical(container),
               "oci-manifest.json":oci,"stage-post-verify.json":after,"prefix-post-verify.json":canonical(before)}
    final=candidate_receipt(ident,source_pin,zlib_pin,dep_receipt,runner_hash,published,files)
    published["receipt.json"]=canonical(final)
    need(sum(map(len,published.values()))<=35*1024**2,"component candidate output cap")
    out=cwd/OUT;out.mkdir(exist_ok=False)
    for n,b in published.items():
        with (out/n).open("xb") as f:f.write(b)
    return final

def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux","hosted proof only")
    ident,source_pin,zlib_pin=dependency.request_identity(os.environ)
    token=os.environ.pop("GH_TOKEN","")
    source_raw=intake.download(ident,source_pin,token);zlib_raw=dependency.download(ident,zlib_pin,token);del token
    tmp=Path(os.environ["RUNNER_TEMP"]);intake.stage.no_symlink_chain(tmp)
    need(shutil.disk_usage(tmp).free>=13*1024**3,"initial disk floor")
    with tempfile.TemporaryDirectory(prefix="fresh-libpng-component-",dir=tmp) as directory:
        work=Path(directory);cwd=Path.cwd()
        group=intake.stage.source_group_from_env(os.environ)
        source=intake.prepare_group(source_raw,ident,source_pin,cwd,work,group=group);del source_raw
        witness=canonical(intake.stage.manifest.verify(str(work/"stage"),str(work/"staged.json"),source_pin["manifest_sha256"]))
        pm,dep=dependency.prepare(zlib_raw,ident,source_pin,zlib_pin,source,witness,cwd,work/"zlib-prefix",group=group);del zlib_raw
        result=build(work,cwd,ident,source_pin,zlib_pin,source,dep,pm,witness)
        print(canonical({"artifact_name":result["artifact_name"],"status":result["status"],"release_authorized":False}).decode().strip())
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("fresh_libpng_component_refused")
