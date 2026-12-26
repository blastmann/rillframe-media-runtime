"""Build fresh versioned x64 zlib component from verified same-run source.

Only hosted proof jobs, no historical archive comparison, release or adoption.
"""
from __future__ import annotations
import os
from pathlib import Path
import re
import shutil
import tempfile

import archive_compare
import fresh_ffbuild_source_consumer as intake
import zlib_proof_boundary as boundary
import fresh_ffbuild_prefix_bundle as prefix
import fresh_ffbuild_zlib_prefix_guest as prefix_guest

OUT = "fresh-ffbuild-zlib-component-out"
SCRIPT = "fresh_ffbuild_zlib_container.sh"
PREFIX_RUNNER_FILES=("fresh_ffbuild_prefix_bundle.py","fresh_ffbuild_zlib_prefix_guest.py",
                     "fresh_ffbuild_source_stage.py","staged_source_manifest.py","archive_compare.py")
from fresh_ffbuild_component_host import Docker,check_oci,bind,IMAGE,CONFIG,CAP,IMAGE_CAP,PULL_CAP,strict_json,sha,need

def canonical(obj): return intake.stage.manifest.canonical_json(obj)


def prefix_identity(ident,pin):
    value={**ident,"source_artifact_id":pin["id"],"source_artifact_sha256":pin["digest"],"stage_manifest_sha256":pin["manifest_sha256"]}
    prefix.identity(value);return value

def verify_prefix_receipt(ident,pin,files,container):
    expect=prefix_identity(ident,pin)
    need(container.get("component_profile")=="zlib_prefix" and
         container.get("bind_targets_readonly_rprivate")==sorted(("/stage","/evidence","/runner","/opt/ffbuild")) and
         type(container.get("writable_host_bind_count")) is int and container.get("writable_host_bind_count")==0,"missing exact host prefix mask")
    mask=prefix_guest.validate_mask(files["prefix-mask.json"],expect)
    manifest,content=prefix.parse(files["development-prefix.tar"],"zlib",expect,{"lib/libz.a":sha(files["libz.a"])})
    need(content["lib/libz.a"]==files["libz.a"],"prefix archive differs from raw output")
    return {"development_prefix_manifest":manifest,"development_prefix_sha256":sha(files["development-prefix.tar"]),
            "prefix_mask_observation_sha256":sha(files["prefix-mask.json"]),
            "original_ffbuild_prefix_masked_for_zlib":mask["guest_readonly_mount_observed"] and mask["empty"],
            "development_prefix_observed":True,"downstream_link_proof_verified":False,
            "postprocess_promotion_authorized":False}

def build_receipt(ident,pin,source_receipt,files,oci_bytes,runner_hash,container,*,profile="zlib",group=intake.stage.BASE_GROUP):
    intake.stage.source_profile(group)
    need(source_receipt.get("source_group")==group if group==intake.stage.LIBPNG_GROUP else source_receipt.get("source_group") is None,"source group selection mismatch")
    need(source_receipt.get("schema")=="rillframe-windows-fresh-source-consumer-v1"
         and source_receipt["status"]=="SOURCE_STAGE_AND_LOCAL_INDEX_VERIFIED_NOT_BUILT"
         and source_receipt.get("libiconv_authentic_index_reconstruction_verified") is True
         and source_receipt.get("libiconv_original_commit_body_and_shallow_available") is True
         and source_receipt.get("source_stage_unchanged_after_index") is True
         and source_receipt["source_zip_bytes_verified"] is True and source_receipt["source_group_materialized_verified"] is True
         and all(source_receipt.get(k)==v for k,v in ident.items())
         and source_receipt.get("source_artifact_id")==pin["id"]
         and source_receipt.get("source_artifact_sha256")==pin["digest"]
         and source_receipt.get("stage_manifest_sha256")==pin["manifest_sha256"],
         "Unverified source intake")
    need(profile in ("zlib","zlib_prefix"),"Unknown zlib receipt profile")
    limits=boundary.ZLIB_PREFIX_LIMITS if profile=="zlib_prefix" else boundary.LIMITS
    need(set(files)==set(limits),"Unexpected build output set")
    archive=files["libz.a"];digest=sha(archive)
    members=archive_compare.parse_archive(archive,digest)
    names=[m["name"] for m in members["members"]]
    need(files["archive-members.txt"].decode("ascii").splitlines()==names,"Guest archive member list differs")
    arch=files["archive-architecture.txt"].decode("ascii")
    formats=[line.split("file format ",1)[1].strip() for line in arch.splitlines() if "file format " in line]
    need(formats==["pe-x86-64"]*len(names),"Guest architecture report differs")
    need(re.fullmatch("[0-9a-f]{64}",runner_hash),"Runner script digest")
    result=dict(schema="fresh-ffbuild-zlib-component-candidate-v2" if profile=="zlib_prefix" else "fresh-ffbuild-zlib-component-candidate-v1",**ident,component="zlib",
                artifact_name="rillframe-media-windows-zlib-candidate-"+ident["candidate_version"]+"-"+ident["producer_revision"],
                status="ZLIB_COMPONENT_BUILT_NOT_LINKED_OR_RELEASED",source_artifact_id=pin["id"],
                source_artifact_sha256=pin["digest"],stage_manifest_sha256=pin["manifest_sha256"],
                source_intake_sha256=sha(canonical(source_receipt)),
                ffbuild_recipe_commit=intake.stage.UPSTREAM_RECIPE_REVISION,
                ffbuild_recipe_path="scripts.d/20-zlib.sh",
                ffbuild_recipe_sha256=intake.stage.COMPONENTS[0]["recipe_sha256"],
                runner_script_sha256=runner_hash,image_manifest=IMAGE.split("@",1)[1],image_config=CONFIG,
                oci_manifest_observation_sha256=sha(oci_bytes),container_boundary_sha256=sha(canonical(container)),
                files={n:{"bytes":len(b),"sha256":sha(b)} for n,b in sorted(files.items())},
                raw_install_archive_sha256=digest,regular_amd64_coff_member_count=len(names),
                source_zip_bytes_verified=True,source_group_materialized_verified=True,
                readonly_guest_mount_verified=True,guest_and_host_stage_verification_identical=True,
                actual_component_recipe_executed=True,same_run_build_consumed=True,
                postprocess_executed=False,full_runtime_built=False,all_required_inputs_verified=False,
                source_assembly_verified=False,opaque_ffbuild_inputs_replaced=False,
                actual_complete_toolchain_source_verified=False,actual_link_closure_verified=False,
                notice_completeness_verified=False,relink_verified=False,release_authorized=False)
    if profile=="zlib_prefix":result.update(verify_prefix_receipt(ident,pin,files,container))
    if group==intake.stage.LIBPNG_GROUP:result["source_group"]=group
    return result


def build(work,cwd,ident,pin,intake_receipt,*,group=intake.stage.BASE_GROUP):
    need(shutil.disk_usage(work).free>=12*1024**3,"Hosted scratch disk floor")
    stage=work/"stage";manifest=work/"staged.json"
    evidence=work/"evidence";evidence.mkdir()
    manifest_copy=evidence/"staged.json";manifest_copy.write_bytes(manifest.read_bytes())
    identity_raw=canonical(prefix_identity(ident,pin))
    identity_file=evidence/"prefix-identity.json";identity_file.write_bytes(identity_raw);identity_file.chmod(0o644)
    empty_prefix=work/"empty-ffbuild-prefix";empty_prefix.mkdir(mode=0o755)
    need(not empty_prefix.is_symlink() and not any(empty_prefix.iterdir()),"fresh empty prefix mask")
    runner=work/"runner";runner.mkdir()
    runner_hashes={}
    for name in PREFIX_RUNNER_FILES:
        data=boundary.read_regular(cwd/"windows"/name,512*1024)
        (runner/name).write_bytes(data);runner_hashes[name]={"bytes":len(data),"sha256":sha(data)}
    script=runner/SCRIPT;script.write_bytes((cwd/"windows"/SCRIPT).read_bytes())
    script_raw=boundary.read_regular(script,64*1024);runner_hash=sha(script_raw)
    before=intake.stage.manifest.verify(str(stage),str(manifest),pin["manifest_sha256"])
    d=Docker(work)
    oci=d.run(["manifest","inspect",IMAGE],60);check_oci(oci)
    d.run(["pull","--platform","linux/amd64",IMAGE],300)
    need(d.run(["image","inspect","--format","{{.Id}}",IMAGE],30).decode().strip()==CONFIG,"Pulled config identity")
    need(d.run(["image","inspect","--format","{{.Architecture}}/{{.Os}}",IMAGE],30).decode().strip()=="amd64/linux","Image platform")
    image_size=d.run(["image","inspect","--format","{{.Size}}",IMAGE],30).decode().strip()
    need(image_size.isdigit() and 0<int(image_size)<=IMAGE_CAP and shutil.disk_usage(work).free>=2*1024**3,"Image/remaining disk bound")
    user=f"{os.getuid()}:{os.getgid()}";need(os.getuid()>0 and os.getgid()>0,"Nonroot runner")
    args=["create","--pull","never","--platform","linux/amd64","--network","none","--read-only",
          "--cap-drop","ALL","--security-opt","no-new-privileges","--log-driver","none","--ipc","private",
          "--user",user,"--memory","2g","--cpus","2","--pids-limit","128"]
    for target,options in boundary.TMPFS.items():args+=["--tmpfs",target+":"+options]
    for source,target in ((stage,"/stage"),(evidence,"/evidence"),(runner,"/runner"),(empty_prefix,"/opt/ffbuild")):args+=["--mount",bind(source,target)]
    args+=["--entrypoint","/bin/bash",IMAGE,"/runner/"+SCRIPT,pin["manifest_sha256"]]
    cid=d.run(args,30).decode().strip()
    need(re.fullmatch("[0-9a-f]{64}",cid),"Exact created container ID required")
    try:
        container=boundary.exact_boundary(strict_json(d.run(["inspect",cid],30)),cid,CONFIG,user,stage,evidence,runner,pin["manifest_sha256"],profile="zlib_prefix",prefix_root=empty_prefix)
        try:
            output=d.run(["start","-a",cid],240,boundary.MAX_STREAM)
        except Exception:
            # Fixed safe prefix phase only; never expose raw guest stderr,
            # recipe stdout, source bytes, paths or credentials.
            import sys
            try:observed=prefix_guest.parse_failure(boundary.read_regular(work/"command.err",1024**2))
            except Exception:observed={"status":"NOT_OBSERVED","phase":None,"reason":None}
            print(canonical({"schema":"fresh-zlib-prefix-failure-v1","guest":observed,"release_authorized":False}).decode().strip(),file=sys.stderr)
            raise
        need(d.run(["inspect","--format","{{.State.ExitCode}}",cid],30).decode().strip()=="0","Component container failed")
    finally:
        d.cleanup(cid)
    files=boundary.parse_output(output,profile="zlib_prefix")
    after=intake.stage.manifest.verify(str(stage),str(manifest),pin["manifest_sha256"])
    need(canonical(before)==canonical(after)==files["stage-verification.json"],"Guest or post-build stage mismatch")
    need(boundary.read_regular(script,64*1024)==script_raw and
         boundary.read_regular(manifest_copy,32*1024**2)==manifest.read_bytes(),"Runner/evidence mount changed")
    need(boundary.read_regular(identity_file,64*1024)==identity_raw and not empty_prefix.is_symlink() and not any(empty_prefix.iterdir()),"prefix evidence or empty host mount changed")
    for name,witness in runner_hashes.items():
        b=boundary.read_regular(runner/name,512*1024)
        need(witness=={"bytes":len(b),"sha256":sha(b)},"prefix runner changed")
    receipt=build_receipt(ident,pin,intake_receipt,files,oci,runner_hash,container,profile="zlib_prefix",group=group)
    receipt["prefix_runner_files"]=runner_hashes
    # Exact fixed output set; never export materialized source tree or Docker dir.
    published={**files,"receipt.json":canonical(receipt),"source-intake.json":canonical(intake_receipt),
               "container-boundary.json":canonical(container),"oci-manifest.json":oci,"stage-post-verify.json":canonical(after)}
    need(sum(len(b) for b in published.values())<=35*1024**2,"Candidate artifact size bound")
    out=cwd/OUT;out.mkdir(exist_ok=False)
    for name,raw in published.items():
        with (out/name).open("xb") as f:f.write(raw)
    return receipt


def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux","Hosted proof only")
    ident,pin=intake.request_identity(os.environ);group=intake.stage.source_group_from_env(os.environ)
    token=os.environ.pop("GH_TOKEN","")
    raw=intake.download(ident,pin,token);del token
    tmp=Path(os.environ["RUNNER_TEMP"]);intake.stage.no_symlink_chain(tmp)
    need(shutil.disk_usage(tmp).free>=13*1024**3,"Initial disk floor")
    with tempfile.TemporaryDirectory(prefix="fresh-zlib-component-",dir=tmp) as directory:
        work=Path(directory);cwd=Path.cwd()
        source_receipt=intake.prepare_group(raw,ident,pin,cwd,work,group=group)
        del raw
        receipt=build(work,cwd,ident,pin,source_receipt,group=group)
        print(canonical({"artifact_name":receipt["artifact_name"],"sha256":receipt["raw_install_archive_sha256"],
                         "status":receipt["status"],"release_authorized":False}).decode().strip())


if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("fresh_zlib_component_refused")
