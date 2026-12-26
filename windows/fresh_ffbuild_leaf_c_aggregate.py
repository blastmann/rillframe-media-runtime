"""Same-run leaf-C aggregate, independent exact receipt verification; metadata only."""
import io
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import zipfile
import fresh_ffbuild_source_consumer as intake
import fresh_ffbuild_lcms2_component as lcms
import fresh_ffbuild_libxml2_component as xml
import fresh_ffbuild_libxml2_dependency as dep
import fresh_ffbuild_prefix_bundle as prefix
import zlib_proof_boundary as boundary

OUT="fresh-ffbuild-leaf-c-aggregate-out"
MAX_ZIP=35*1024**2+128*1024
need=intake.need
canonical=lcms.canonical
sha=lcms.sha
material=lcms.material

def ids(env):
    ident,sp,zp,ip=dep.request_identity(env)
    def component_pin(role):
        aid=env.get(role.upper()+"_ARTIFACT_ID","");digest=env.get(role.upper()+"_ARTIFACT_DIGEST","")
        need(intake.stage.RUN.fullmatch(aid) and re.fullmatch("[0-9a-f]{64}",digest),"leaf C candidate output identity")
        return {"id":int(aid),"digest":digest,"name":"rillframe-media-windows-leaf-c-"+role+("-metadata-candidate-" if role=="lcms2" else "-candidate-")+ident["candidate_version"]+"-"+ident["producer_revision"]}
    lp=component_pin("lcms2");xp=component_pin("libxml2")
    need(len({p["id"] for p in (sp,zp,ip,lp,xp)})==5,"duplicate leaf C artifact identity")
    return ident,sp,zp,ip,lp,xp

def limits(role):
    need(role in ("lcms2","libxml2"),"fixed leaf C candidate role")
    if role=="lcms2":return lcms.PUBLIC_LIMITS
    guest=boundary.XML_LIMITS
    common={**guest,"source-intake.json":128*1024,"container-boundary.json":64*1024,
            "oci-manifest.json":1024**2,"stage-post-verify.json":64*1024,"receipt.json":512*1024}
    if role=="libxml2":
        common.update({"dependency-intake.json":128*1024,"prefix-manifest.json":128*1024,"prefix-post-verify.json":64*1024})
    return common

def unzip(raw,role,pin):
    need(type(raw) is bytes and 0<len(raw)<=MAX_ZIP and sha(raw)==pin["digest"],"leaf C ZIP identity")
    maximum=limits(role)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=z.infolist();need(len(rows)==len(maximum) and {r.filename for r in rows}==set(maximum),"exact leaf C ZIP members")
        need(sum(r.file_size for r in rows)<=35*1024**2,"leaf C ZIP expansion cap")
        out={}
        for r in rows:
            need(r.orig_filename==r.filename and r.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and not r.is_dir() and not r.flag_bits&1 and stat.S_IFMT(r.external_attr>>16) in (0,stat.S_IFREG) and 0<r.file_size<=maximum[r.filename],"leaf C ZIP member")
            with z.open(r) as f:b=f.read(r.file_size+1)
            need(len(b)==r.file_size,"leaf C ZIP member bound");out[r.filename]=b
    return out

def verify(raw,role,pin,ident,sp,zp,ip,source,m,witness,pm,dependency,pw,cwd):
    files=unzip(raw,role,pin)
    producer=intake.load(files["source-intake.json"])
    dep.zdep.compare_source_intakes(producer,source,group=dep.GROUP)
    need(files["stage-post-verify.json"]==witness,"same-run source stage changed")
    lcms.host.check_oci(files["oci-manifest.json"])
    declared={n:b for n,b in files.items() if n!="receipt.json"}
    if role=="lcms2":
        lcms.validate_boundary(role,intake.load(files["container-boundary.json"]),sp["manifest_sha256"])
        r,profile=lcms.validate_public_metadata(files,ident,sp,m,cwd)
        tools={n:material(boundary.read_regular(cwd/"windows"/n,512*1024)) for n in lcms.RUNNER_FILES}
        expected=lcms.make_receipt(role,ident,sp,declared,tools,r,profile)
        archives=r["raw_archives"]
    else:
        need(canonical(dependency)==files["dependency-intake.json"] and canonical(pm)==files["prefix-manifest.json"] and canonical(pw)==files["prefix-post-verify.json"],"same-run base dependency changed")
        dep.zdep.check_boundary(intake.load(files["container-boundary.json"]),sp,component_profile="libxml2",prefix_digest=sha(canonical(pm)))
        selected={n:files[n] for n in boundary.XML_LIMITS}
        r,profile=xml.validate_guest(selected,ident,sp,dependency,pm,pw,m,cwd)
        tools={n:material(boundary.read_regular(cwd/"windows"/n,512*1024)) for n in xml.RUNNER_FILES}
        expected=xml.candidate_receipt(ident,sp,zp,ip,dependency,tools,declared,profile,r)
        archives={"libxml2.a":r["raw_archive"]}
    need(expected["artifact_name"]==pin["name"] and canonical(expected)==files["receipt.json"],"exact leaf C candidate receipt mismatch")
    return {"component":role,"artifact_id":pin["id"],"artifact_sha256":pin["digest"],"artifact_bytes":len(raw),
            "candidate_receipt_sha256":sha(files["receipt.json"]),"development_prefix_sha256":r["development_prefix_sha256"],
            "raw_archives":archives,**({"configured_features":r["configured_features"]} if role=="libxml2" else {"plugin_notice_materials":r["plugin_notice_materials"],"raw_payload_uploaded":False,"aggregate_independent_raw_rehash_verified":False,"in_job_raw_bytes_validated":True})}

def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux","hosted proof only")
    ident,sp,zp,ip,lp,xp=ids(os.environ)
    token=os.environ.pop("GH_TOKEN","");raw=intake.download(ident,sp,token);zraw=dep.zdep.download(ident,zp,token);iraw=dep.download_iconv(ident,ip,token)
    tmp=Path(os.environ["RUNNER_TEMP"]);intake.stage.no_symlink_chain(tmp);need(shutil.disk_usage(tmp).free>=2*1024**3,"aggregate scratch")
    cwd=Path.cwd()
    with tempfile.TemporaryDirectory(prefix="fresh-leaf-c-aggregate-",dir=tmp) as d:
        work=Path(d);source=intake.prepare_group(raw,ident,sp,cwd,work,group=dep.GROUP)
        zipped=intake.unzip(raw,sp);del raw
        tr=zipped["full-git-trees.json"];metadata=intake.load(zipped["libiconv-commit-metadata.json"]);del zipped
        m=intake.stage.manifest.parse_manifest((work/"staged.json").read_bytes(),sp["manifest_sha256"])
        witness=canonical(intake.stage.manifest.verify(str(work/"stage"),str(work/"staged.json"),sp["manifest_sha256"]))
        pm,d=dep.prepare(zraw,iraw,ident,sp,zp,ip,source,witness,m,tr,metadata,work/"stage",cwd,work/"base-prefix")
        del zraw,iraw
        pw=prefix.verify_materialized_base(work/"base-prefix",pm)
        results=[]
        for role,pin in (("lcms2",lp),("libxml2",xp)):
            candidate=intake.download(ident,pin,token,max_bytes=MAX_ZIP)
            results.append(verify(candidate,role,pin,ident,sp,zp,ip,source,m,witness,pm,d,pw,cwd));del candidate
        del token
        receipt={"schema":"fresh-ffbuild-leaf-c-aggregate-v1",**ident,"source_group":dep.GROUP,
                 "source_artifact_id":sp["id"],"source_artifact_sha256":sp["digest"],"stage_manifest_sha256":sp["manifest_sha256"],
                 "zlib_artifact_id":zp["id"],"zlib_artifact_sha256":zp["digest"],"iconv_artifact_id":ip["id"],"iconv_artifact_sha256":ip["digest"],
                 "base_prefix_manifest_sha256":sha(canonical(pm)),"base_dependency_intake_sha256":sha(canonical(d)),
                 "status":"LEAF_C_LCMS2_METADATA_AND_LIBXML2_RAW_CANDIDATE_VERIFIED_NOT_RELEASED","components":results,
                 "same_run_candidate_artifact_zip_bytes_verified":True,"lcms2_raw_payload_uploaded":False,"lcms2_independent_raw_rehash_verified":False,"libxml2_raw_bytes_verified":True,"full_runtime_built":False,"merged_prefix_materialized":False,
                 **{k:False for k in set(lcms.guest.NEGATIVE)|set(xml.guest.NEGATIVE)}}
        out=cwd/OUT;out.mkdir(exist_ok=False)
        b=canonical(receipt);need(len(b)<=512*1024,"aggregate metadata cap")
        with (out/"receipt.json").open("xb") as f:f.write(b)
        print(canonical({"status":receipt["status"],"release_authorized":False}).decode().strip())
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("fresh_leaf_c_aggregate_refused")
