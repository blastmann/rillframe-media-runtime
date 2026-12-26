"""Authenticate exactly three leaf-B artifact IDs in the current proof run."""
import datetime as dt
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import time
import urllib.request
import urllib.parse
import zipfile
import fresh_ffbuild_source_consumer as intake
import fresh_ffbuild_leaf_b_guest as guest
import fresh_ffbuild_leaf_b_component as component
import fresh_ffbuild_component_host as host
import zlib_proof_boundary as boundary

OUT="fresh-ffbuild-leaf-b-aggregate-out"
MAX_ZIP=35*1024**2+64*1024
need=intake.need
sha=component.sha
canonical=component.canonical
material=component.material

def discover(component_name,ident,token):
    name=component.candidate_name(component_name,ident)
    q=urllib.parse.urlencode({"name":name,"per_page":100})
    url=intake.API+"runs/"+str(ident["run_id"])+"/artifacts?"+q
    need(bool(token),"scoped actions read token required")
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}),intake.stage.NoRedirect())
    headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28",
             "Accept-Encoding":"identity","User-Agent":"rillframe-fresh-leaf-b-aggregate"}
    with op.open(urllib.request.Request(url,headers=headers),timeout=20) as r:
        need(r.status==200 and r.geturl()==url and not r.headers.get("Link"),"artifact discovery not complete")
        doc=json.loads(intake.read_bounded(r,256*1024,time.monotonic()+30),object_pairs_hook=intake.stage.manifest.distinct_pairs)
    need(type(doc["total_count"]) is int and doc["total_count"]==1 and type(doc["artifacts"]) is list and len(doc["artifacts"])==1,"exact artifact cardinality")
    row=doc["artifacts"][0];aid=row["id"];digest=row["digest"]
    need(type(aid) is int and 0<aid<10**18 and type(digest) is str and re.fullmatch("sha256:[0-9a-f]{64}",digest),"artifact identity")
    pin={"id":aid,"digest":digest.removeprefix("sha256:"),"name":name}
    intake.validate_artifact(row,ident,pin,dt.datetime.now(dt.timezone.utc),max_bytes=MAX_ZIP)
    return pin

def exact_ids(pins,source_pin):
    need(type(pins) is dict and set(pins)==set(guest.COMPONENTS),"exact leaf-B aggregate component set")
    ids=[source_pin["id"],*(pins[n]["id"] for n in guest.COMPONENTS)]
    need(all(type(n) is int and 0<n<10**18 for n in ids) and len(set(ids))==len(ids),"duplicate source/component artifact identity")

def unzip(raw,component_name,pin):
    need(type(raw) is bytes and 0<len(raw)<=MAX_ZIP and sha(raw)==pin["digest"],"component zip identity")
    limits={**boundary.LEAF_LIMITS[component_name],"source-intake.json":128*1024,"container-boundary.json":64*1024,
            "oci-manifest.json":1024**2,"stage-post-verify.json":64*1024,"receipt.json":512*1024}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=z.infolist();need(len(rows)==len(limits) and {r.filename for r in rows}==set(limits),"component zip exact members")
        need(sum(r.file_size for r in rows)<=35*1024**2,"component zip expanded cap")
        out={}
        for r in rows:
            need(r.orig_filename==r.filename and r.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and
                 not r.is_dir() and not r.flag_bits&1 and stat.S_IFMT(r.external_attr>>16) in (0,stat.S_IFREG) and 0<r.file_size<=limits[r.filename],"component zip member")
            with z.open(r) as f:b=f.read(r.file_size+1)
            need(len(b)==r.file_size,"component zip member bound");out[r.filename]=b
    return out

def validate_candidate(raw,component_name,artifact_pin,ident,source_pin,source,m,witness,cwd,tools):
    need(artifact_pin["name"]==component.candidate_name(component_name,ident),"component artifact name")
    files=unzip(raw,component_name,artifact_pin)
    need(files["source-intake.json"]==canonical(source) and files["stage-post-verify.json"]==witness,"leaf same-run source/unchanged witness")
    component.validate_boundary(component_name,intake.load(files["container-boundary.json"]),source_pin["manifest_sha256"])
    host.check_oci(files["oci-manifest.json"])
    guest_files={n:files[n] for n in boundary.LEAF_LIMITS[component_name]}
    rec,pm=component.validate_guest(component_name,guest_files,ident,source_pin,m,cwd)
    expected=component.make_receipt(component_name,ident,source_pin,{n:b for n,b in files.items() if n!="receipt.json"},tools,rec,pm)
    need(canonical(expected)==files["receipt.json"],"exact candidate receipt mismatch")
    return {"component":component_name,"artifact_id":artifact_pin["id"],"artifact_sha256":artifact_pin["digest"],"artifact_bytes":len(raw),
            "candidate_receipt_sha256":sha(files["receipt.json"]),"development_prefix_sha256":rec["development_prefix_sha256"],"raw_archive":rec["raw_archive"]}

def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux","hosted proof only")
    ident,pin=component.group_identity(os.environ);token=os.environ.pop("GH_TOKEN","")
    pins={n:discover(n,ident,token) for n in guest.COMPONENTS};exact_ids(pins,pin)
    raw=intake.download(ident,pin,token)
    # Same official source stage is independently checked once; no external
    # dependency or opaque cache and no component source execution here.
    tmp=Path(os.environ["RUNNER_TEMP"]);intake.stage.no_symlink_chain(tmp);need(shutil.disk_usage(tmp).free>=2*1024**3,"aggregate scratch")
    cwd=Path.cwd();tools={n:material(boundary.read_regular(cwd/"windows"/n,512*1024)) for n in component.RUNNER_FILES}
    with tempfile.TemporaryDirectory(prefix="fresh-leaf-b-aggregate-",dir=tmp) as d:
        work=Path(d)
        source=intake.prepare_group(raw,ident,pin,cwd,work,group=intake.stage.LEAF_B_GROUP);del raw
        m=intake.stage.manifest.parse_manifest((work/"staged.json").read_bytes(),pin["manifest_sha256"])
        witness=canonical(intake.stage.manifest.verify(str(work/"stage"),str(work/"staged.json"),pin["manifest_sha256"]))
        results=[]
        for n in guest.COMPONENTS:
            candidate=intake.download(ident,pins[n],token,max_bytes=MAX_ZIP)
            results.append(validate_candidate(candidate,n,pins[n],ident,pin,source,m,witness,cwd,tools));del candidate
        del token
        receipt={"schema":"fresh-ffbuild-leaf-b-aggregate-v1",**ident,"source_group":intake.stage.LEAF_B_GROUP,
                 "source_artifact_id":pin["id"],"source_artifact_sha256":pin["digest"],"stage_manifest_sha256":pin["manifest_sha256"],
                 "status":"THREE_LEAF_B_RAW_CANDIDATES_VERIFIED_NOT_LINKED_OR_RELEASED","components":results,
                 "same_run_candidate_bytes_verified":True,"full_runtime_built":False,"merged_prefix_materialized":False,
                 **{k:False for k in guest.NEGATIVE}}
        out=cwd/OUT;out.mkdir(exist_ok=False)
        b=canonical(receipt);need(len(b)<=512*1024,"aggregate metadata cap")
        with (out/"receipt.json").open("xb") as f:f.write(b)
        print(canonical({"status":receipt["status"],"release_authorized":False}).decode().strip())

if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("fresh_leaf_b_aggregate_refused")
