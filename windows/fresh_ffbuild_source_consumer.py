"""Same-run source-stage intake, never build or execute source/opaque binaries."""
import datetime as dt
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import fresh_ffbuild_source_stage as stage
import fresh_libiconv_index as iconv_index

REPO_ID=1493325198
API="https://api.github.com/repos/"+stage.REPOSITORY+"/actions/"
ZIP_CAP=stage.ART_CAP+64*1024
NAMES={"receipt.json","staged.json","full-git-trees.json","staged-tree.tar.gz","stage-verification.json","archive-verification.json","libiconv.commit-body","libiconv.shallow","libiconv-commit-metadata.json"}

def need(ok,msg):stage.need(ok,msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def load(b):
    obj=json.loads(b,object_pairs_hook=stage.manifest.distinct_pairs,parse_constant=stage.manifest.bad_constant)
    need(stage.manifest.canonical_json(obj)==b,"Noncanonical source receipt")
    return obj

def request_identity(env):
    ident=stage.candidate_identity(env)
    aid=env.get("SOURCE_ARTIFACT_ID","");digest=env.get("SOURCE_ARTIFACT_DIGEST","")
    name=env.get("SOURCE_ARTIFACT_NAME","");manifest=env.get("SOURCE_MANIFEST_SHA256","")
    need(stage.RUN.fullmatch(aid) and re.fullmatch("[0-9a-f]{64}",digest)
         and re.fullmatch("[0-9a-f]{64}",manifest) and name==ident["source_stage_artifact_name"],"Invalid artifact output identity")
    return ident,{"id":int(aid),"digest":digest,"name":name,"manifest_sha256":manifest}

def validate_run(run,ident):
    need(run["id"]==ident["run_id"] and type(run["run_attempt"]) is int and run["run_attempt"]==1
         and run["head_sha"]==ident["producer_revision"] and run["head_branch"]==ident["producer_ref"].removeprefix("refs/heads/")
         and run["event"]=="workflow_dispatch" and run["repository"]["id"]==REPO_ID
         and run["head_repository"]["id"]==REPO_ID and run["status"]=="in_progress","Not current same-run candidate")

def validate_artifact(d,ident,pin,now,*,max_bytes=ZIP_CAP):
    need(type(max_bytes) is int and 0<max_bytes<=ZIP_CAP,"Invalid artifact byte cap")
    run=d["workflow_run"];n=d["size_in_bytes"]
    expiry=dt.datetime.fromisoformat(d["expires_at"].replace("Z","+00:00"))
    need(type(n) is int and 0<n<=max_bytes and d["id"]==pin["id"] and d["name"]==pin["name"]
         and d["digest"]=="sha256:"+pin["digest"] and d["expired"] is False and expiry>now
         and run["id"]==ident["run_id"] and run["head_sha"]==ident["producer_revision"]
         and run["head_branch"]==ident["producer_ref"].removeprefix("refs/heads/")
         and run["repository_id"]==REPO_ID and run["head_repository_id"]==REPO_ID,"Artifact metadata mismatch")
    return n

def signed_url(value):
    u=urllib.parse.urlsplit(value)
    need(u.scheme=="https" and u.username is None and u.password is None and u.port is None
         and not u.fragment and bool(u.query) and u.path.startswith("/actions-results/")
         and re.fullmatch(r"productionresultssa[0-9]+\.blob\.core\.windows\.net",u.hostname or ""),"Unknown signed artifact endpoint")
    return value

def read_bounded(resp,n,deadline):
    need(resp.headers.get("Content-Encoding","identity")=="identity","Unexpected transfer encoding")
    raw=bytearray()
    while len(raw)<=n:
        need(time.monotonic()<deadline,"Artifact transfer deadline")
        b=resp.read(min(n+1-len(raw),1024**2))
        if not b:break
        raw.extend(b)
    need(len(raw)<=n,"Artifact byte cap")
    return bytes(raw)

def download(ident,pin,token,*,max_bytes=ZIP_CAP):
    need(type(max_bytes) is int and 0<max_bytes<=ZIP_CAP,"Invalid artifact byte cap")
    need(bool(token),"Missing scoped actions:read token")
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}),stage.NoRedirect())
    base_headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json",
                  "X-GitHub-Api-Version":"2022-11-28","Accept-Encoding":"identity","User-Agent":"rillframe-fresh-source-consumer"}
    def metadata(url):
        with op.open(urllib.request.Request(url,headers=base_headers),timeout=20) as r:
            need(r.status==200 and r.geturl()==url,"Metadata endpoint mismatch")
            return json.loads(read_bounded(r,256*1024,time.monotonic()+30),object_pairs_hook=stage.manifest.distinct_pairs)
    validate_run(metadata(API+"runs/"+str(ident["run_id"])),ident)
    url=API+"artifacts/"+str(pin["id"]);d=metadata(url)
    n=validate_artifact(d,ident,pin,dt.datetime.now(dt.timezone.utc),max_bytes=max_bytes)
    try:
        with op.open(urllib.request.Request(url+"/zip",headers=base_headers),timeout=20):
            raise ValueError("Expected exactly one artifact redirect")
    except urllib.error.HTTPError as e:
        with e:
            need(e.code==302 and e.geturl()==url+"/zip","Artifact redirect mismatch")
            dest=signed_url(e.headers.get("Location",""))
    # Fresh no-auth request to approved signed storage, never second redirect.
    with op.open(urllib.request.Request(dest,headers={"Accept-Encoding":"identity","User-Agent":"rillframe-fresh-source-consumer"}),timeout=30) as r:
        need(r.status==200 and r.geturl()==dest and r.headers.get("Content-Length") in (None,str(n)),"Signed storage download mismatch")
        raw=read_bounded(r,n,time.monotonic()+180)
    need(len(raw)==n and sha(raw)==pin["digest"],"Actual ZIP digest mismatch")
    return raw

def unzip(raw,pin):
    need(type(raw) is bytes and 0<len(raw)<=ZIP_CAP and sha(raw)==pin["digest"],"ZIP identity refused")
    out={}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=z.infolist()
        need(len(rows)==len(NAMES) and {r.filename for r in rows}==NAMES,"Unexpected ZIP members")
        need(sum(r.file_size for r in rows)<=stage.ART_CAP,"ZIP uncompressed cap")
        for r in rows:
            mode=r.external_attr>>16
            cap=stage.ART_CAP if r.filename=="staged-tree.tar.gz" else (64*1024 if r.filename in {"libiconv.commit-body","libiconv-commit-metadata.json"} else 41 if r.filename=="libiconv.shallow" else 32*1024**2)
            need(r.orig_filename==r.filename and r.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)
                 and not r.is_dir() and not r.flag_bits&1 and stat.S_IFMT(mode) in (0,stat.S_IFREG)
                 and 0<r.file_size<=cap,"ZIP member type/size")
            with z.open(r) as f:b=f.read(r.file_size+1)
            need(len(b)==r.file_size,"ZIP member size mismatch")
            out[r.filename]=b
    return out

def source_index(raw,m,cwd,*,group=stage.BASE_GROUP):
    profile,components,_=stage.source_profile(group)
    doc=load(raw)
    need(type(doc) is dict and set(doc)=={"schema","repositories"} and doc["schema"]=="fresh-ffbuild-full-git-trees-v1"
         and type(doc["repositories"]) is list and len(doc["repositories"])==len(profile),"Source tree receipt shape")
    expected={e["path"]:e for e in m["entries"] if e["kind"]!="directory"}
    git_blobs={};tracked=0;rows_count=0
    for spec,receipt in zip(profile,doc["repositories"],strict=True):
        name,original,canonical,commit,tree,dest=spec
        fields={"name","reference","commit","tree","destination","tracked_blob_count","tracked_bytes","files"}
        need(type(receipt) is dict and set(receipt)==fields and
             (receipt["name"],receipt["commit"],receipt["tree"],receipt["destination"])==(name,commit,tree,dest),"Pinned source identity mismatch")
        ref={"original":original,"canonical":canonical,"redirects_followed":False}
        ref.update({"direct_https_fetch":True} if original==canonical else {"original_head_status":302,"canonical_head_status":200})
        need(stage.manifest.canonical_json(receipt["reference"])==stage.manifest.canonical_json(ref),"Source transport claim mismatch")
        files=receipt["files"];need(type(files) is list and 0<len(files)<=stage.BLOB_CAP,"Source file bound")
        rows=[];total=0;links={}
        for row in files:
            need(type(row) is dict and set(row)=={"path","git_mode","git_blob","bytes","sha256"},"Source file shape")
            path=row["path"];full=dest+"/"+path
            stage.manifest.path_parts(full)
            need(full in expected and full not in git_blobs and row["git_mode"] in ("100644","100755","120000")
                 and type(row["git_blob"]) is str and re.fullmatch("[0-9a-f]{40}",row["git_blob"])
                 and type(row["bytes"]) is int and 0<=row["bytes"]<=stage.RAW_CAP,"Source file identity")
            e=expected[full];kind="symlink" if row["git_mode"]=="120000" else "file"
            need(e["kind"]==kind and e["bytes"]==row["bytes"] and e["sha256"]==row["sha256"]
                 and e["mode"]==(0o777 if kind=="symlink" else 0o755 if row["git_mode"]=="100755" else 0o644),"Source manifest mismatch")
            rows.append((path,row["git_mode"],row["git_blob"]))
            if kind=="symlink":links[path]=e["target"]
            git_blobs[full]=row["git_blob"];total+=row["bytes"];rows_count+=1
        need(type(receipt["tracked_blob_count"]) is int and receipt["tracked_blob_count"]==len(files)
             and type(receipt["tracked_bytes"]) is int and receipt["tracked_bytes"]==total and stage.tree_hash(rows)==tree,"Canonical source tree/count mismatch")
        if name=="libiconv":stage.nested_preflight(rows,"gnulib")
        stage.validate_repo_links(rows,links)
        tracked+=total;need(tracked<=stage.RAW_CAP and rows_count<=stage.BLOB_CAP,"Aggregate source bound")
    need(set(git_blobs)=={n for n in expected if n.startswith("sources/")},"Unlisted source files")
    recipes={c["staged_recipe"]:c["recipe_sha256"] for c in components}
    tools={"tools/"+n:stage.sha_file(cwd/"windows"/n) for n in ("fresh_ffbuild_source_stage.py","staged_source_manifest.py","fresh_libiconv_index.py")}
    need(set(expected)==set(git_blobs)|set(recipes)|set(tools),"Extra non-source stage files")
    dirs={e["path"] for e in m["entries"] if e["kind"]=="directory"}
    implied={str(parent) for n in expected for parent in PurePosixPath(n).parents if str(parent)!="."}
    need(dirs==implied,"Unexpected stage directory set")
    for n,d in {**recipes,**tools}.items():
        need(expected[n]["kind"]=="file" and expected[n]["sha256"]==d,"Recipe/tool bytes mismatch")
    return git_blobs,tracked

def verify_group(files,ident,pin,cwd,deadline,*,group=stage.BASE_GROUP):
    profile,_,_=stage.source_profile(group)
    m=stage.manifest.parse_manifest(files["staged.json"],pin["manifest_sha256"],deadline)
    need(m["recipe_revision"]==ident["producer_revision"],"Stage producer revision mismatch")
    git_blobs,tracked=source_index(files["full-git-trees.json"],m,cwd,group=group)
    evidence={n:{"bytes":len(b),"sha256":sha(b)} for n,b in files.items() if n!="receipt.json"}
    _,_,_,commit,tree,_=profile[1]
    metadata=iconv_index.metadata(files["libiconv.commit-body"],files["libiconv.shallow"],commit,tree)
    need(stage.manifest.canonical_json(metadata)==files["libiconv-commit-metadata.json"],"Same-fetch original Git metadata mismatch")
    expected=stage.make_receipt(ident,pin["manifest_sha256"],tracked,evidence,metadata,group=group)
    need(stage.manifest.canonical_json(expected)==files["receipt.json"],"Stage receipt identity/claim mismatch")
    with gzip.GzipFile(fileobj=io.BytesIO(files["staged-tree.tar.gz"])) as stream:
        check=stage.verify_tar(stream,files["staged.json"],pin["manifest_sha256"],deadline=deadline)
    need(stage.manifest.canonical_json(check)==files["archive-verification.json"],"Producer archive verifier receipt mismatch")
    return m,git_blobs,check,metadata

def materialize(archive,m,git_blobs,dest,deadline):
    """Second pass on already authenticated ZIP bytes. Never tar.extract."""
    stage.no_symlink_chain(dest.parent);need(not dest.exists() and not dest.is_symlink(),"Fresh owned stage required")
    dest.mkdir();dest.chmod(0o755)
    rows={e["path"]:e for e in m["entries"]};seen=set();links=[]
    # Create only expected directories before regular files, links last.
    for name in sorted((n for n,e in rows.items() if e["kind"]=="directory"),key=lambda n:(n.count("/"),n)):
        (dest/name).mkdir()
    # verify_tar has already validated all plain USTAR headers and raw byte cap.
    # The exact same immutable in-memory compressed bytes feed this second pass.
    with gzip.GzipFile(fileobj=io.BytesIO(archive)) as gz, tarfile.open(fileobj=gz,mode="r|") as tf:
        for member in tf:
            stage.manifest.check_time(deadline)
            if member.name=="stage":continue
            need(member.name.startswith("stage/"),"Unexpected materialization path")
            name=member.name[len("stage/"):];need(name in rows and name not in seen,"Unexpected materialization member")
            seen.add(name);e=rows[name];path=dest/name
            if e["kind"]=="directory":
                need(member.isdir(),"Directory mismatch");continue
            if e["kind"]=="symlink":
                need(member.issym() and member.linkname==e["target"],"Link mismatch")
                data=e["target"].encode();git=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
                need(git==git_blobs[name],"Symlink Git blob mismatch")
                links.append((path,e["target"]));continue
            need(member.isfile() and member.size==e["bytes"] and not path.exists(),"Regular file mismatch")
            source=tf.extractfile(member);need(source is not None,"Missing regular member payload")
            left=member.size;digest=hashlib.sha256();git=hashlib.sha1(b"blob "+str(left).encode()+b"\0")
            with source,path.open("xb") as out:
                while left:
                    stage.manifest.check_time(deadline)
                    b=source.read(min(left,1024**2));need(bool(b),"Short file payload")
                    out.write(b);digest.update(b);git.update(b);left-=len(b)
                need(not source.read(1),"Long file payload")
            need(digest.hexdigest()==e["sha256"] and (name not in git_blobs or git.hexdigest()==git_blobs[name]),"Materialized file/Git blob hash mismatch")
            path.chmod(e["mode"])
    need(seen==set(rows),"Missing materialized members")
    for path,target in links:
        need(not path.exists() and not path.is_symlink(),"Link collision")
        os.symlink(target,path)
    for name in sorted((n for n,e in rows.items() if e["kind"]=="directory"),key=lambda n:(-n.count("/"),n)):
        (dest/name).chmod(rows[name]["mode"])

def prepare_group(raw,ident,pin,cwd,work,*,group=stage.BASE_GROUP):
    profile,_,_=stage.source_profile(group)
    files=unzip(raw,pin);deadline=time.monotonic()+300
    m,blobs,archive,metadata=verify_group(files,ident,pin,cwd,deadline,group=group)
    materialize(files["staged-tree.tar.gz"],m,blobs,work/"stage",deadline)
    manifest_path=work/"staged.json";manifest_path.write_bytes(files["staged.json"])
    verified=stage.manifest.verify(str(work/"stage"),str(manifest_path),pin["manifest_sha256"])
    need(stage.manifest.canonical_json(verified)==files["stage-verification.json"],"Materialized stage and producer witness differ")
    # Reconstruct authentic Git objects/index only on a second owned copy.
    # The verified materialized stage is never modified. Local Git protocols,
    # hooks, templates, global configuration and external diff are disabled;
    # no source code or generator executes and no network namespace claim.
    index_copy=work/"iconv-index-copy";scratch=work/"index-scratch";out=work/"index-output"
    scratch.mkdir();out.mkdir()
    shutil.copytree(work/"stage/sources/iconv",index_copy,symlinks=True)
    runner=stage.Runner(scratch,out)
    records=load(files["full-git-trees.json"])["repositories"]
    _,_,_,commit,tree,_=profile[1]
    index_receipt=iconv_index.reconstruct(runner,index_copy,records[1]["files"],files["libiconv.commit-body"],files["libiconv.shallow"],commit,tree)
    git=Path(shutil.which("git",path=runner.env["PATH"])).resolve(strict=True)
    index_receipt["git_tool_sha256"]=stage.sha_file(git)
    index_receipt["git_version"]=runner.run(iconv_index.LOCAL_GIT+["--version"],index_copy).strip().decode()
    post=stage.manifest.verify(str(work/"stage"),str(manifest_path),pin["manifest_sha256"])
    need(stage.manifest.canonical_json(post)==files["stage-verification.json"],"Immutable source stage changed after local index proof")
    # The original mode bits remain manifest-bound. A future same-job isolated
    # build must mount this path READ ONLY and reverify before/after; chmod is
    # not a container boundary. No build is performed in this consumer.
    result={"schema":"rillframe-windows-fresh-source-consumer-v1",**ident,
            "source_artifact_id":pin["id"],"source_artifact_sha256":pin["digest"],"stage_manifest_sha256":pin["manifest_sha256"],
            "producer_receipt_sha256":sha(files["receipt.json"]),
            "archive_entries_verified":archive["verified_entry_count"],"git_blob_count_verified":len(blobs),
            "status":"SOURCE_STAGE_AND_LOCAL_INDEX_VERIFIED_NOT_BUILT",
            "source_zip_bytes_verified":True,"source_group_materialized_verified":True,
            "readonly_guest_mount_verified":False,"same_run_build_consumed":False,
            "libiconv_original_commit_body_and_shallow_available":True,
            "libiconv_authentic_index_reconstruction_verified":True,"libiconv_commit_metadata":metadata,"libiconv_index":index_receipt,
            "source_stage_unchanged_after_index":True,
            "all_required_inputs_verified":False,"source_assembly_verified":False,"opaque_ffbuild_inputs_replaced":False,
            "actual_complete_toolchain_source_verified":False,"actual_link_closure_verified":False,
            "notice_completeness_verified":False,"relink_verified":False,"release_authorized":False}
    if group in (stage.LIBPNG_GROUP,stage.XZ_GROUP,stage.FOUNDATION_GROUP,stage.LEAF_B_GROUP,stage.LEAF_A_GROUP,stage.LEAF_C_GROUP):result["source_group"]=group
    return result

def main():
    ident,pin=request_identity(os.environ);group=stage.source_group_from_env(os.environ);token=os.environ.pop("GH_TOKEN","")
    # Never retain token or signed URL in output or pass to subprocesses.
    raw=download(ident,pin,token);del token
    root=Path(os.environ["RUNNER_TEMP"]);stage.no_symlink_chain(root)
    need(shutil.disk_usage(root).free>=2*1024**3,"Owned stage disk floor")
    with tempfile.TemporaryDirectory(prefix="fresh-source-consumer-",dir=root) as temp:
        result=prepare_group(raw,ident,pin,Path.cwd(),Path(temp),group=group)
        print(stage.manifest.canonical_json(result).decode().strip())
    # Proof-only CLI discards materialized bytes. Future same-job component
    # builder can invoke prepare_group inside its owned temporary lifetime.

if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("fresh_source_consumer_refused")
