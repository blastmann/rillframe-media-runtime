"""Exact same-repo proof artifact intake; no source download or unsafe extract."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import time
import urllib.parse
import urllib.request
import urllib.error
import zipfile
import full_git_stage as stage
import libiconv_commit_metadata as meta

BASE="https://api.github.com/repos/blastmann/rillframe-media-runtime/actions/artifacts/"
STAGE=(17896947448,51910331380,"63da26bccfcfb380af5c6b4fd026369f0d6bedb1",21310414,"221aeb820e3d7abddc850416eb20d11fadaa6a85ad06ec73b6c123addc8dfb9d")
COMMIT=(17896639247,51911051297,"078b51fff7f1b78ea24ff3dc120e862b6f60ed35",2652,"c8230204175087b1a61ec324398a7d034a6803aed48793728c13021a05324a0a")
COMMIT_RECEIPT="5f457677501575887c334929c76d9d28cfed62bcc0cf2a1f9b7bac54913963dd"
BODY_SHA="211a6e53759635450d18da2222f468c70ce45905bde93f525ccc83bf47c1252a"
SHALLOW_SHA="ad757afb226288a4c0ea8d8af1082068d6d1fbe230529b2c3b61c8d376a69032"
STAGE_ZIP_NAMES={"receipt.json","staged.json","full-git-trees.json","stage-verification.json","staged-tree.tar.gz"}
COMMIT_ZIP_NAMES={"receipt.json","libiconv.commit-body","shallow"}
RAW_TAR_SHA="5c2779d0463efa6a045c9d331da9edccdb88a4c5ee85d16469d26ea80601210c"
RAW_TAR_BYTES=98590720
CAP=384*1024**2

def need(ok,msg):stage.need(ok,msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def load(b):return json.loads(b,object_pairs_hook=meta.distinct)

def signed_url(value):
    # GitHub Actions v4 result storage, never arbitrary redirect or credentials.
    u=urllib.parse.urlsplit(value)
    need(u.scheme=="https" and u.username is None and u.password is None and u.port is None
         and not u.fragment and bool(u.query) and
         re.fullmatch(r"productionresultssa[0-9]+\.blob\.core\.windows\.net",u.hostname or "")
         and u.path.startswith("/actions-results/"),"unknown artifact signed storage endpoint")
    return value

def read_bounded(resp,n,deadline):
    need(resp.headers.get("Content-Encoding","identity")=="identity","unexpected response encoding")
    raw=bytearray()
    while len(raw)<=n:
        need(time.monotonic()<deadline,"artifact transfer deadline")
        b=resp.read(min(n+1-len(raw),1024**2))
        if not b:break
        raw.extend(b)
    need(len(raw)<=n,"artifact byte bound")
    return bytes(raw)

def download(pin,token):
    id,run,head,n,digest=pin
    need(pin in (STAGE,COMMIT),"unknown artifact pin")
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}),stage.NoRedirect())
    headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28","Accept-Encoding":"identity","User-Agent":"rillframe-index-proof"}
    url=BASE+str(id)
    with op.open(urllib.request.Request(url,headers=headers),timeout=20) as r:
        need(r.status==200 and r.geturl()==url,"artifact metadata endpoint mismatch")
        d=load(read_bounded(r,128*1024,time.monotonic()+30))
    expiry, prefix = ("2026-12-29T06:39:06Z", "libiconv-paired-stage-proof-") if pin==STAGE else ("2026-12-29T06:45:25Z", "libiconv-commit-object-proof-")
    need(d["expires_at"]==expiry and d["name"]==prefix+head and d["id"]==id and d["size_in_bytes"]==n and d["digest"]=="sha256:"+digest and d["expired"] is False
         and d["workflow_run"]["id"]==run and d["workflow_run"]["head_sha"]==head
         and d["workflow_run"]["repository_id"]==1493325198 and d["workflow_run"]["head_repository_id"]==1493325198,
         "artifact metadata mismatch")
    try:
        with op.open(urllib.request.Request(url+"/zip",headers=headers),timeout=20):
            raise ValueError("expected one artifact redirect")
    except urllib.error.HTTPError as e:
        with e:
            need(e.code==302 and e.geturl()==url+"/zip","artifact redirect mismatch")
            dest=signed_url(e.headers.get("Location",""))
    # Fresh request, no auth header/token and no second redirect.
    with op.open(urllib.request.Request(dest,headers={"Accept-Encoding":"identity","User-Agent":"rillframe-index-proof"}),timeout=30) as r:
        need(r.status==200 and r.geturl()==dest and r.headers.get("Content-Length") in (None,str(n)),"signed download mismatch")
        b=read_bounded(r,n,time.monotonic()+120)
    need(len(b)==n and sha(b)==digest,"actual ZIP byte identity mismatch")
    return b

def zipped(raw, names):
    result={}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=z.infolist();need(len(rows)==len(names) and set(x.filename for x in rows)==names,"unexpected ZIP members")
        need(sum(x.file_size for x in rows)<=64*1024**2,"ZIP payload bound")
        for x in rows:
            mode=x.external_attr>>16
            need(not x.is_dir() and not x.flag_bits&1 and x.file_size>0 and
                 (stat.S_IFMT(mode) in (0,stat.S_IFREG)),"invalid ZIP regular member")
            result[x.filename]=z.read(x);need(len(result[x.filename])==x.file_size,"ZIP member size mismatch")
    return result

def validate_materials(z,c):
    need(sha(z["receipt.json"])==meta.STAGE_RECEIPT_SHA and sha(c["receipt.json"])==COMMIT_RECEIPT,"receipt SHA mismatch")
    recipe=load(z["receipt.json"])
    need(set(recipe["files"])==STAGE_ZIP_NAMES-{"receipt.json"},"stage exact material set")
    for name,x in recipe["files"].items():
        need(x["sha256"]==sha(z[name]) and x["bytes"]==len(z[name]),"stage material SHA mismatch")
    need(sha(z["staged-tree.tar.gz"])=="bd47af51ea3b94908a29770c902838629167ea647dffc737c8564846b24ed9f7","stage tar identity")
    need(sha(c["libiconv.commit-body"])==BODY_SHA and sha(c["shallow"])==SHALLOW_SHA,"raw commit material SHA mismatch")
    info=meta.commit_object(c["libiconv.commit-body"],meta.COMMIT,meta.TREE)
    cr=load(c["receipt.json"])
    need(cr["commit_object"]==info and meta.shallow_identity(c["shallow"],meta.COMMIT,info["parents"],True)==cr["shallow_boundary"],"commit receipt mismatch")
    meta.stage_metadata_preflight(z["staged.json"],z["full-git-trees.json"])
    m=stage.manifest.parse_manifest(z["staged.json"],meta.STAGE_MANIFEST_SHA)
    return m

class Bounded:
    def __init__(self,g):self.g=g;self.total=0;self.digest=hashlib.sha256()
    def read(self,n):
        need(0<=n<=16*1024**2,"tar read limit")
        b=self.g.read(n);self.total+=len(b);need(self.total<=RAW_TAR_BYTES,"raw tar bound")
        self.digest.update(b);return b

def pass_tar(raw,manifest,dest=None):
    expected={e["path"]:e for e in manifest["entries"]};seen=set();root=False;links=[]
    f=Bounded(gzip.GzipFile(fileobj=io.BytesIO(raw)))
    with tarfile.open(fileobj=f,mode="r|") as tf:
        for m in tf:
            need(set(m.pax_headers)<={"path","linkpath","mtime","atime","ctime"} and not m.issparse(),"unexpected tar metadata")
            name=m.name.rstrip("/")
            if name=="stage":
                need(not root and m.isdir() and m.size==0,"invalid stage root");root=True;continue
            need(root and name.startswith("stage/"),"unexpected tar root")
            p=name[6:];stage.manifest.path_parts(p)
            need(p in expected and p not in seen,"extra or duplicate tar path");seen.add(p)
            e=expected[p];need(m.mode==e["mode"],"tar mode mismatch")
            if e["kind"]=="directory":
                need(m.isdir() and m.size==0,"tar directory mismatch")
                if dest is not None:stage.safe_mkdir(dest,p)
            elif e["kind"]=="symlink":
                need(m.issym() and m.size==0 and m.linkname==e["target"],"tar symlink mismatch")
                if dest is not None:links.append((dest/p,e["target"]))
            else:
                need(m.isfile() and m.size==e["bytes"],"tar file mismatch")
                digest=hashlib.sha256();source=tf.extractfile(m);need(source is not None,"tar member missing")
                out=None
                try:
                    if dest is not None:
                        parent=stage.safe_mkdir(dest,p.rpartition("/")[0])
                        out=(parent/p.rpartition("/")[2]).open("xb")
                    left=m.size
                    while left:
                        b=source.read(min(left,1024**2));need(bool(b),"truncated tar member")
                        left-=len(b);digest.update(b)
                        if out is not None:out.write(b)
                    need(digest.hexdigest()==e["sha256"],"tar file SHA mismatch")
                finally:
                    if out is not None:out.close()
                if dest is not None:(dest/p).chmod(e["mode"])
    while f.read(1024**2):pass
    need(root and seen==expected.keys() and f.total==RAW_TAR_BYTES and f.digest.hexdigest()==RAW_TAR_SHA,"raw tar identity or membership mismatch")
    if dest is not None:
        for path,target in links:
            need(path.parent.is_dir() and not path.parent.is_symlink() and not path.exists() and not path.is_symlink(),"link output collision")
            os.symlink(target,path)
        for e in reversed(manifest["entries"]):
            if e["kind"]=="directory":(dest/e["path"]).chmod(e["mode"])

def main():
    # Fixed branch and exact same-repo artifact ids. Token is only used in
    # download() on the API request, never transfer or guest.
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux"
         and os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-media-runtime"
         and os.environ.get("GITHUB_EVENT_NAME")=="push"
         and os.environ.get("GITHUB_REF") in ("refs/heads/proof/windows-media-libiconv-index-20261226",
                                           "refs/heads/proof/windows-media-libiconv-bootstrap-20261226",
                                           "refs/heads/proof/windows-media-libiconv-full-recipe-20261226"),"exact hosted index proof branch")
    import sys
    need(len(sys.argv)==2,"explicit scratch required")
    root=Path(sys.argv[1]);stage.no_symlink_chain(root)
    need(not any(root.iterdir()),"owned empty scratch required")
    token=os.environ.pop("GH_TOKEN","");need(bool(token),"same repository read token required")
    z=zipped(download(STAGE,token),STAGE_ZIP_NAMES);c=zipped(download(COMMIT,token),COMMIT_ZIP_NAMES);del token
    m=validate_materials(z,c)
    # Complete first validation pass occurs before writing any stage file.
    pass_tar(z["staged-tree.tar.gz"],m)
    st=root/"stage";st.mkdir();pass_tar(z["staged-tree.tar.gz"],m,st)
    evidence=root/"evidence";evidence.mkdir()
    for name in ("staged.json","full-git-trees.json"):(evidence/name).write_bytes(z[name])
    for name in ("libiconv.commit-body","shallow"):(evidence/name).write_bytes(c[name])
    verification=stage.manifest.verify(str(st),str(evidence/"staged.json"),meta.STAGE_MANIFEST_SHA)
    (evidence/"host-stage-verification.json").write_bytes(stage.manifest.canonical_json(verification))
    (evidence/"intake.json").write_bytes(stage.manifest.canonical_json({"schema":"libiconv-exact-artifact-intake-v1",
       "stage_zip_sha256":STAGE[4],"commit_zip_sha256":COMMIT[4],"raw_tar_sha256":RAW_TAR_SHA,
       "actual_zip_bytes_verified":True,"all_stage_manifest_members_verified":True,"token_retained":False,
       "bootstrap_performed":False,"release_authorized":False}))

if __name__=="__main__":
    try:main()
    except Exception:
        # Never emit signed URL, token, raw upstream paths or exception text.
        raise SystemExit("exact_artifact_intake_refused")
