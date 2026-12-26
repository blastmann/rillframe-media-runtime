"""Original libiconv commit metadata proof; no upstream checkout, build or archive."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import full_git_stage as stage

BRANCH = "refs/heads/proof/windows-media-libiconv-commit-object-20261226"
NAME, ORIGINAL, CANONICAL, COMMIT, TREE, DEST = stage.PROFILE[0]
COMMIT_CAP = 64 * 1024
SHA256 = re.compile("[0-9a-f]{64}")
STAGE_RUN = 51910331380
STAGE_HEAD = "63da26bccfcfb380af5c6b4fd026369f0d6bedb1"
STAGE_ARTIFACT = 17896947448
STAGE_RECEIPT_SHA = "5d87598bd63741414772136d315990dc02cec40a607795fda61e9d15270a0631"
STAGE_MANIFEST_SHA = "eb459e481b4594adf9e3898a1d159a0017473364a6538f7c655d93ba0451ba75"
STAGE_FULL_TREES_SHA = "352a262eb9f7c0eb556050f003d45d3b7bd51c34404ceecde5e2818f3d79585e"

def sha(b): return hashlib.sha256(b).hexdigest()
def need(ok,msg): stage.need(ok,msg)

def commit_object(body, commit, tree):
    """The raw body, not JSON/API-derived reserialization, is required."""
    need(type(body) is bytes and 0<len(body)<=COMMIT_CAP and b"\0" not in body,"raw commit body bound")
    raw=b"commit "+str(len(body)).encode("ascii")+b"\0"+body
    need(hashlib.sha1(raw).hexdigest()==commit,"raw commit identity mismatch")
    headers,sep,_=body.partition(b"\n\n")
    lines=headers.split(b"\n")
    need(sep and lines[0]==b"tree "+tree.encode("ascii")
         and sum(x.startswith(b"tree ") for x in lines)==1,"raw tree header mismatch")
    parents=[]
    for line in lines[1:]:
        if line.startswith(b"parent "):
            need(re.fullmatch(rb"parent [0-9a-f]{40}",line) is not None,"invalid parent header")
            parents.append(line[7:].decode("ascii"))
    need(len(set(parents))==len(parents) and len(parents)<=64,"invalid parent list")
    return {"commit":commit,"tree":tree,"parents":parents,"body_bytes":len(body),
            "body_sha256":sha(body),"raw_git_object_sha256":sha(raw)}

def shallow_identity(raw, commit, parents, is_shallow):
    # We do not infer or invent a shallow marker. A later reconstruction
    # can only use an exact marker written by the actual depth-one fetch.
    need(is_shallow is True and bool(parents) and raw==commit.encode("ascii")+b"\n",
         "exact single shallow boundary required; no invented ancestry")
    return {"is_shallow_repository":True,"shallow_file_bytes":len(raw),
            "shallow_file_sha256":sha(raw),"boundary_commit":commit}

def distinct(items):
    d={}
    for k,v in items:
        need(k not in d,"duplicate JSON key");d[k]=v
    return d

def stage_metadata_preflight(manifest_raw, trees_raw):
    """Read-only metadata check, not staging, execution or native acceptance."""
    need(type(manifest_raw) is bytes and type(trees_raw) is bytes and
         0<len(manifest_raw)<=32*1024**2 and 0<len(trees_raw)<=32*1024**2,
         "stage metadata bound")
    need(sha(manifest_raw)==STAGE_MANIFEST_SHA and sha(trees_raw)==STAGE_FULL_TREES_SHA,
         "exact observed stage metadata receipt required")
    mf=json.loads(manifest_raw,object_pairs_hook=distinct)
    full=json.loads(trees_raw,object_pairs_hook=distinct)
    need(full["schema"]=="paired-full-git-tree-v1" and len(full["repositories"])==2,
         "exact paired Git receipts required")
    entries={x["path"]:x for x in mf["entries"]}
    need(len(entries)==len(mf["entries"]),"duplicate stage path")
    scripts={"sources/iconv/autogen.sh":"c903f27571383e80e553a9c5933df3f2c1bb1756",
             "sources/iconv/Makefile.devel":"efcf358362cf20763eb883b88663491c99ac733e",
             "sources/iconv/libcharset/autogen.sh":"d3233095e943e7bcc5241726b1836e5af0be90bb",
             "sources/iconv/gnulib/gnulib-tool":"ea1496ffed307e110a3a32a43a354568916e05d0"}
    observed={}
    for spec, record in zip(stage.PROFILE,full["repositories"],strict=True):
        name,original,canonical,commit,tree,dest=spec
        need((record["name"],record["commit"],record["tree"],record["destination"])==(name,commit,tree,dest),"stage repo identity mismatch")
        rows=[(x["path"],x["git_mode"],x["git_blob"]) for x in record["files"]]
        need(stage.tree_hash(rows)==tree,"stage metadata reconstructed root mismatch")
        for x in record["files"]:
            path=dest+"/"+x["path"]
            item=entries[path]
            need(item["sha256"]==x["sha256"] and item["bytes"]==x["bytes"],"stage/blob metadata mismatch")
            if path in scripts:
                need(x["git_blob"]==scripts[path],"audited bootstrap script blob mismatch")
                observed[path]=scripts[path]
    need(observed==scripts and not any("/.git/" in n or n.endswith("/.git") for n in entries),
         "bootstrap source preconditions not met")
    return {"stage_metadata_pins_verified":True,"audited_script_blobs":observed,
            "actual_stage_bytes_verified_by_this_function":False,"bootstrap_authorized":False}

def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux"
         and os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-media-runtime"
         and os.environ.get("GITHUB_EVENT_NAME")=="push" and os.environ.get("GITHUB_REF")==BRANCH,
         "exact hosted metadata proof branch required")
    revision=os.environ.get("GITHUB_SHA","")
    need(re.fullmatch("[0-9a-f]{40}",revision),"producer revision required")
    cwd=Path.cwd();out=cwd/"libiconv-commit-object-proof-out"
    need(not out.exists() and not out.is_symlink(),"proof output exists")
    temp_root=Path(os.environ["RUNNER_TEMP"]);stage.no_symlink_chain(temp_root)
    need(shutil.disk_usage(temp_root).free>=2*1024**3,"runner free-space floor")
    out.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="libiconv-commit-proof-",dir=temp_root) as temp:
            runner=stage.Runner(Path(temp),out)
            need(runner.run(stage.GIT+["rev-parse","HEAD"],cwd).strip().decode()==revision,"producer revision mismatch")
            need(not runner.run(stage.GIT+["status","--porcelain","--untracked-files=no"],cwd),"tracked producer files changed")
            identity=stage.canonical_identity(ORIGINAL,CANONICAL)
            repo=runner.scratch/"libiconv";repo.mkdir()
            runner.run(stage.GIT+["init","--bare","."],repo)
            # Same already validated canonical fetch route. Filter capability was
            # not established, so acquisition can transfer source blobs into
            # owned scratch; no upstream archive or checkout is retained.
            runner.run(stage.GIT+["fetch","--no-tags","--no-recurse-submodules","--depth=1",CANONICAL,COMMIT],repo)
            need(runner.run(stage.GIT+["rev-parse","--show-object-format"],repo).strip()==b"sha1","unexpected object format")
            need(runner.run(stage.GIT+["rev-parse","FETCH_HEAD^{commit}"],repo).strip().decode()==COMMIT,"exact commit mismatch")
            need(runner.run(stage.GIT+["rev-parse",COMMIT+"^{tree}"],repo).strip().decode()==TREE,"exact tree mismatch")
            runner.run(stage.GIT+["fsck","--strict","--no-reflogs",COMMIT],repo)
            body=runner.run(stage.GIT+["cat-file","commit",COMMIT],repo,cap=COMMIT_CAP)
            info=commit_object(body,COMMIT,TREE)
            shallow=repo/"shallow";s=shallow.lstat()
            need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size==41,"actual shallow marker bounds")
            sr=shallow.read_bytes()
            boundary=shallow_identity(sr,COMMIT,info["parents"],
                runner.run(stage.GIT+["rev-parse","--is-shallow-repository"],repo).strip()==b"true")
            (out/"libiconv.commit-body").write_bytes(body);(out/"shallow").write_bytes(sr)
            receipt={"schema":"libiconv-original-commit-object-proof-v1","producer_revision":revision,
                     "source_endpoint":identity,"commit_object":info,"shallow_boundary":boundary,
                     "prior_stage_observation":{"run_id":STAGE_RUN,"head":STAGE_HEAD,"artifact_id":STAGE_ARTIFACT,
                     "producer_receipt_sha256":STAGE_RECEIPT_SHA,"manifest_sha256":STAGE_MANIFEST_SHA,
                     "full_git_trees_sha256":STAGE_FULL_TREES_SHA,"actual_stage_reverified_by_this_run":False},
                     "source_blobs_may_have_been_fetched_into_owned_scratch":True,"source_archive_retained":False,
                     "source_checkout_performed":False,"source_execution_performed":False,
                     "git_metadata_reconstruction_performed":False,"bootstrap_performed":False,"build_performed":False,
                     "source_assembly_verified":False,"historical_binary_correspondence_verified":False,
                     "relink_verified":False,"release_authorized":False}
            (out/"receipt.json").write_bytes(stage.manifest.canonical_json(receipt))
            need(stage.size(out)<=128*1024,"metadata artifact bound");runner.check()
    except BaseException:
        shutil.rmtree(out);raise

if __name__=="__main__":main()
