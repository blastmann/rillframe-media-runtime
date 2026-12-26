"""Offline guest index reconstruction. Never execute source or bootstrap."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import zlib
import full_git_stage as stage
import libiconv_commit_metadata as meta
import libiconv_index_intake as intake

def need(ok,msg):stage.need(ok,msg)
def raw_object(kind,body):
    need(kind in ("blob","tree","commit"),"unexpected Git object type")
    return kind.encode()+b" "+str(len(body)).encode()+b"\0"+body

def object_writer(directory,kind,body,expected=None):
    raw=raw_object(kind,body);oid=hashlib.sha1(raw).hexdigest()
    need(expected is None or oid==expected,"Git object identity mismatch")
    parent=directory/oid[:2];parent.mkdir(exist_ok=True)
    need(parent.is_dir() and not parent.is_symlink(),"object directory alias")
    path=parent/oid[2:]
    if path.exists():
        need(path.is_file() and not path.is_symlink() and zlib.decompress(path.read_bytes())==raw,"duplicate Git object mismatch")
    else:
        with path.open("xb") as f:f.write(zlib.compress(raw))
    return oid

def write_trees(objects, rows):
    root={}
    for name,mode,oid in rows:
        stage.manifest.path_parts("sources/iconv/"+name)
        d=root;parts=name.split("/")
        for n in parts[:-1]:
            child=d.setdefault(n,{});need(isinstance(child,dict),"tree path collision");d=child
        need(parts[-1] not in d,"tree duplicate leaf");d[parts[-1]]=(mode,oid)
    def recurse(d):
        values=[]
        for name,v in d.items():
            raw=name.encode()
            if isinstance(v,dict):mode="40000";oid=recurse(v);sort=raw+b"/"
            else:mode,oid=v;sort=raw
            values.append((sort,mode.encode()+b" "+raw+b"\0"+bytes.fromhex(oid)))
        return object_writer(objects,"tree",b"".join(x for _,x in sorted(values)))
    return recurse(root)

def parse_index(raw):
    need(raw.endswith(b"\0") and len(raw)<=stage.META_CAP,"index listing bound")
    result={}
    for line in raw[:-1].split(b"\0"):
        h,sep,p=line.partition(b"\t");parts=h.split(b" ")
        need(sep and len(parts)==3 and parts[0] in (b"100644",b"100755") and stage.HEX.fullmatch(parts[1]) and parts[2]==b"0","invalid index mode/OID/stage")
        name=p.decode("utf-8",errors="strict");stage.manifest.path_parts("sources/iconv/"+name)
        need(name not in result and name!="gnulib" and not name.startswith("gnulib/"),"index contains duplicate or nested source")
        result[name]=(parts[0].decode(),parts[1].decode())
    return result

def reconstruct(r,work,files,body,shallow):
    need(len(files)==727 and sum(x["bytes"] for x in files)==17454065,"exact iconv tracked file count/bytes")
    need(not (work/".git").exists() and not (work/".git").is_symlink() and not (work/"gnulib/.git").exists() and not (work/"gnulib/.git").is_symlink(),"unexpected Git metadata")
    # Original iconv has no Git symlinks. Nested gnulib's links remain
    # untouched and untracked; both original staged trees were verified.
    rows=[(x["path"],x["git_mode"],x["git_blob"]) for x in files]
    stage.nested_preflight(rows,"gnulib")
    need(stage.tree_hash(rows)==meta.TREE,"expected iconv tree mismatch")
    r.run(stage.GIT+["init","--template=","--object-format=sha1","."],work)
    r.run(stage.GIT+["config","--local","core.filemode","true"],work)
    r.run(stage.GIT+["config","--local","core.autocrlf","false"],work)
    objects=work/".git/objects"
    for x in files:
        name=x["path"];need(x["git_mode"] in ("100644","100755"),"unexpected iconv symlink or mode")
        p=work/name;stage.no_symlink_chain(p.parent)
        s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size==x["bytes"] and
            bool(s.st_mode&0o111)==(x["git_mode"]=="100755"),"copied tracked file mode/size mismatch")
        b=p.read_bytes();need(hashlib.sha256(b).hexdigest()==x["sha256"],"copied blob hash mismatch")
        object_writer(objects,"blob",b,x["git_blob"])
    need(write_trees(objects,rows)==meta.TREE,"actual written root tree mismatch")
    info=meta.commit_object(body,meta.COMMIT,meta.TREE)
    need(meta.shallow_identity(shallow,meta.COMMIT,info["parents"],True)["shallow_file_sha256"]==intake.SHALLOW_SHA,"verified shallow marker mismatch")
    object_writer(objects,"commit",body,meta.COMMIT)
    with (work/".git/shallow").open("xb") as f:f.write(shallow)
    # Detached exact original HEAD, no git commit and no forged parents.
    r.run(stage.GIT+["update-ref","--no-deref","HEAD",meta.COMMIT],work)
    r.run(stage.GIT+["read-tree",meta.COMMIT],work)
    need(r.run(stage.GIT+["rev-parse","HEAD"],work).strip().decode()==meta.COMMIT,"HEAD mismatch")
    need(r.run(stage.GIT+["rev-parse","HEAD^{tree}"],work).strip().decode()==meta.TREE,"HEAD tree mismatch")
    need(r.run(stage.GIT+["rev-parse","--is-shallow-repository"],work).strip()==b"true","shallow state mismatch")
    need((work/".git/HEAD").read_bytes()==meta.COMMIT.encode()+b"\n","not detached exact HEAD")
    r.run(stage.GIT+["fsck","--strict","--no-reflogs","HEAD"],work)
    raw_index=r.run(stage.GIT+["ls-files","--stage","-z"],work)
    need(parse_index(raw_index)=={n:(m,h) for n,m,h in rows},"actual Git index mismatch")
    # No external diff or textconv. Original build recipe's diff requires
    # correct index and baseline tracked working file content.
    r.run(stage.GIT+["diff","--quiet","--no-ext-diff","--no-textconv","--"],work)
    r.run(stage.GIT+["diff","--cached","--quiet","--no-ext-diff","--no-textconv","--"],work)
    po=next(x for x in files if x["path"]=="srcm4/po.m4")
    need(r.run(stage.GIT+["rev-parse",":srcm4/po.m4"],work).strip().decode()==po["git_blob"],"po.m4 baseline index mismatch")
    need(not (work/"gnulib/.git").exists() and not (work/"gnulib/.git").is_symlink(),"nested gnulib unexpectedly has Git metadata")
    return {"head":meta.COMMIT,"tree":meta.TREE,"parents":info["parents"],"actual_git_index_sha256":hashlib.sha256(raw_index).hexdigest(),
        "actual_index_entries":len(rows),"actual_index_paths_modes_oids_match":True,"git_fsck_pass":True,
        "tracked_worktree_diff_quiet":True,"cached_diff_quiet":True,"po_m4_index_blob":po["git_blob"],
        "gnulib_git_metadata_absent":True,"shallow_marker_sha256":hashlib.sha256(shallow).hexdigest(),
        "bootstrap_performed":False,"compiler_or_linker_executed":False,"source_assembly_verified":False,
        "historical_binary_correspondence_verified":False,"relink_verified":False,"release_authorized":False}

def main():
    need(os.name=="posix" and os.getuid()>0 and sorted(p.name for p in Path("/sys/class/net").iterdir())==["lo"],"isolated guest required")
    evidence=Path("/evidence");st=Path("/stage")
    mr=(evidence/"staged.json").read_bytes();tr=(evidence/"full-git-trees.json").read_bytes()
    meta.stage_metadata_preflight(mr,tr)
    observed=stage.manifest.verify(str(st),str(evidence/"staged.json"),meta.STAGE_MANIFEST_SHA)
    need(stage.manifest.canonical_json(observed)==(evidence/"host-stage-verification.json").read_bytes(),"host/guest stage mismatch")
    body=(evidence/"libiconv.commit-body").read_bytes();shallow=(evidence/"shallow").read_bytes()
    need(hashlib.sha256(body).hexdigest()==intake.BODY_SHA and hashlib.sha256(shallow).hexdigest()==intake.SHALLOW_SHA,"original metadata differs")
    work=Path("/work");scratch=work/"index-scratch";scratch.mkdir();out=Path("/out");r=stage.Runner(scratch,out)
    source=work/"iconv";shutil.copytree(st/"sources/iconv",source,symlinks=True)
    records=json.loads(tr,object_pairs_hook=meta.distinct)["repositories"]
    receipt=reconstruct(r,source,records[0]["files"],body,shallow)
    git=Path(shutil.which("git",path=r.env["PATH"])).resolve(strict=True)
    receipt["git_tool_sha256"]=stage.sha_file(git);receipt["git_version"]=r.run(stage.GIT+["--version"],source).strip().decode()
    receipt["guest_stage_verification_sha256"]=hashlib.sha256(stage.manifest.canonical_json(observed)).hexdigest()
    receipt["stage_manifest_sha256"]=meta.STAGE_MANIFEST_SHA
    raw=stage.manifest.canonical_json(receipt);need(len(raw)<=64*1024,"index proof receipt bound")
    sys.stdout.buffer.write(raw)

if __name__=="__main__":
    try:main()
    except (OSError,ValueError,RuntimeError,KeyError,StopIteration):
        raise SystemExit("offline_index_reconstruction_refused")
