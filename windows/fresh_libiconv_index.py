"""Authentic same-fetch libiconv commit metadata and local-only Git index proof."""
import hashlib
from pathlib import Path
import re
import stat
import zlib
import fresh_ffbuild_source_stage as stage

COMMIT_CAP=64*1024
LOCAL_GIT=["git","-c","credential.helper=","-c","core.hooksPath=/dev/null",
           "-c","protocol.allow=never","-c","protocol.https.allow=never",
           "-c","protocol.http.allow=never","-c","protocol.file.allow=never",
           "-c","protocol.ssh.allow=never","-c","protocol.git.allow=never",
           "-c","core.fsmonitor=false","-c","core.autocrlf=false"]

def need(ok,msg):stage.need(ok,msg)
def sha(b):return hashlib.sha256(b).hexdigest()

def commit_object(body,commit,tree):
    need(type(body) is bytes and 0<len(body)<=COMMIT_CAP and b"\0" not in body,"Raw commit bound")
    need(type(commit) is str and re.fullmatch("[0-9a-f]{40}",commit) and type(tree) is str and re.fullmatch("[0-9a-f]{40}",tree),"Pinned Git identity")
    raw=raw_object("commit",body)
    need(hashlib.sha1(raw).hexdigest()==commit,"Raw commit identity mismatch")
    headers,sep,_=body.partition(b"\n\n");lines=headers.split(b"\n")
    need(sep and lines[0]==b"tree "+tree.encode() and sum(x.startswith(b"tree ") for x in lines)==1,"Raw tree header mismatch")
    parents=[]
    for line in lines[1:]:
        if line.startswith(b"parent "):
            need(re.fullmatch(rb"parent [0-9a-f]{40}",line),"Invalid parent header")
            parents.append(line[7:].decode())
    need(0<len(parents)<=64 and len(set(parents))==len(parents),"Invalid original commit parent list")
    return {"commit":commit,"tree":tree,"parents":parents,"body_bytes":len(body),
            "body_sha256":sha(body),"raw_git_object_sha256":sha(raw)}

def shallow_identity(raw,commit,parents,is_shallow):
    need(is_shallow is True and bool(parents) and raw==commit.encode()+b"\n","Actual single shallow marker required")
    return {"is_shallow_repository":True,"shallow_file_bytes":len(raw),"shallow_file_sha256":sha(raw),"boundary_commit":commit}

def metadata(body,shallow,commit,tree):
    info=commit_object(body,commit,tree)
    return {"schema":"fresh-libiconv-commit-metadata-v1","commit_object":info,
            "shallow_boundary":shallow_identity(shallow,commit,info["parents"],True),
            "metadata_from_same_fetch":True,"original_commit_body_reconstructed":False,
            "index_reconstructed":False,"release_authorized":False}

def capture_metadata(r,repo,commit,tree):
    # Read directly from the same actual depth-one bare fetch before deletion;
    # no API-canonicalized body, invented parents or generated boundary bytes.
    body=r.run(LOCAL_GIT+["cat-file","commit",commit],repo,cap=COMMIT_CAP)
    shallow_path=repo/"shallow";info=shallow_path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size==41 and not shallow_path.is_symlink(),"Shallow marker identity")
    with shallow_path.open("rb") as f:shallow=f.read(42)
    need(r.run(LOCAL_GIT+["rev-parse","--is-shallow-repository"],repo).strip()==b"true","Not actual shallow fetch")
    return body,shallow,metadata(body,shallow,commit,tree)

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

def reconstruct(r,work,files,body,shallow,commit,tree):
    need(0<len(files)<=stage.BLOB_CAP and sum(x["bytes"] for x in files)<=stage.RAW_CAP,"Iconv tracked file count/bytes bound")
    need(not (work/".git").exists() and not (work/".git").is_symlink() and not (work/"gnulib/.git").exists() and not (work/"gnulib/.git").is_symlink(),"unexpected Git metadata")
    # Original iconv has no Git symlinks. Nested gnulib's links remain
    # untouched and untracked; both original staged trees were verified.
    rows=[(x["path"],x["git_mode"],x["git_blob"]) for x in files]
    stage.nested_preflight(rows,"gnulib")
    need(stage.tree_hash(rows)==tree,"expected iconv tree mismatch")
    r.run(LOCAL_GIT+["init","--template=","--object-format=sha1","."],work)
    r.run(LOCAL_GIT+["config","--local","core.filemode","true"],work)
    r.run(LOCAL_GIT+["config","--local","core.autocrlf","false"],work)
    r.run(LOCAL_GIT+["config","--local","core.fsmonitor","false"],work)
    objects=work/".git/objects"
    for x in files:
        name=x["path"];need(x["git_mode"] in ("100644","100755"),"unexpected iconv symlink or mode")
        p=work/name;stage.no_symlink_chain(p.parent)
        s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size==x["bytes"] and
            bool(s.st_mode&0o111)==(x["git_mode"]=="100755"),"copied tracked file mode/size mismatch")
        b=p.read_bytes();need(hashlib.sha256(b).hexdigest()==x["sha256"],"copied blob hash mismatch")
        object_writer(objects,"blob",b,x["git_blob"])
    need(write_trees(objects,rows)==tree,"actual written root tree mismatch")
    info=commit_object(body,commit,tree)
    shallow_identity(shallow,commit,info["parents"],True)
    object_writer(objects,"commit",body,commit)
    with (work/".git/shallow").open("xb") as f:f.write(shallow)
    # Detached exact original HEAD, no git commit and no forged parents.
    r.run(LOCAL_GIT+["update-ref","--no-deref","HEAD",commit],work)
    r.run(LOCAL_GIT+["read-tree",commit],work)
    need(r.run(LOCAL_GIT+["rev-parse","HEAD"],work).strip().decode()==commit,"HEAD mismatch")
    need(r.run(LOCAL_GIT+["rev-parse","HEAD^{tree}"],work).strip().decode()==tree,"HEAD tree mismatch")
    need(r.run(LOCAL_GIT+["rev-parse","--is-shallow-repository"],work).strip()==b"true","shallow state mismatch")
    need((work/".git/HEAD").read_bytes()==commit.encode()+b"\n","not detached exact HEAD")
    r.run(LOCAL_GIT+["fsck","--strict","--no-reflogs","HEAD"],work)
    raw_index=r.run(LOCAL_GIT+["ls-files","--stage","-z"],work)
    need(parse_index(raw_index)=={n:(m,h) for n,m,h in rows},"actual Git index mismatch")
    # No external diff or textconv. Original build recipe's diff requires
    # correct index and baseline tracked working file content.
    r.run(LOCAL_GIT+["diff","--quiet","--no-ext-diff","--no-textconv","--"],work)
    r.run(LOCAL_GIT+["diff","--cached","--quiet","--no-ext-diff","--no-textconv","--"],work)
    po=next(x for x in files if x["path"]=="srcm4/po.m4")
    need(r.run(LOCAL_GIT+["rev-parse",":srcm4/po.m4"],work).strip().decode()==po["git_blob"],"po.m4 baseline index mismatch")
    need(not (work/"gnulib/.git").exists() and not (work/"gnulib/.git").is_symlink(),"nested gnulib unexpectedly has Git metadata")
    return {"head":commit,"tree":tree,"parents":info["parents"],"actual_git_index_sha256":hashlib.sha256(raw_index).hexdigest(),
        "actual_index_entries":len(rows),"actual_index_paths_modes_oids_match":True,"git_fsck_pass":True,
        "tracked_worktree_diff_quiet":True,"cached_diff_quiet":True,"po_m4_index_blob":po["git_blob"],
        "gnulib_git_metadata_absent":True,"shallow_marker_sha256":hashlib.sha256(shallow).hexdigest(),
        "local_git_only":True,"network_isolation_verified":False,"readonly_guest_mount_verified":False,
        "bootstrap_performed":False,"compiler_or_linker_executed":False,"source_assembly_verified":False,
        "historical_binary_correspondence_verified":False,"relink_verified":False,"release_authorized":False}
