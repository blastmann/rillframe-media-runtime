"""Bounded exact source staging only, never checkout or execute upstream code."""
from __future__ import annotations
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
try:
    import resource
except ImportError:
    resource = None
import staged_source_manifest as manifest

BRANCH = "refs/heads/proof/windows-media-libiconv-paired-stage-20261226"
PROFILE = (
    ("libiconv", "https://git.savannah.gnu.org/git/libiconv.git", "https://https.git.savannah.gnu.org/git/libiconv.git",
     "71d2eed23e94264abb1fff81a2caedff0a6ce170", "74970974c10efbc151f418a920baac6603e05db3", "sources/iconv"),
    ("gnulib", "https://git.savannah.gnu.org/git/gnulib.git", "https://https.git.savannah.gnu.org/git/gnulib.git",
     "8682727b796eb810e023bcdbe9a92f3ae6089952", "a1939b311e2c67b58ec9259248ad777c3fc05ef1", "sources/iconv/gnulib"),
)
RECIPE_SHA = "33d34303613a27ddced7d130f668de5b75d566768bd87738571311d6119ecebf"
FILE_CAP = 384 * 1024**2
RAW_CAP = 384 * 1024**2
ART_CAP = 192 * 1024**2
SCRATCH_CAP = 1024**3
BLOB_CAP = 60_000
META_CAP = 8 * 1024**2
HEX = re.compile(rb"[0-9a-f]{40}")

def need(ok, msg):
    if not ok:
        raise ValueError(msg)

def sha_file(f):
    with f.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def size(root):
    total = 0
    for parent, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if not Path(parent,d).is_symlink()]
        for name in files:
            s = Path(parent,name).lstat()
            if stat.S_ISREG(s.st_mode):
                total += s.st_size
    return total

def limits():
    need(resource is not None, "Linux resource bounds required")
    resource.setrlimit(resource.RLIMIT_FSIZE, (FILE_CAP,FILE_CAP))
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))

class Runner:
    def __init__(self, scratch, output):
        self.scratch, self.output = scratch, output
        self.deadline = time.monotonic()+14*60
        home=scratch/"home"; home.mkdir()
        self.env={"PATH":os.defpath+":/usr/bin:/usr/local/bin","HOME":str(home),"LANG":"C","LC_ALL":"C",
                  "TMPDIR":str(scratch),"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0"}
    def check(self):
        need(time.monotonic()<self.deadline, "proof deadline")
        need(size(self.scratch)+size(self.output)<=SCRATCH_CAP, "sampled scratch cap")
    def run(self, argv, cwd, *, stdin=None, target=None, cap=META_CAP):
        self.check()
        log=self.scratch/"cmd.stdout"; err=self.scratch/"cmd.stderr"; out=target or log
        if stdin is not None:
            need(stdin.is_file() and not stdin.is_symlink(), "invalid controlled command input")
        with out.open("wb") as stdout, err.open("wb") as stderr, (stdin.open("rb") if stdin else open(os.devnull,"rb")) as inp:
            p=subprocess.Popen(argv,cwd=cwd,env=self.env,stdin=inp,stdout=stdout,stderr=stderr,start_new_session=True,preexec_fn=limits)
            try:
                until=min(self.deadline,time.monotonic()+240)
                while p.poll() is None:
                    need(time.monotonic()<until,"command deadline")
                    need(out.stat().st_size<=cap and err.stat().st_size<=1024**2,"command output cap")
                    self.check();time.sleep(.25)
                need(p.returncode==0 and out.stat().st_size<=cap and err.stat().st_size<=1024**2,"bounded command failed")
                self.check()
            finally:
                try: os.killpg(p.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                p.wait()
        return None if target else log.read_bytes()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def head(url):
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    req=urllib.request.Request(url, method="HEAD", headers={"Accept-Encoding":"identity","User-Agent":"rillframe-paired-stage"})
    try:
        with op.open(req,timeout=15) as r:
            need(r.geturl()==url,"unapproved redirect")
            return r.status,r.headers
    except urllib.error.HTTPError as e:
        with e: return e.code,e.headers

def canonical_identity(original, canonical):
    suffix="/info/refs?service=git-upload-pack"
    status,h=head(original+suffix)
    need(status==302 and h.get("Location")==canonical+suffix,"original canonical relocation mismatch")
    status,h=head(canonical+suffix)
    need(status==200 and h.get("Content-Type")=="application/x-git-upload-pack-advertisement","canonical service mismatch")
    return {"original":original,"canonical":canonical,"original_head_status":302,"canonical_head_status":200,"redirects_followed":False}

def parse_tree(data, dest):
    need(type(data) is bytes and 0<len(data)<=META_CAP and data.endswith(b"\0"),"invalid tree listing")
    rows=data[:-1].split(b"\0");need(0<len(rows)<=BLOB_CAP,"tree row bound")
    result=[];names=set()
    for row in rows:
        fields,sep,path=row.partition(b"\t");fields=fields.split(b" ")
        need(sep and len(fields)==3 and fields[0] in (b"100644",b"100755",b"120000") and fields[1]==b"blob" and HEX.fullmatch(fields[2]),"unexplained gitlink/special tree mode")
        name=path.decode("utf-8",errors="strict")
        manifest.path_parts(dest+"/"+name)
        need(name not in names,"duplicate path")
        names.add(name);result.append((name,fields[0].decode(),fields[2].decode()))
    for n in names:
        parts=n.split("/")
        need(not any("/".join(parts[:i]) in names for i in range(1,len(parts))),"file or symlink ancestor")
    return result

def tree_hash(rows):
    # Reconstruct nested canonical tree from all leaves; empty directories omitted by
    # ls-tree -r would change the root and therefore fail closed.
    root={}
    for name,mode,oid in rows:
        d=root;parts=name.split("/")
        for n in parts[:-1]:
            child=d.setdefault(n,{})
            need(isinstance(child,dict),"tree prefix collision")
            d=child
        need(parts[-1] not in d,"duplicate tree leaf")
        d[parts[-1]]=(mode,oid)
    def tree(d):
        values=[]
        for n,v in d.items():
            raw=n.encode("utf-8")
            if isinstance(v,dict):
                mode="40000";oid=tree(v);order=raw+b"/"
            else:
                mode,oid=v;order=raw
            values.append((order,mode.encode()+b" "+raw+b"\0"+bytes.fromhex(oid)))
        payload=b"".join(x for _,x in sorted(values))
        return hashlib.sha1(b"tree "+str(len(payload)).encode()+b"\0"+payload).hexdigest()
    return tree(root)

def nested_preflight(parent_rows, child_name):
    # Exact paired recipe permits only a mount absent from parent's tracked tree.
    need(all(name!=child_name and not name.startswith(child_name+"/") for name,_,_ in parent_rows),
         "nested mount collides with tracked parent path")

def parse_sizes(data, ids):
    need(data.endswith(b"\n") and len(data)<=META_CAP,"size response bound")
    lines=data[:-1].split(b"\n");need(len(lines)==len(ids),"size response count")
    out={}
    for line,oid in zip(lines,ids,strict=True):
        words=line.split(b" ")
        need(len(words)==3 and words[0]==oid.encode() and words[1]==b"blob" and re.fullmatch(rb"0|[1-9][0-9]*",words[2]),"unexpected blob metadata")
        n=int(words[2]);need(n<=FILE_CAP,"blob size limit");out[oid]=n
    return out

def no_symlink_chain(path):
    need(path.is_absolute(),"absolute owned path required")
    for p in (path,*path.parents):
        need(p.is_dir() and not p.is_symlink(),"symlink or nondirectory ancestor")

def safe_mkdir(root, relative):
    p=root
    need(p.is_dir() and not p.is_symlink(),"owned destination must be directory")
    for part in relative.split("/") if relative else ():
        p=p/part
        try:p.mkdir()
        except FileExistsError:pass
        need(p.is_dir() and not p.is_symlink(),"unsafe destination ancestor")
    return p

def relative_link(path, target):
    manifest.target_parts(target)
    parts=path.split("/")[:-1]
    for n in target.split("/"):
        if n=="..":
            need(bool(parts),"source symlink escape");parts.pop()
        elif n!=".":parts.append(n)
    need(bool(parts),"source symlink targets repository root")
    return "/".join(parts)

def validate_repo_links(rows, links):
    # Validate the actual symlink graph before creation; no symlink may cross
    # repository root, follow dangling targets, or enter a file as directory.
    modes={name:mode for name,mode,_ in rows};dirs={""}
    for name in modes:
        parts=name.split("/")
        dirs.update("/".join(parts[:i]) for i in range(1,len(parts)))
    for name,target in links.items():
        queued=target.split("/");current=name.split("/")[:-1];hops=0
        steps=0
        while queued:
            steps+=1;need(steps<=4096,"link resolution budget")
            p=queued.pop(0)
            if p==".":continue
            if p=="..":
                need(bool(current),"symlink graph escapes repository")
                current.pop();continue
            current.append(p);key="/".join(current)
            if key in links:
                hops+=1;need(hops<=64,"cyclic symlink graph")
                current.pop();queued=links[key].split("/")+queued
            elif queued:
                need(key in dirs,"symlink crosses non-directory")
            else:
                need(key in modes or key in dirs,"dangling symlink")
        need(bool(current),"symlink resolves repository root")

def materialize_stream(stream, rows, sizes, dest, *, cap=RAW_CAP, check=lambda:None):
    need(sum(sizes[oid] for _,_,oid in rows)<=cap,"tracked payload cap")
    need(not dest.exists() and not dest.is_symlink(),"destination already exists")
    no_symlink_chain(dest.parent)
    dest.mkdir()
    receipt=[];links=[];link_texts={}
    # A duplicate OID has distinct paths. Request one response per leaf so
    # no unbounded caching, arbitrary extraction or source execution.
    for name,mode,oid in rows:
        check();n=sizes[oid]
        header=stream.readline(128)
        need(header==f"{oid} blob {n}\n".encode(),"unexpected batch blob header")
        need(n<=cap,"blob budget")
        parent=safe_mkdir(dest,name.rpartition("/")[0]);target=parent/name.rpartition("/")[2]
        need(not target.exists() and not target.is_symlink(),"destination leaf exists")
        digest=hashlib.sha256();git_hash=hashlib.sha1(b"blob "+str(n).encode()+b"\0")
        if mode=="120000":
            need(n<=manifest.MAX_LINK_BYTES,"symlink blob bound")
            data=stream.read(n);need(len(data)==n,"truncated symlink")
            digest.update(data);git_hash.update(data)
            text=data.decode("utf-8",errors="strict");relative_link(name,text);links.append((target,text));link_texts[name]=text
        else:
            with target.open("xb") as out:
                left=n
                while left:
                    check();data=stream.read(min(left,1024**2));need(bool(data),"truncated blob")
                    out.write(data);digest.update(data);git_hash.update(data);left-=len(data)
            target.chmod(0o755 if mode=="100755" else 0o644)
        need(stream.read(1)==b"\n" and git_hash.hexdigest()==oid,"blob SHA1 or framing mismatch")
        receipt.append({"path":name,"git_mode":mode,"git_blob":oid,"bytes":n,"sha256":digest.hexdigest()})
    need(stream.read(1)==b"","trailing batch output")
    validate_repo_links(rows,link_texts)
    # Links only after all regular paths are written; no following links to write files.
    for path,target in links:
        need(not path.exists() and not path.is_symlink(),"link path collision")
        os.symlink(target,path)
    return receipt

GIT=["git","-c","credential.helper=","-c","core.hooksPath=/dev/null","-c","protocol.allow=never",
     "-c","protocol.https.allow=always","-c","http.followRedirects=false","-c","fetch.fsckObjects=true",
     "-c","transfer.fsckObjects=true","-c","fetch.unpackLimit=1"]

def prepare(r, spec):
    name,original,canonical,commit,tree,dest=spec
    identity=canonical_identity(original,canonical)
    repo=r.scratch/name;repo.mkdir()
    r.run(GIT+["init","--bare","."],repo)
    r.run(GIT+["fetch","--no-tags","--no-recurse-submodules","--depth=1",canonical,commit],repo)
    need(r.run(GIT+["rev-parse","FETCH_HEAD^{commit}"],repo).strip().decode()==commit,"exact commit mismatch")
    need(r.run(GIT+["rev-parse",commit+"^{tree}"],repo).strip().decode()==tree,"exact tree mismatch")
    r.run(GIT+["fsck","--strict","--no-reflogs",commit],repo)
    rows=parse_tree(r.run(GIT+["ls-tree","-rz","--full-tree",tree],repo),dest)
    need(tree_hash(rows)==tree,"independent canonical root mismatch")
    ids=list(dict.fromkeys(oid for _,_,oid in rows));query=r.scratch/"oids"
    query.write_bytes(("\n".join(ids)+"\n").encode())
    sizes=parse_sizes(r.run(GIT+["cat-file","--batch-check"],repo,stdin=query),ids)
    return repo,identity,rows,sizes

def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux"
         and os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-media-runtime"
         and os.environ.get("GITHUB_EVENT_NAME")=="push" and os.environ.get("GITHUB_REF")==BRANCH,"exact hosted proof branch required")
    commit=os.environ.get("GITHUB_SHA","");need(re.fullmatch("[0-9a-f]{40}",commit),"producer revision required")
    cwd=Path.cwd();output=cwd/"libiconv-paired-stage-proof-out"
    need(not output.exists() and not output.is_symlink(),"output already exists")
    scratch_parent=Path(os.environ["RUNNER_TEMP"]);no_symlink_chain(scratch_parent)
    need(shutil.disk_usage(scratch_parent).free>=2*1024**3,"runner free-space floor")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="libiconv-paired-stage-",dir=scratch_parent) as temp:
            r=Runner(Path(temp),output);stage=r.scratch/"stage";stage.mkdir()
            need(r.run(GIT+["rev-parse","HEAD"],cwd).strip().decode()==commit,"producer revision mismatch")
            need(not r.run(GIT+["status","--porcelain","--untracked-files=no"],cwd),"tracked producer files changed")
            for role in ("sources","recipes","tools"):(stage/role).mkdir()
            recipe=cwd/"windows/libiconv_ffbuild_recipe.sh"
            need(recipe.is_file() and not recipe.is_symlink() and sha_file(recipe)==RECIPE_SHA,"exact recipe changed")
            shutil.copyfile(recipe,stage/"recipes/20-libiconv.sh")
            for name in ("full_git_stage.py","staged_source_manifest.py"):
                shutil.copyfile(cwd/"windows"/name,stage/"tools"/name)
            # Both source locators preflight before any source payload is staged.
            prep=[prepare(r,spec) for spec in PROFILE]
            nested_preflight(prep[0][2],"gnulib")
            need(sum(len(item[2]) for item in prep)<=BLOB_CAP,"aggregate rows")
            total=sum(sum(item[3][oid] for _,_,oid in item[2]) for item in prep);need(total<=RAW_CAP,"aggregate tracked bytes")
            receipts=[]
            for spec,(repo,identity,rows,sizes) in zip(PROFILE,prep,strict=True):
                name,original,canonical,ref,tree,dest=spec
                query=r.scratch/"oids";query.write_bytes(("\n".join(oid for _,_,oid in rows)+"\n").encode())
                spool=r.scratch/"batch";payload=sum(sizes[oid] for _,_,oid in rows)
                cap=payload+128*len(rows)
                need(cap<=FILE_CAP,"batch spool bound")
                r.run(GIT+["cat-file","--batch"],repo,stdin=query,target=spool,cap=cap)
                need(size(r.scratch)+size(output)+payload<=SCRATCH_CAP,"predicted materialization scratch bound")
                with spool.open("rb") as stream:
                    files=materialize_stream(stream,rows,sizes,stage/dest,cap=RAW_CAP,check=lambda:need(time.monotonic()<r.deadline,"stage deadline"))
                spool.unlink();shutil.rmtree(repo);r.check()
                receipts.append({"name":name,"reference":identity,"commit":ref,"tree":tree,"destination":dest,"tracked_blob_count":len(rows),"tracked_bytes":payload,"files":files})
            raw=manifest.capture(str(stage),commit,deadline=r.deadline);need(len(raw)<=32*1024**2,"staged manifest bound")
            mf=output/"staged.json";mf.write_bytes(raw);digest=hashlib.sha256(raw).hexdigest()
            files=manifest.canonical_json({"schema":"paired-full-git-tree-v1","repositories":receipts});need(len(files)<=32*1024**2,"blob receipt bound")
            (output/"full-git-trees.json").write_bytes(files)
            # No source extraction (staging is direct verified blob writes), no source
            # execution or guest. Archive only the explicit stage, no .git data.
            target=output/"staged-tree.tar.gz"
            raw_tar=r.scratch/"stage.tar"
            r.run(["tar","--format=posix","-cf","-", "-C",str(r.scratch),"stage"],r.scratch,target=raw_tar,cap=RAW_CAP)
            r.run(["gzip","-n","-c",str(raw_tar)],r.scratch,target=target,cap=ART_CAP)
            raw_tar.unlink()
            verify=manifest.verify(str(stage),str(mf),digest)
            (output/"stage-verification.json").write_bytes(manifest.canonical_json(verify))
            evidence={f.name:{"sha256":sha_file(f),"bytes":f.stat().st_size} for f in sorted(output.iterdir())}
            receipt={"schema":"libiconv-paired-stage-proof-v1","producer_revision":commit,"recipe_sha256":RECIPE_SHA,
                     "stage_manifest_sha256":digest,"tracked_blob_bytes":total,"paired_stage_verified":True,"files":evidence,
                     "guest_verification_performed":False,"bootstrap_performed":False,"build_performed":False,
                     "source_assembly_verified":False,"all_required_inputs_verified":False,"historical_binary_correspondence_verified":False,
                     "notice_completeness_verified":False,"relink_verified":False,"release_authorized":False}
            (output/"receipt.json").write_bytes(manifest.canonical_json(receipt))
            need(size(output)<=ART_CAP,"aggregate artifact cap");r.check()
    except BaseException:
        shutil.rmtree(output);raise

if __name__=="__main__":main()
