"""Same-run Android source/notice byte evidence, not legal clearance."""
import bz2
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path, PurePosixPath
from collections import deque
import re
import stat
import subprocess
import sys
import tarfile
import threading

from source_cache import source_lock

MIB=1024**2
MAX_FILE=64*MIB
MAX_GROUP=768*MIB
MAX_ENTRIES=100000
MAX_TOTAL=2*1024*MIB
MAX_NOTICE=4*MIB
MAX_NOTICES=256
# The exact pinned mpv-android tree intentionally tracks this symlink to the
# NDK-generated directory, absent before ndk-build. No other dangling link or
# traversal through this deferred endpoint is permitted.
MPV_ANDROID_PIN="fdf74f6830c47dbaa8a22ac79726e8303f1db5af"
MPV_ANDROID_URL="https://github.com/mpv-android/mpv-android.git"
JNI_LINK="app/src/main/jniLibs"
JNI_TARGET="libs/"
JNI_GENERATED="app/src/main/libs"
JNI_LINK_BLOB="2f36f26d381a244aea335c0a8fa6f6d3c6ea5c38"


def need(ok, reason):
    if not ok: raise ValueError(reason)


def canonical(v): return (json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
def sha(b): return hashlib.sha256(b).hexdigest()


def path_name(raw):
    need(type(raw) is str and 0<len(raw)<=4096 and not raw.startswith("/") and "\\" not in raw and not any(ord(c)<32 or ord(c)==127 for c in raw),"unsafe source path")
    raw.encode("utf-8","strict")
    parts=raw.split("/")
    need(len(parts)<=128 and all(p not in ("",".","..") and p.casefold()!=".git" for p in parts),"unsafe source path depth or component")
    return raw


def target_parts(target):
    need(type(target) is str and 0<len(target)<=4096 and not target.startswith("/") and "\\" not in target and not any(ord(c)<32 or ord(c)==127 for c in target),"unsafe source symlink")
    target.encode("utf-8","strict")
    parts=target.split("/")
    if parts[-1]=="":parts[-1]="."  # A trailing slash requires directory resolution.
    need(len(parts)<=128 and all(p and p.casefold()!=".git" for p in parts),"forbidden source symlink component")
    return parts


def safe_symlink(path,target):
    # Syntactic check only; resolve the completed graph before extracting.
    target_parts(target)
    return target


def validate_symlink_graph(rows,allow_mpv_jni=False):
    """Resolve every source link with actual component/alias semantics.

    Dangling links are refused except one exact pinned mpv-android generated
    directory link, and no alias may resolve through that deferred endpoint.
    The virtual inventory root is an ordinary directory. Every intermediate
    real component must exist as a directory; no links into omitted Git state.
    """
    if allow_mpv_jni:
        need(rows.get(JNI_LINK)=={"kind":"symlink","target":JNI_TARGET} and JNI_GENERATED not in rows,
             "pinned generated JNI source link mismatch")
    for name, row in rows.items():
        if row["kind"]!="symlink":continue
        stack=name.split("/")[:-1]
        pending=deque(target_parts(row["target"]))
        seen=set();expansions=0;steps=0
        while pending:
            steps+=1;need(steps<=1024 and len(pending)<=256 and len(stack)<=128,"source symlink resolution cap")
            state=(tuple(stack),tuple(pending));need(state not in seen,"source symlink cycle");seen.add(state)
            # A file followed by even '.' or '..' is not a resolvable directory.
            if stack:need(rows.get("/".join(stack),{}).get("kind")=="directory","source symlink intermediate is not directory")
            component=pending.popleft()
            if component==".":continue
            if component=="..":
                need(bool(stack),"source symlink escapes root");stack.pop();continue
            need(component.casefold()!=".git","forbidden Git symlink target")
            candidate="/".join(stack+[component]);node=rows.get(candidate)
            if node is None:
                # Exact source link itself, terminal generated directory, no
                # alias expansion or remaining traversal ('.' represents the
                # literal trailing slash of the pinned raw five-byte target).
                need(allow_mpv_jni and name==JNI_LINK and row["target"]==JNI_TARGET and
                     candidate==JNI_GENERATED and expansions==0 and list(pending)==["."],
                     "dangling source symlink target")
                break
            if node["kind"]=="symlink":
                expansions+=1;need(expansions<=64,"source symlink cycle or expansion cap")
                pending.extendleft(reversed(target_parts(node["target"])))
            else:stack.append(component)


def file_hash(path):
    s=path.lstat();need(stat.S_ISREG(s.st_mode) and 0<=s.st_size<=MAX_FILE,"source file shape")
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_BINARY",0));h=hashlib.sha256();git=hashlib.sha1(f"blob {s.st_size}\0".encode());count=0
    ident=lambda a:(a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_mode)
    with os.fdopen(fd,"rb") as f:
        need(ident(s)==ident(os.fstat(f.fileno())),"source file changed")
        while chunk:=f.read(MIB):
            count+=len(chunk);need(count<=s.st_size,"source file grew");h.update(chunk);git.update(chunk)
        need(ident(s)==ident(os.fstat(f.fileno())),"source file changed")
    need(ident(s)==ident(path.lstat()) and count==s.st_size,"source file changed")
    return {"kind":"file","bytes":count,"sha256":h.hexdigest(),"executable":bool(s.st_mode&0o111)},git.hexdigest()


def directory_inventory(root,allow_mpv_jni=False):
    need(root.is_dir() and not root.is_symlink(),"source root shape")
    rows={};total=0
    def walk(d,rel):
        nonlocal total
        for child in d.iterdir():
            if child.name==".git": continue
            p=path_name(f"{rel}/{child.name}" if rel else child.name);need(len(rows)<MAX_ENTRIES and p not in rows,"source filesystem node bound")
            s=child.lstat()
            if stat.S_ISDIR(s.st_mode):rows[p]={"kind":"directory"};walk(child,p)
            elif stat.S_ISLNK(s.st_mode):rows[p]={"kind":"symlink","target":safe_symlink(p,os.readlink(child))}
            elif stat.S_ISREG(s.st_mode):
                rows[p],_=file_hash(child);total+=rows[p]["bytes"];need(total<=MAX_GROUP,"source filesystem byte bound")
            else:raise ValueError("special source filesystem entry")
    walk(root,"");validate_symlink_graph(rows,allow_mpv_jni);return rows


class LimitedRead:
    def __init__(self,stream):self.stream=stream;self.total=0
    def read(self,n):
        need(0<=n<=MAX_FILE and self.total+n<=MAX_GROUP+MAX_FILE,"source TAR read cap")
        b=self.stream.read(n);self.total+=len(b);return b


def tar_inventory(archive,strip_root,allow_mpv_jni=False):
    need(archive.is_file() and not archive.is_symlink() and 0<archive.stat().st_size<=128*MIB,"source archive bound")
    if archive.name.endswith(".tar.gz"):opener=gzip.open
    elif archive.name.endswith(".tar.xz"):opener=lzma.open
    elif archive.name.endswith(".tar.bz2"):opener=bz2.open
    else:raise ValueError("unsupported source compression")
    rows={};hard={};implicit=set();discovered=set();root=None;total=0;entries=0
    def admit(path):
        if path not in discovered:
            need(len(discovered)<MAX_ENTRIES,"source TAR discovered path cap")
            discovered.add(path)
    def normalize(n):
        nonlocal root
        need(not n.startswith("/"),"absolute source TAR member")
        if n.startswith("./"):n=n[2:]
        n=n.rstrip("/")
        if n in ("","."):return None
        p=path_name(n)
        if strip_root:
            top,sep,rest=p.partition("/")
            if root is None:root=top
            need(top==root,"multiple archive roots")
            return path_name(rest) if sep else None
        return p
    with opener(archive,"rb") as raw,tarfile.open(fileobj=LimitedRead(raw),mode="r|") as t:
        for item in t:
            entries+=1;need(entries<=MAX_ENTRIES,"source TAR node cap")
            p=normalize(item.name)
            if p is None:
                need(item.isdir(),"non-directory archive root");continue
            need(p not in rows and p not in hard,"duplicate source TAR member")
            admit(p)
            for parent in PurePosixPath(p).parents:
                if str(parent)!=".":
                    admit(str(parent));implicit.add(str(parent))
            if item.isdir():rows[p]={"kind":"directory"}
            elif item.issym():rows[p]={"kind":"symlink","target":safe_symlink(p,item.linkname)}
            elif item.islnk():
                target=normalize(item.linkname);need(target and target!=p,"invalid source hardlink");hard[p]=target
            elif item.isfile() and not item.issparse():
                need(0<=item.size<=MAX_FILE,"source TAR member cap");total+=item.size;need(total<=MAX_GROUP,"source TAR payload cap")
                h=hashlib.sha256();count=0
                with t.extractfile(item) as f:
                    while chunk:=f.read(MIB):count+=len(chunk);need(count<=item.size,"TAR member grew");h.update(chunk)
                need(count==item.size,"truncated TAR member")
                rows[p]={"kind":"file","bytes":count,"sha256":h.hexdigest(),"executable":bool(item.mode&0o111)}
            else:raise ValueError("special or sparse source TAR entry")
    for p in implicit:
        need(p not in hard and (p not in rows or rows[p]["kind"]=="directory"),"source TAR parent is not directory")
        rows.setdefault(p,{"kind":"directory"})
    for p,target in hard.items():
        need(target in rows and rows[target]["kind"]=="file" and target not in hard,"unresolved source hardlink")
        rows[p]=dict(rows[target]);total+=rows[p]["bytes"];need(total<=MAX_GROUP,"TAR expanded hardlink payload cap")
    need(rows and len(rows)<=MAX_ENTRIES,"source TAR inventory cap")
    validate_symlink_graph(rows,allow_mpv_jni)
    return rows


def git_cmd(root,*args):
    env={**os.environ,"GIT_NO_REPLACE_OBJECTS":"1"}
    result=subprocess.check_output(["git","-C",str(root),*args],env=env,timeout=60)
    need(len(result)<=32*MIB,"source Git metadata cap");return result


def git_oid(kind,data):return hashlib.sha1(f"{kind} {len(data)}\0".encode()+data).hexdigest()


def tree_oid(entries):
    root={}
    for path,mode,oid in entries:
        parts=path.split("/");node=root
        for p in parts[:-1]:
            node=node.setdefault(p,{});need(type(node) is dict,"Git tree collision")
        need(parts[-1] not in node,"Git tree duplicate");node[parts[-1]]=(mode,oid)
    def walk(node):
        b=bytearray()
        for name,val in sorted(node.items(),key=lambda x:x[0].encode()+ (b"/" if type(x[1]) is dict else b"")):
            mode,oid=("40000",walk(val)) if type(val) is dict else val
            b.extend(mode.encode()+b" "+name.encode()+b"\0"+bytes.fromhex(oid))
        return git_oid("tree",bytes(b))
    return walk(root)


def git_snapshot(root,pin,rows):
    records=[];tracked=set()
    def check(d,expected,prefix,depth):
        need(depth<=8 and len(records)<128,"recursive source Git cap")
        head=git_cmd(d,"rev-parse","HEAD").decode().strip();tree=git_cmd(d,"rev-parse","HEAD^{tree}").decode().strip();body=git_cmd(d,"cat-file","commit",head)
        need(head==expected and git_oid("commit",body)==head and body.split(b"\n",1)[0]==b"tree "+tree.encode(),"Git commit/tree binding")
        need(not git_cmd(d,"status","--porcelain=v1","--untracked-files=all"),"source Git checkout not clean")
        raw=git_cmd(d,"ls-tree","-r","-z","--full-tree",head);entries=[];links=[]
        for item in raw.split(b"\0")[:-1]:
            meta,path=item.split(b"\t",1);mode,kind,oid=meta.decode().split();p=path_name(path.decode("utf-8"));full=path_name(prefix+p);entries.append((p,mode,oid))
            need(re.fullmatch(r"[0-9a-f]{40}",oid),"invalid Git object identity")
            if mode=="160000" and kind=="commit":
                need(rows.get(full)=={"kind":"directory"},"missing recursive Git source");links.append((d/p,oid,full+"/"))
            else:
                need(kind=="blob" and mode in ("100644","100755","120000") and full in rows and full not in tracked,"source Git tracked path mismatch")
                tracked.add(full);item_row=rows[full]
                if mode=="120000":need(item_row["kind"]=="symlink" and git_oid("blob",item_row["target"].encode())==oid,"Git symlink bytes mismatch")
                else:
                    observed,blob=file_hash(d/p);need(observed==item_row and blob==oid and observed["executable"]==(mode=="100755"),"Git tracked blob bytes mismatch")
        need(tree_oid(entries)==tree,"reconstructed Git tree mismatch")
        records.append({"path":prefix.rstrip("/") or ".","commit":head,"tree":tree,"commitBodySha256":sha(body),"treeListingSha256":sha(raw),"gitlinks":len(links)})
        for child,oid,childprefix in links:check(child,oid,childprefix,depth+1)
    check(root,pin,"",0)
    need(tracked=={n for n,r in rows.items() if r["kind"]!="directory"},"Git source has untracked or missing exported bytes")
    return records


def inventory_summary(rows):
    return {"entries":len(rows),"files":sum(r["kind"]=="file" for r in rows.values()),"payloadBytes":sum(r.get("bytes",0) for r in rows.values()),"inventorySha256":sha(canonical(rows))}


def notice_candidates(root,rows,name,out):
    embedded={"lua":"doc/readme.html","gas-preprocessor":"gas-preprocessor.pl"}
    mandatory={"libunibreak":"LICENCE",**embedded}
    selected=[p for p,r in rows.items() if r["kind"]=="file" and re.match(r"(?i)^(licen[cs]e|copying|copyright|notice)",PurePosixPath(p).name)]
    if name in mandatory:
        p=mandatory[name];need(p in rows and rows[p]["kind"]=="file","known exact notice candidate missing")
        if p not in selected:selected.append(p)
    need(selected and len(selected)<=MAX_NOTICES,"missing/excessive source notice candidates")
    out.mkdir();result=[];total=0;seen=set()
    for p in sorted(selected):
        row=rows[p];need(0<row["bytes"]<=MAX_NOTICE,"notice candidate byte bound")
        total+=row["bytes"];need(total<=32*MIB,"notice candidate aggregate cap")
        dest=PurePosixPath(p).name if "/" not in p else "nested-"+sha(p.encode())[:24]
        if name in embedded and p==embedded[name]:dest="embedded-"+sha(p.encode())[:24]
        need(dest.casefold() not in seen,"notice destination alias");seen.add(dest.casefold())
        b=(root/p).read_bytes();need(len(b)==row["bytes"] and sha(b)==row["sha256"],"notice bytes changed")
        with (out/dest).open("xb") as f:f.write(b)
        result.append({"sourcePath":p,"outputName":dest,"bytes":len(b),"sha256":row["sha256"],"kind":"embedded_candidate" if name in embedded and p==embedded[name] else "named_notice_candidate"})
    return result


def write_json(path,result):
    raw=canonical(result);need(len(raw)<=256*1024,"source evidence receipt cap")
    with path.open("xb") as f:f.write(raw)


def archive_sha(path):
    need(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=128*MIB,"source archive shape")
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()



def deferred_jni_policy(name,pin,url):
    if name=="mpv-android" and pin==MPV_ANDROID_PIN and url==MPV_ANDROID_URL:
        return {"path":JNI_LINK,"target":JNI_TARGET,"gitBlob":JNI_LINK_BLOB,"generatedPath":JNI_GENERATED}
    return None

def verify_group(name,pin,url,archive,root,out):
    git=url.endswith(".git");a_sha=archive_sha(archive);need(git or a_sha==pin,"declared archive digest mismatch")
    policy=deferred_jni_policy(name,pin,url);deferred=policy is not None
    archived=tar_inventory(archive,not git,deferred);fs=directory_inventory(root,deferred);need(archived==fs,"source TAR/extracted tree mismatch")
    if deferred:need(git_oid("blob",JNI_TARGET.encode())==JNI_LINK_BLOB,"generated JNI source link blob mismatch")
    # Original source is observed BEFORE the product patch and generated files.
    commits=git_snapshot(root,pin,fs) if git else []
    notices=notice_candidates(root,fs,name,out/"licenses"/name)
    return {"group":name,"declaredPin":pin,"archiveName":archive.name,"archiveSha256":a_sha,"archiveBytes":archive.stat().st_size,
            "tree":inventory_summary(fs),"gitRepositories":commits,"noticeCandidates":notices,"originalSourceObserved":True,
            "deferredGeneratedJniLink":policy}



def bounded_command(argv,cap=16*MIB,timeout=45):
    # Only fixed caller commands; process is our own hosted metadata reader.
    p=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    timer=threading.Timer(timeout,lambda:p.kill() if p.poll() is None else None);timer.start()
    try:
        raw=p.stdout.read(cap+1)
        need(len(raw)<=cap and p.wait(timeout=5)==0,"generated metadata command failed or exceeded bound")
        return raw
    finally:
        timer.cancel()
        if p.poll() is None:p.kill();p.wait()


def capture_generated(work,out,arch):
    need(arch in ("arm64","armv7l","x86_64"),"unknown generated architecture")
    build=work/"mpv-android/buildscripts";ff=build/"deps/ffmpeg"/f"_build_{arch}";mpv=build/"deps/mpv"/f"_build_{arch}"
    paths={"crossfile.txt":build/"prefix"/arch/"crossfile.txt","ffmpeg-config.mak":ff/"ffbuild/config.mak",
           "mpv-meson-dependencies.json":mpv/"meson-info/intro-dependencies.json","mpv-meson-targets.json":mpv/"meson-info/intro-targets.json",
           "mpv-meson-buildoptions.json":mpv/"meson-info/intro-buildoptions.json"}
    rows={}
    def retain(name,raw):
        need(0<len(raw)<=16*MIB,"generated source evidence byte cap")
        filename=f"generated-{arch}-{name}"
        with (out/"build"/filename).open("xb") as f:f.write(raw)
        rows[filename]={"bytes":len(raw),"sha256":sha(raw)}
    for name,path in paths.items():
        record,_=file_hash(path);need(0<record["bytes"]<=16*MIB,"generated input cap")
        raw=path.read_bytes();need(sha(raw)==record["sha256"],"generated input changed");retain(name,raw)
    # Configured graph, not proof these exact commands actually executed.
    retain("mpv-configured-ninja-commands.txt",bounded_command(["ninja","-C",str(mpv),"-t","commands"]))
    write_json(out/"build"/f"generated-{arch}.json",{"schema":"android-generated-build-observation-v1","architecture":arch,"files":rows,"configuredNinjaGraphObserved":True,"actualLinkCommandVerified":False,"actualLinkClosureVerified":False})



def verify_generated_jni_link(source):
    # Verify the intentionally absent target now exists as the exact ordinary
    # internal NDK output directory, with its three ABI directory roots.
    p=source
    need(p.is_dir() and not p.is_symlink() and p.resolve(strict=True)==p,"generated source root identity")
    for component in ("app","src","main","libs"):
        p=p/component;need(stat.S_ISDIR(p.lstat().st_mode),"generated JNI directory alias")
    link=source/JNI_LINK
    need(stat.S_ISLNK(link.lstat().st_mode) and os.readlink(link)==JNI_TARGET and link.resolve(strict=True)==p,"generated JNI link target mismatch")
    for abi in ("arm64-v8a","armeabi-v7a","x86_64"):
        need(stat.S_ISDIR((p/abi).lstat().st_mode),"generated JNI ABI directory alias")
    return p

def native_link_observation(work,out):
    # Package validation has already selected these exact 30 library bytes.
    names="mpv player c++_shared avcodec avdevice avfilter avformat avutil swresample swscale".split()
    abis=("arm64-v8a","armeabi-v7a","x86_64");source=work/"mpv-android";libs=verify_generated_jni_link(source);results=[]
    def directory_identity():
        paths=[source,source/"app",source/"app/src",source/"app/src/main",source/JNI_LINK,libs]+[libs/abi for abi in abis]
        return [(s.st_dev,s.st_ino,s.st_mode) for path in paths for s in (path.lstat(),)]
    before_dirs=directory_identity()
    for abi in abis:
        for name in names:
            path=libs/abi/f"lib{name}.so";before,_=file_hash(path)
            raw=bounded_command(["llvm-readelf","-dW",str(path)],cap=256*1024,timeout=15);after,_=file_hash(path);need(before==after,"native bytes changed during dynamic observation")
            text=raw.decode("utf-8","strict");needed=re.findall(r"\(NEEDED\).*?\[([^\]\r\n]+)\]",text);need("Dynamic section" in text and text.count("(NEEDED)")==len(needed)<=64 and all(re.fullmatch(r"[A-Za-z0-9_.+-]+",n) for n in needed),"native dynamic dependency shape")
            results.append({"library":f"lib/{abi}/lib{name}.so","bytes":before["bytes"],"sha256":before["sha256"],"needed":needed,"dynamicReportSha256":sha(raw)})
    need(verify_generated_jni_link(source)==libs and directory_identity()==before_dirs,"generated JNI directory changed during native observation")
    write_json(out/"build/native-link-observation.json",{"schema":"android-native-dynamic-observation-v1","libraries":results,"actualDynamicDependenciesObserved":True,"deferredGeneratedJniLinkResolved":True,"actualStaticLinkInputsVerified":False,"actualLinkClosureVerified":False,"relinkVerified":False,"releaseAuthorized":False})


def validate_output(out,expected):
    def read(path):
        need(path.stat().st_size<=256*1024 and path.is_file() and not path.is_symlink(),"evidence output shape")
        return json.loads(path.read_bytes())
    obs=read(out/"build/source-evidence.json");groups=obs["groups"]
    need(len(groups)==len(expected)==16 and {g["group"] for g in groups}==set(expected),"source evidence group set")
    notices=set()
    for g in groups:
        name=g["group"];pin,url=expected[name];archive=name+".tar.gz" if url.endswith(".git") else url.rsplit("/",1)[1]
        p=out/"sources"/archive;need(g["declaredPin"]==pin and g["deferredGeneratedJniLink"]==deferred_jni_policy(name,pin,url) and g["archiveName"]==archive and g["archiveBytes"]==p.stat().st_size and g["archiveSha256"]==archive_sha(p),"source archive changed during build")
        for n in g["noticeCandidates"]:
            leaf=n["outputName"];need(PurePosixPath(leaf).name==leaf and leaf not in (".",".."),"notice evidence name")
            key=f"{name}/{leaf}";need(key not in notices,"notice evidence alias");notices.add(key);b,_=file_hash(out/"licenses"/key);need(b["bytes"]==n["bytes"] and b["sha256"]==n["sha256"],"notice evidence changed")
    need(notices=={str(p.relative_to(out/"licenses")).replace(os.sep,"/") for d in (out/"licenses").iterdir() for p in d.iterdir()},"notice output coverage")
    for path,key in (("end-file-reason.patch","declaredPatchSha256"),("mpv-android-applied.patch","appliedPatchSha256")):
        b,_=file_hash(out/"build"/path);need(b["sha256"]==obs[key],"source patch evidence changed")
    for arch in ("arm64","armv7l","x86_64"):
        rec=read(out/"build"/f"generated-{arch}.json");need(rec["architecture"]==arch and rec["configuredNinjaGraphObserved"] is True and rec["actualLinkClosureVerified"] is False,"generated evidence scope")
        for name,row in rec["files"].items():
            need(PurePosixPath(name).name==name and name.startswith(f"generated-{arch}-"),"generated evidence name")
            b,_=file_hash(out/"build"/name);need(b["sha256"]==row["sha256"] and b["bytes"]==row["bytes"],"generated evidence changed")
    rec=read(out/"build/native-link-observation.json");needed={r["library"]:r["sha256"] for r in rec["libraries"]};actual={}
    for line in (out/"libraries.sha256").read_text(encoding="ascii").splitlines():
        m=re.fullmatch(r"([0-9a-f]{64})  (.+)",line);need(m and m[2] not in actual,"native package checksum shape");actual[m[2]]=m[1]
    need(len(needed)==len(rec["libraries"])==30 and needed==actual and rec["deferredGeneratedJniLinkResolved"] is True and rec["actualStaticLinkInputsVerified"] is False and rec["releaseAuthorized"] is False,"dynamic evidence not bound to actual packaged library bytes")

def main():
    need(os.name=="posix" and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-media-runtime" and os.environ.get("GITHUB_REF")=="refs/heads/main" and os.environ.get("GITHUB_RUN_ATTEMPT")=="1" and os.environ.get("RILLFRAME_CANDIDATE_VERSION"),"hosted candidate source evidence only")
    lock=source_lock(Path(__file__).with_name("sources.lock"));expected={n:(p,u) for n,p,u in lock};out=Path("out").resolve();work=Path("work").resolve();args=sys.argv[1:]
    if len(args)==2 and args[0] in ("preflight","record"):
        op,name=args;pin,url=expected[name];git=url.endswith(".git");archive=out/"sources"/(name+".tar.gz" if git else url.rsplit("/",1)[1]);root=work/name if name in ("mpv-android","gas-preprocessor") else work/"mpv-android/buildscripts/deps"/name
        try:
            if op=="preflight":need(not git and archive_sha(archive)==pin,"preflight requires pinned release archive");tar_inventory(archive,True)
            else:write_json(out/"build"/f"source-evidence-{name}.json",verify_group(name,pin,url,archive,root,out))
        except (ValueError,OSError,subprocess.SubprocessError,tarfile.TarError) as error:
            fixed={"dangling source symlink target":"dangling_symlink", "source symlink escapes root":"symlink_escape", "source symlink cycle":"symlink_cycle", "source symlink cycle or expansion cap":"symlink_expansion_cap", "pinned generated JNI source link mismatch":"generated_jni_link_mismatch", "source TAR/extracted tree mismatch":"archive_tree_mismatch", "source Git checkout not clean":"git_checkout_dirty", "Git tracked blob bytes mismatch":"git_blob_mismatch", "missing/excessive source notice candidates":"notice_candidates_missing_or_excessive", "known exact notice candidate missing":"known_notice_missing", "source TAR discovered path cap":"archive_path_cap"}
            reason=fixed.get(str(error),"source_validation_refused") if type(error) is ValueError else "source_io_refused"
            raise SystemExit(f"source_evidence_refused group={name} phase={op} reason={reason}") from None
    elif len(args)==2 and args[0]=="generated":capture_generated(work,out,args[1])
    elif args==["verify-generated-jni"]:verify_generated_jni_link(work/"mpv-android")
    elif args==["native-link"]:native_link_observation(work,out)
    elif args==["validate-output"]:validate_output(out,expected)
    elif args==["patch"]:
        root=work/"mpv-android";patch=Path("android/end-file-reason.patch").resolve()
        need(git_cmd(root,"diff","--name-only")==b"app/src/main/jni/event.cpp\napp/src/main/jni/globals.h\napp/src/main/jni/main.cpp\n","unexpected source patch paths")
        git_cmd(root,"apply","--reverse","--check",str(patch));diff=git_cmd(root,"diff","--binary","--no-ext-diff","--no-textconv")
        need(0<len(diff)<=64*1024,"applied patch evidence cap")
        with (out/"build/mpv-android-applied.patch").open("xb") as f:f.write(diff)
    elif args==["finalize"]:
        groups=[]
        for name in sorted(expected):
            p=out/"build"/f"source-evidence-{name}.json";need(p.stat().st_size<=256*1024,"source evidence receipt cap");v=json.loads(p.read_bytes());need(v["group"]==name and v["declaredPin"]==expected[name][0] and v["deferredGeneratedJniLink"]==deferred_jni_policy(name,*expected[name]) and v["originalSourceObserved"] is True,"source evidence scope mismatch");groups.append(v)
        need(sum(g["tree"]["payloadBytes"] for g in groups)<=MAX_TOTAL and sum(len(g["noticeCandidates"]) for g in groups)<=MAX_NOTICES,"combined source/notice evidence cap")
        patch=out/"build/mpv-android-applied.patch";write_json(out/"build/source-evidence.json",{"schema":"android-source-observation-v1","groups":groups,"appliedPatchSha256":sha(patch.read_bytes()),"declaredPatchSha256":sha((out/"build/end-file-reason.patch").read_bytes()),"allDeclaredSourceArchivesObserved":True,"allDeclaredGroupsHaveNoticeCandidates":True,"fullCorrespondingSourceVerified":False,"noticeCompletenessVerified":False,"distributionRightsReviewed":False,"actualLinkClosureVerified":False,"relinkVerified":False,"releaseAuthorized":False})
    else:raise ValueError("unknown source evidence operation")


if __name__=="__main__":main()
