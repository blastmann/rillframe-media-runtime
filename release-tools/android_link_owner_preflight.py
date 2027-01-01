"""Bounded rootless Linux evidence-capability probe; no native build or source."""
from __future__ import annotations
import hashlib,json,os,re,shutil,signal,socket,stat,struct,subprocess,sys,tempfile,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import android_link_private_route as R
sys.path.pop(0)

MEMORY=1024**3
PIDS=32
CPU="100000 100000"
DEADLINE=45
MAX_STD=16384
PHASES=("REQUEST","PLATFORM","TOOLS","CGROUP_DELEGATION","CGROUP_LIMITS",
        "CGROUP_JOIN","UNSHARE","MOUNT_SCOPE","DROP_CAPS","VERIFY","CLEANUP")

class Nonpass(Exception):
    def __init__(self,phase):self.phase=phase

def need(ok,phase):
    if not ok:raise Nonpass(phase)

def request(env):
    need(env.get("RILLFRAME_ANDROID_LINK_PREFLIGHT")=="true" and
         env.get("RILLFRAME_ANDROID_LINK_EVIDENCE")=="off" and
         env.get("RILLFRAME_ANDROID_PROFILE")=="gpl" and
         env.get("RILLFRAME_ANDROID_EVIDENCE_PUBLISH")=="false" and
         env.get("RILLFRAME_CANDIDATE_VERSION","")=="" and
         env.get("GITHUB_REPOSITORY")=="blastmann/rillframe-media-runtime" and
         env.get("GITHUB_REF")=="refs/heads/main" and env.get("GITHUB_RUN_ATTEMPT")=="1" and
         env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and
         env.get("GITHUB_WORKFLOW_REF")=="blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main" and
         bool(re.fullmatch(r"[0-9a-f]{40}",env.get("GITHUB_SHA",""))) and
         bool(re.fullmatch(r"[1-9][0-9]{0,18}",env.get("GITHUB_RUN_ID",""))),"REQUEST")

def read(path,cap=65536):
    with path.open("rb") as f:b=f.read(cap+1)
    need(len(b)<=cap,"VERIFY")
    return b.decode("ascii")

def write_control(path,value):
    # Only exact controlled cgroupfs files under the freshly created group.
    with path.open("w",encoding="ascii") as f:f.write(value)

def cgroup_parent(text):
    rows=text.strip().splitlines()
    need(len(rows)==1 and rows[0].startswith("0::/"),"CGROUP_DELEGATION")
    name=rows[0][3:]
    need(name!="/" and all(re.fullmatch(r"[A-Za-z0-9_.-]+",x) and x not in (".","..")
                          for x in name.lstrip("/").split("/")),"CGROUP_DELEGATION")
    return name

def exact_group(base,name):
    need(re.fullmatch(r"rillframe-evidence-preflight-[a-f0-9]{16}",name) is not None,"CGROUP_DELEGATION")
    p=base/name
    need(p.parent==base and not p.exists() and not p.is_symlink(),"CGROUP_DELEGATION")
    return p

def set_limits(group):
    for n,value in (("memory.max",str(MEMORY)),("pids.max",str(PIDS)),("cpu.max",CPU)):
        write_control(group/n,value)
        need(read(group/n,256).strip()==value,"CGROUP_LIMITS")

def cleanup_group(group,created):
    """Only the exact freshly created group; no parent/other group mutation."""
    if not created:return True
    try:
        if read(group/"cgroup.procs").strip():
            if not (group/"cgroup.kill").is_file():return False
            write_control(group/"cgroup.kill","1")
        deadline=time.monotonic()+5
        while read(group/"cgroup.procs").strip():
            if time.monotonic()>=deadline:return False
            time.sleep(.05)
        group.rmdir()
        return not group.exists()
    except Exception:return False

def namespace_ids():
    return {n:os.readlink("/proc/self/ns/"+n) for n in ("mnt","pid","net","user")}

def status_fields():
    return dict(line.split(":",1) for line in read(Path("/proc/self/status")).splitlines() if ":" in line)

def parent_credentials():
    """Initial parent must be the ordinary non-root runner, never privileged."""
    status=status_fields();uid=os.getuid();gid=os.getgid()
    need(uid!=0 and gid!=0 and os.geteuid()==uid and os.getegid()==gid and
         int(status["CapEff"].strip(),16)==0 and
         status["Uid"].split()==[str(uid)]*4 and status["Gid"].split()==[str(gid)]*4,"PLATFORM")
    return uid,gid

def map_one(raw,expected):
    rows=raw.splitlines()
    need(type(expected) is int and expected>0 and len(rows)==1 and
         rows[0].split()==["0",str(expected),"1"],"UNSHARE")

def physical(st):return [st.st_dev,st.st_ino]

def fd_number(value):
    need(type(value) is int and value>=3,"UNSHARE")
    return value

def read_plan(fd):
    """Anonymous sealed inherited plan only; no user-supplied path/dict CLI."""
    import fcntl
    fd=fd_number(fd);st=os.fstat(fd)
    need(stat.S_ISREG(st.st_mode) and st.st_nlink==0 and 0<st.st_size<=16384 and
         os.readlink(f"/proc/self/fd/{fd}").startswith("/memfd:rillframe-evidence-preflight"),"UNSHARE")
    required=fcntl.F_SEAL_SEAL|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE
    need(fcntl.fcntl(fd,fcntl.F_GET_SEALS)&required==required,"UNSHARE")
    b=os.pread(fd,st.st_size+1,0)
    need(len(b)==st.st_size,"UNSHARE")
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"UNSHARE");out[k]=v
        return out
    d=json.loads(b,object_pairs_hook=unique)
    need(set(d)=={"schema","uid","gid","root","parentRoot","rootFd","rootId","group","groupFd","groupId","namespaces","python","script","permitFd","permitId","parentPid","parentStatusFd","parentStatusId","peerFd","peerId"} and
         d["schema"]=="android-rootless-preflight-plan-v1","UNSHARE")
    fds=[fd,fd_number(d["rootFd"]),fd_number(d["groupFd"]),fd_number(d["permitFd"]),fd_number(d["parentStatusFd"]),fd_number(d["peerFd"])]
    need(set(d["namespaces"])=={"mnt","pid","net","user"},"UNSHARE")
    for n,v in d["namespaces"].items():
        need(set(v)=={"fd","id","name"},"UNSHARE");fds.append(fd_number(v["fd"]))
    need(len(fds)==len(set(fds)),"UNSHARE")
    return d

def actual_parent(plan):
    """Kernel peer credentials plus held live parent proc status. A JSON map
    alone does not attest ordinary non-root parent credentials."""
    pfd=fd_number(plan["parentStatusFd"]);pid=plan["parentPid"]
    need(type(pid) is int and pid>0 and physical(os.fstat(pfd))==plan["parentStatusId"],"UNSHARE")
    need(os.readlink(f"/proc/self/fd/{pfd}")==f"/proc/{pid}/status","UNSHARE")
    raw=os.pread(pfd,65537,0)
    need(0<len(raw)<=65536,"UNSHARE")
    fields=dict(line.split(":",1) for line in raw.decode("ascii").splitlines() if ":" in line)
    # proc fd opened by actual parent in parent PID/user namespace; compare
    # original nonzero identity rather than a caller's dictionary alone.
    need(fields["Pid"].strip()==str(pid) and
         fields["Uid"].split()==[str(plan["uid"])]*4 and
         fields["Gid"].split()==[str(plan["gid"])]*4 and
         int(fields["CapEff"].strip(),16)==0,"UNSHARE")
    peerfd=fd_number(plan["peerFd"])
    need(physical(os.fstat(peerfd))==plan["peerId"],"UNSHARE")
    with socket.socket(fileno=os.dup(peerfd)) as conn:
        peer_pid,uid,gid=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))
    # Parent is outside child PID namespace (pid may be zero), while its
    # non-root host UID/GID map exactly to child 0 by the actual one-entry map.
    need(peer_pid in (0,pid) and uid==0 and gid==0,"UNSHARE")

def child_scope(plan_fd):
    """Before any mount: actual single rootless maps, sealed inherited plan,
    held physical parent namespace/root/cgroup identities and finite controls."""
    need(sys.platform=="linux","PLATFORM")
    plan=read_plan(plan_fd)
    need(os.getuid()==os.geteuid()==0 and os.getgid()==os.getegid()==0,"UNSHARE")
    map_one(read(Path("/proc/self/uid_map"),4096),plan["uid"])
    map_one(read(Path("/proc/self/gid_map"),4096),plan["gid"])
    actual_parent(plan)
    status=status_fields()
    need(status["NoNewPrivs"].strip()=="1","DROP_CAPS")
    need(plan["python"]==str(Path(sys.executable).resolve()) and plan["script"]==str(Path(__file__).resolve()),"UNSHARE")
    for n,v in plan["namespaces"].items():
        inherited=fd_number(v["fd"])
        need(physical(os.fstat(inherited))==v["id"] and
             os.readlink(f"/proc/self/fd/{inherited}")==v["name"] and
             physical(Path("/proc/self/ns/"+n).stat())!=v["id"] and
             os.readlink("/proc/self/ns/"+n)!=v["name"],"UNSHARE")
    root=Path(plan["root"]);parent=Path(plan["parentRoot"])
    need(root.is_absolute() and parent.is_absolute() and root.parent==parent and
         bool(re.fullmatch(r"rf-evidence-capability-[A-Za-z0-9_-]+",root.name)) and
         root.resolve(strict=True)==root and parent.resolve(strict=True)==parent,"MOUNT_SCOPE")
    actual=root.lstat();held=os.fstat(fd_number(plan["rootFd"]))
    need(stat.S_ISDIR(actual.st_mode) and stat.S_ISDIR(held.st_mode) and
         physical(actual)==physical(held)==plan["rootId"] and actual.st_uid==0 and
         actual.st_gid==0 and stat.S_IMODE(actual.st_mode)==0o700,"MOUNT_SCOPE")
    group_name=plan["group"]
    need(cgroup_parent(read(Path("/proc/self/cgroup"),4096))==group_name and
         re.fullmatch(r"rillframe-evidence-preflight-[a-f0-9]{16}",Path(group_name).name) is not None,
         "CGROUP_JOIN")
    group=(Path("/sys/fs/cgroup")/group_name.lstrip("/")).resolve(strict=True)
    need(Path("/sys/fs/cgroup") in group.parents and
         physical(group.stat())==physical(os.fstat(fd_number(plan["groupFd"])))==plan["groupId"],"CGROUP_JOIN")
    R.validate_cgroup(read(Path("/proc/self/cgroup"),4096),read(group/"memory.max",128),
                      read(group/"pids.max",128),read(group/"cpu.max",128),
                      read(group/"cgroup.procs",65536),os.getpid())
    need(read(group/"memory.max",128).strip()==str(MEMORY) and
         read(group/"pids.max",128).strip()==str(PIDS) and read(group/"cpu.max",128).strip()==CPU,"CGROUP_LIMITS")
    return plan,root,group

def consume_permit(plan):
    """Single-use parent barrier byte; direct CLI mode has no such permit."""
    import select
    fd=fd_number(plan["permitFd"]);st=os.fstat(fd)
    need(stat.S_ISFIFO(st.st_mode) and physical(st)==plan["permitId"],"UNSHARE")
    need(bool(select.select([fd],[],[],1)[0]),"UNSHARE")
    os.set_blocking(fd,False)
    try:
        need(os.read(fd,2)==b"M","UNSHARE")
        need(os.read(fd,1)==b"","UNSHARE")
    except BlockingIOError:raise Nonpass("UNSHARE")

def initial_shape(root):
    need({p.name for p in root.iterdir()}=={"work","evidence","source","overlay","stdout","stderr"},"MOUNT_SCOPE")
    seen=set()
    for n in ("work","evidence","source","overlay"):
        p=root/n;s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and p.resolve(strict=True)==p and
             s.st_uid==0 and s.st_gid==0 and stat.S_IMODE(s.st_mode)==0o700 and
             not any(p.iterdir()) and tuple(physical(s)) not in seen,"MOUNT_SCOPE")
        seen.add(tuple(physical(s)))
    for n in ("stdout","stderr"):
        s=(root/n).lstat()
        need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==0 and
             s.st_gid==0 and s.st_size<=MAX_STD,"MOUNT_SCOPE")

def create_plan(root,group,group_name,uid,gid,python,script,permit_fd):
    """Parent holds directory/namespace FDs and a sealed anonymous plan."""
    import fcntl
    opened=[]
    try:
        rootfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);opened.append(rootfd)
        groupfd=os.open(group,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);opened.append(groupfd)
        namespaces={}
        for n in ("mnt","pid","net","user"):
            path="/proc/self/ns/"+n;fd=os.open(path,os.O_RDONLY);opened.append(fd)
            namespaces[n]={"fd":fd,"id":physical(os.fstat(fd)),"name":os.readlink(path)}
        parent_pid=os.getpid();statusfd=os.open(f"/proc/{parent_pid}/status",os.O_RDONLY);opened.append(statusfd)
        peer_parent,peer_child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        need(struct.unpack("3i",peer_child.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))==(parent_pid,uid,gid),"UNSHARE")
        peer_owner_fd=peer_parent.detach();peerfd=peer_child.detach();opened.extend((peer_owner_fd,peerfd))
        fd=os.memfd_create("rillframe-evidence-preflight",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING);opened.append(fd)
        d={"schema":"android-rootless-preflight-plan-v1","uid":uid,"gid":gid,
           "root":str(root),"parentRoot":str(root.parent),"rootFd":rootfd,"rootId":physical(os.fstat(rootfd)),
           "group":group_name,"groupFd":groupfd,"groupId":physical(os.fstat(groupfd)),
           "namespaces":namespaces,"python":python,"script":script,
           "permitFd":permit_fd,"permitId":physical(os.fstat(permit_fd)),
           "parentPid":parent_pid,"parentStatusFd":statusfd,"parentStatusId":physical(os.fstat(statusfd)),
           "peerFd":peerfd,"peerId":physical(os.fstat(peerfd))}
        raw=json.dumps(d,sort_keys=True,separators=(",",":")).encode()
        need(len(raw)<=16384 and os.write(fd,raw)==len(raw),"UNSHARE")
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_SEAL|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE)
        return fd,tuple(opened),tuple(x for x in opened if x!=peer_owner_fd)
    except Exception:
        for fd in opened:os.close(fd)
        raise
def exec_fixed(argv,phase):
    try:
        p=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,timeout=6,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        need(p.returncode==0,phase)
    except (OSError,subprocess.TimeoutExpired):raise Nonpass(phase)

def mount_worker(plan_fd):
    plan,root,group=child_scope(plan_fd)
    initial_shape(root)
    consume_permit(plan)
    mount="/usr/bin/mount"
    need(Path(mount).is_file(),"TOOLS")
    exec_fixed([mount,"-n","--make-rprivate","/"],"MOUNT_SCOPE")
    # All mutations occur only after actual distinct mount/user/pid/net proof.
    for n in ("work","evidence","overlay","source"):
        p=root/n
        exec_fixed([mount,"-n","--bind",str(p),str(p)],"MOUNT_SCOPE")
    # Make every inherited writable mount readonly inside this namespace only.
    # Strict existing mount parser rejects ambiguous/stacked mounts; a locked
    # mount or unavailable operation must fail, never remount outside namespace.
    try:rows=R.mount_rows(read(Path("/proc/self/mountinfo"),512*1024))
    except Exception:raise Nonpass("MOUNT_SCOPE")
    allow={str(root/"work"),str(root/"evidence")}
    # Per-mount bind remount only, no stacked root mount or superblock change.
    for p,(rw,_) in sorted(rows.items(),key=lambda x:x[0].count("/"),reverse=True):
        if rw and p not in allow:exec_fixed([mount,"-n","-o","remount,bind,ro",p],"MOUNT_SCOPE")
    # Transfer to constrained child. No inherited credentials/LD_PRELOAD.
    args=["/usr/bin/setpriv","--no-new-privs","--bounding-set=-all",
          "--inh-caps=-all","--ambient-caps=-all",plan["python"],"-I","-B",plan["script"],
          "verify-fd",str(plan_fd)]
    need(Path(args[0]).is_file(),"TOOLS")
    os.execve(args[0],args,{"PATH":"/usr/bin:/bin","LC_ALL":"C"})

def verify_worker(plan_fd):
    plan,root,group=child_scope(plan_fd)
    # Require actual root RO + exact private RW work/evidence and RO source/overlay.
    R.validate_mounts(read(Path("/proc/self/mountinfo"),512*1024),root/"work",root/"evidence",root/"overlay",root/"source")
    fields=dict(line.split(":",1) for line in read(Path("/proc/self/status")).splitlines() if ":" in line)
    need(int(fields["CapEff"].strip(),16)==0 and int(fields["CapBnd"].strip(),16)==0 and
         fields["NoNewPrivs"].strip()=="1","DROP_CAPS")
    for n in ("source","overlay"):
        try:
            with (root/n/"refused").open("xb") as f:f.write(b"x")
        except OSError as e:
            need(e.errno in (13,30),"VERIFY")
        else:raise Nonpass("VERIFY")
    for n in ("work","evidence"):
        p=root/n/"probe"
        with p.open("xb") as f:f.write(b"owned")
        need(p.read_bytes()==b"owned","VERIFY");p.unlink()
    print("ANDROID_PRIVATE_EVIDENCE_CAPABILITY_VERIFIED")

def tool_paths():
    tools={n:Path("/usr/bin")/n for n in ("unshare","mount","setpriv")}
    need(all(p.is_file() and os.access(p,os.X_OK) for p in tools.values()),"TOOLS")
    need(all(not (tools[n].stat().st_mode & 0o6000) for n in ("unshare","setpriv")),"TOOLS")
    return tools

def run_parent(env):
    request(env);need(sys.platform=="linux","PLATFORM");tools=tool_paths()
    uid,gid=parent_credentials()
    cgroup=cgroup_parent(read(Path("/proc/self/cgroup"),4096))
    base=(Path("/sys/fs/cgroup")/cgroup.lstrip("/")).resolve(strict=True)
    need(base.is_dir() and Path("/sys/fs/cgroup") in base.parents and
         os.access(base,os.W_OK) and {"memory","pids","cpu"}<=set(read(base/"cgroup.controllers").split()),
         "CGROUP_DELEGATION")
    tempbase=Path(env["RUNNER_TEMP"]).resolve(strict=True)
    need(tempbase.is_dir(),"REQUEST")
    group=None;created=False;child=None;phase="CGROUP_DELEGATION";ok=False;clean=False;limits=False;joined=False;held_fds=();child_fds=()
    # Parent owns the private temporary tree. No user source/toolchain paths.
    with tempfile.TemporaryDirectory(prefix="rf-evidence-capability-",dir=tempbase) as tmp:
        root=Path(tmp).resolve()
        for n in ("work","evidence","overlay","source"):(root/n).mkdir(mode=0o700)
        try:
            group=exact_group(base,"rillframe-evidence-preflight-"+os.urandom(8).hex())
            group.mkdir();created=True
            phase="CGROUP_LIMITS";set_limits(group);limits=True
            group_name="/"+str(group.relative_to("/sys/fs/cgroup"))
            r,w=os.pipe()
            python=str(Path(sys.executable).resolve());script=str(Path(__file__).resolve())
            try:plan_fd,held_fds,child_fds=create_plan(root,group,group_name,uid,gid,python,script,r)
            except Exception:os.close(r);os.close(w);raise
            import resource
            def bounded_child():resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_STD,MAX_STD))
            args=[str(tools["setpriv"]),"--no-new-privs",str(tools["unshare"]),"--user","--map-root-user","--mount","--pid","--fork",
                  "--net","--mount-proc",python,"-I","-B",script,"mount-fd",str(plan_fd)]
            # Barrier guarantees membership before unshare/native child starts.
            bootstrap="import os,sys; b=os.read(int(sys.argv[1]),1); sys.exit(125) if b!=b'G' else os.execv(sys.argv[2],sys.argv[2:])"
            phase="CGROUP_JOIN"
            with (root/"stdout").open("xb") as stdout,(root/"stderr").open("xb") as stderr:
                try:
                    child=subprocess.Popen([python,"-I","-B","-c",bootstrap,str(r),*args],pass_fds=(r,*child_fds),
                        start_new_session=True,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                        env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},preexec_fn=bounded_child)
                except Exception:
                    os.close(w);raise
                finally:os.close(r)
                try:
                    write_control(group/"cgroup.procs",str(child.pid))
                    need(str(child.pid) in read(group/"cgroup.procs").splitlines(),"CGROUP_JOIN");joined=True
                    need(os.write(w,b"GM")==2,"CGROUP_JOIN")
                finally:os.close(w)
                phase="UNSHARE"
                try:child.wait(timeout=DEADLINE)
                except subprocess.TimeoutExpired:raise Nonpass("UNSHARE")
            with (root/"stdout").open("rb") as f:output=f.read(MAX_STD+1)
            need(len(output)<=MAX_STD and (root/"stderr").stat().st_size<=MAX_STD,"VERIFY")
            if child.returncode!=0:
                # Only finite child phase is exposed, never raw stderr or paths.
                m=re.fullmatch(rb"ANDROID_PRIVATE_EVIDENCE_NONPASS:([A-Z_]+)\n?",output)
                if m and m[1].decode() in PHASES:raise Nonpass(m[1].decode())
                raise Nonpass("UNSHARE")
            need(output==b"ANDROID_PRIVATE_EVIDENCE_CAPABILITY_VERIFIED\n","VERIFY")
            ok=True
        except Nonpass as e:phase=e.phase
        except Exception:pass
        finally:
            if child is not None and child.poll() is None:
                # Scoped exact child group only; no host or ancestor process.
                try:
                    if group is not None and (group/"cgroup.kill").is_file():write_control(group/"cgroup.kill","1")
                    else:os.killpg(child.pid,signal.SIGKILL)
                    child.wait(timeout=5)
                except Exception:ok=False;phase="CLEANUP"
            for fd in held_fds:os.close(fd)
            clean=cleanup_group(group,created)
            if not clean:ok=False;phase="CLEANUP"
    clean=clean and not root.exists()
    if not clean:ok=False;phase="CLEANUP"
    return {"schema":"android-private-evidence-capability-v1","qualified":ok,
            "phase":"VERIFY" if ok else phase,"ownedCleanupVerified":clean,
            "ownedCgroupCreated":created,"finiteCgroupLimitsVerified":limits,"childMembershipVerified":joined,
            "rootlessNamespaceAndMountVerified":ok,
            "qualificationOnly":True,"nativeBuildInvoked":False,"artifactPublished":False,
            "actualLinkClosureVerified":False,"releaseAuthorized":False}

def main():
    if len(sys.argv)>1:
        try:
            if sys.argv[1]=="mount-fd" and len(sys.argv)==3:
                mount_worker(int(sys.argv[2]))
            elif sys.argv[1]=="verify-fd" and len(sys.argv)==3:
                verify_worker(int(sys.argv[2]))
            else:raise Nonpass("REQUEST")
        except Nonpass as e:print("ANDROID_PRIVATE_EVIDENCE_NONPASS:"+e.phase);return 125
        except Exception:print("ANDROID_PRIVATE_EVIDENCE_NONPASS:VERIFY");return 125
        return 0
    try:result=run_parent(os.environ)
    except Nonpass as e:result={"schema":"android-private-evidence-capability-v1","qualified":False,
        "phase":e.phase,"ownedCleanupVerified":True,"ownedCgroupCreated":False,"finiteCgroupLimitsVerified":False,
        "childMembershipVerified":False,"rootlessNamespaceAndMountVerified":False,"qualificationOnly":True,
        "nativeBuildInvoked":False,"artifactPublished":False,"actualLinkClosureVerified":False,"releaseAuthorized":False}
    except Exception:result={"schema":"android-private-evidence-capability-v1","qualified":False,
        "phase":"REQUEST","ownedCleanupVerified":False,"ownedCgroupCreated":False,"finiteCgroupLimitsVerified":False,
        "childMembershipVerified":False,"rootlessNamespaceAndMountVerified":False,"qualificationOnly":True,
        "nativeBuildInvoked":False,"artifactPublished":False,"actualLinkClosureVerified":False,"releaseAuthorized":False}
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
    return 0 if result["qualified"] else 125
if __name__=="__main__":sys.exit(main())
