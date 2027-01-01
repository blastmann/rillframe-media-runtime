"""Bounded rootless Linux evidence-capability probe; no native build or source."""
from __future__ import annotations
import hashlib,json,os,re,shutil,signal,subprocess,sys,tempfile,time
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

def child_scope(parent,root):
    actual=namespace_ids()
    need(all(actual[k]!=parent[k] for k in actual),"UNSHARE")
    need(root.resolve(strict=True)==root and root.is_dir() and not root.is_symlink(),"MOUNT_SCOPE")
    return actual

def exec_fixed(argv,phase):
    try:
        p=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,timeout=6,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        need(p.returncode==0,phase)
    except (OSError,subprocess.TimeoutExpired):raise Nonpass(phase)

def mount_worker(root,parent,group_name,python,script):
    child_scope(parent,root)
    status=dict(line.split(":",1) for line in read(Path("/proc/self/status")).splitlines() if ":" in line)
    need(status["NoNewPrivs"].strip()=="1","DROP_CAPS")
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
          "--inh-caps=-all","--ambient-caps=-all",python,"-I","-B",script,
          "verify",str(root),json.dumps(parent,separators=(",",":")),group_name]
    need(Path(args[0]).is_file(),"TOOLS")
    os.execve(args[0],args,{"PATH":"/usr/bin:/bin","LC_ALL":"C"})

def verify_worker(root,parent,group_name):
    child_scope(parent,root)
    # Require actual root RO + exact private RW work/evidence and RO source/overlay.
    R.validate_mounts(read(Path("/proc/self/mountinfo"),512*1024),root/"work",root/"evidence",root/"overlay",root/"source")
    fields=dict(line.split(":",1) for line in read(Path("/proc/self/status")).splitlines() if ":" in line)
    need(int(fields["CapEff"].strip(),16)==0 and int(fields["CapBnd"].strip(),16)==0 and
         fields["NoNewPrivs"].strip()=="1","DROP_CAPS")
    ctext=read(Path("/proc/self/cgroup"),4096)
    name=cgroup_parent(ctext)
    need(name==group_name,"VERIFY")
    group=Path("/sys/fs/cgroup")/name.lstrip("/")
    R.validate_cgroup(ctext,read(group/"memory.max",128),read(group/"pids.max",128),
                      read(group/"cpu.max",128),read(group/"cgroup.procs",65536),os.getpid())
    need(read(group/"memory.max",128).strip()==str(MEMORY) and
         read(group/"pids.max",128).strip()==str(PIDS) and read(group/"cpu.max",128).strip()==CPU,"VERIFY")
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
    parent=namespace_ids()
    cgroup=cgroup_parent(read(Path("/proc/self/cgroup"),4096))
    base=(Path("/sys/fs/cgroup")/cgroup.lstrip("/")).resolve(strict=True)
    need(base.is_dir() and Path("/sys/fs/cgroup") in base.parents and
         os.access(base,os.W_OK) and {"memory","pids","cpu"}<=set(read(base/"cgroup.controllers").split()),
         "CGROUP_DELEGATION")
    tempbase=Path(env["RUNNER_TEMP"]).resolve(strict=True)
    need(tempbase.is_dir(),"REQUEST")
    group=None;created=False;child=None;phase="CGROUP_DELEGATION";ok=False;clean=False;limits=False;joined=False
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
            import resource
            def bounded_child():resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_STD,MAX_STD))
            args=[str(tools["setpriv"]),"--no-new-privs",str(tools["unshare"]),"--user","--map-root-user","--mount","--pid","--fork",
                  "--net","--mount-proc",python,"-I","-B",script,"mount",str(root),
                  json.dumps(parent,separators=(",",":")),group_name,python,script]
            # Barrier guarantees membership before unshare/native child starts.
            bootstrap="import os,sys; b=os.read(int(sys.argv[1]),1); os.close(int(sys.argv[1])); sys.exit(125) if b!=b'G' else os.execv(sys.argv[2],sys.argv[2:])"
            phase="CGROUP_JOIN"
            with (root/"stdout").open("xb") as stdout,(root/"stderr").open("xb") as stderr:
                try:
                    child=subprocess.Popen([python,"-I","-B","-c",bootstrap,str(r),*args],pass_fds=(r,),
                        start_new_session=True,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                        env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},preexec_fn=bounded_child)
                except Exception:
                    os.close(w);raise
                finally:os.close(r)
                try:
                    write_control(group/"cgroup.procs",str(child.pid))
                    need(str(child.pid) in read(group/"cgroup.procs").splitlines(),"CGROUP_JOIN");joined=True
                    os.write(w,b"G")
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
            if sys.argv[1]=="mount" and len(sys.argv)==7:
                mount_worker(Path(sys.argv[2]),json.loads(sys.argv[3]),*sys.argv[4:])
            elif sys.argv[1]=="verify" and len(sys.argv)==5:
                verify_worker(Path(sys.argv[2]),json.loads(sys.argv[3]),sys.argv[4])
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
