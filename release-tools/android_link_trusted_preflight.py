"""Qualification-only trusted public ordinary-runner synthetic capability."""
import json,os,re,shutil,subprocess,sys,tempfile,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import android_link_trusted_process as T
import android_link_trusted_scope as S
sys.path.pop(0)

DEADLINE=20
MAX_SYNTHETIC_BYTES=1024**2
PHASES={"REQUEST","RUNNER_IDENTITY","ROOT_PRIVATE","DISK","LIMITS","PROC_PAIR","PROC_CENSUS","PROC_LIMITS","WORKER","CLEANUP"}

def request(env):
    T.need(env.get("RILLFRAME_ANDROID_TRUSTED_PREFLIGHT")=="true" and
        env.get("RILLFRAME_ANDROID_LINK_PREFLIGHT")=="false" and
        env.get("RILLFRAME_ANDROID_LINK_EVIDENCE")=="off" and
        env.get("RILLFRAME_ANDROID_TRUSTED_EVIDENCE")=="off" and
        env.get("RILLFRAME_ANDROID_PROFILE")=="gpl" and
        env.get("RILLFRAME_ANDROID_EVIDENCE_PUBLISH")=="false" and
        env.get("RILLFRAME_CANDIDATE_VERSION","")=="" and env.get("RILLFRAME_RELEASE_VERSION","")=="" and
        env.get("GITHUB_REPOSITORY")=="blastmann/rillframe-media-runtime" and
        env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and env.get("GITHUB_REF")=="refs/heads/main" and
        env.get("GITHUB_WORKFLOW_REF")=="blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main" and
        env.get("GITHUB_RUN_ATTEMPT")=="1" and
        bool(re.fullmatch(r"[0-9a-f]{40}",env.get("GITHUB_SHA",""))) and
        bool(re.fullmatch(r"[1-9][0-9]{0,18}",env.get("GITHUB_RUN_ID",""))),"REQUEST")

def wait_file(path,deadline,child=None,private=None):
    while not path.is_file():
        T.need(time.monotonic()<deadline and (child is None or child.poll() is None),"WORKER")
        if private is not None:T.bounded_tree(private,MAX_SYNTHETIC_BYTES,32)
        time.sleep(.02)
    return T.read_json(path)

def scope(root):
    root=T.private_root(root)
    T.need(bool(re.fullmatch(r"rf-trusted-evidence-[A-Za-z0-9_-]+",root.name)) and
           {p.name for p in root.iterdir()}=={"home","tmp","work","evidence"},"ROOT_PRIVATE")
    for n in ("home","tmp","work","evidence"):T.private_root(root/n)
    return root

def descendant(root):
    uid,_=T.nonroot_runner();root=scope(root)
    T.need(dict(os.environ)==T.trusted_env(root/"home",root/"tmp"),"WORKER")
    limits=T.observed_limits()
    T.write_json(root/"work/descendant.json",{"record":T.proc_record(os.getpid(),uid),"limits":limits})
    end=time.monotonic()+8
    while not (root/"work/release.json").is_file():
        T.need(time.monotonic()<end,"WORKER");time.sleep(.02)
    T.need(T.read_json(root/"work/release.json")=={"release":True},"WORKER")

def worker(root):
    uid,_=T.nonroot_runner();root=scope(root)
    env=T.trusted_env(root/"home",root/"tmp")
    T.need(dict(os.environ)==env,"WORKER")
    limits=T.observed_limits()
    current=T.proc_record(os.getpid(),uid)
    T.need(current["pgrp"]==current["sid"]==current["pid"],"PROC_PAIR")
    script=str(Path(__file__).resolve())
    child=subprocess.Popen([str(Path(sys.executable).resolve()),"-I","-B",script,"descendant",str(root)],
        env=env,cwd=root/"work",stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        observed=wait_file(root/"work/descendant.json",time.monotonic()+5,child)
        T.need(observed["record"]==T.proc_record(child.pid,uid) and observed["limits"]==limits,"PROC_LIMITS")
        T.write_json(root/"work/ready.json",{"root":current,"descendant":observed["record"],"limits":limits})
        child.wait(timeout=10);T.need(child.returncode==0,"WORKER")
    finally:
        if child.poll() is None:child.kill();child.wait(timeout=3)
    print("ANDROID_TRUSTED_SYNTHETIC_WORKER_VERIFIED")

def reap_probe_unobserved(outcome="NOT_STARTED"):
    return dict(outcome=outcome, ownerAfter="UNOBSERVED", inodeAfter="UNOBSERVED",
                visible=dict(presence="UNKNOWN", inode="UNOBSERVED", owner="UNOBSERVED"))


def pin_owned_descendant(uid, root_row, desc, deadline):
    """Hold exactly the already verified ordinary descendant; no pidfd."""
    fd = None
    try:
        T.need(time.monotonic() < deadline and type(uid) is int and uid > 0, "PROC_PAIR")
        T.verify_owned_pair([root_row, desc], root_row, desc)
        T.need(type(desc["pid"]) is int and desc["pid"] > 0 and
               type(desc["start"]) is int and desc["start"] > 0, "PROC_PAIR")
        path = Path("/proc") / str(desc["pid"])
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        pinned = os.fstat(fd)
        visible = path.stat()
        inode = (pinned.st_dev, pinned.st_ino)
        T.need(pinned.st_uid == visible.st_uid == uid and
               inode == (visible.st_dev, visible.st_ino), "PROC_OWNER")
        # Read only the already selected same-owner descriptor; exact start
        # and parent/group/session bind the directory to the verified row.
        statfd = os.open("stat", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        try:
            raw = os.read(statfd, 16385)
            T.need(len(raw) <= 16384 and os.read(statfd, 1) == b"", "PROC_BOUND")
        finally:
            os.close(statfd)
        T.need(T.parse_proc_stat(raw.decode("ascii")) == desc, "PROC_PAIR")
        pinned_again = os.fstat(fd)
        visible_again = path.stat()
        T.need(pinned_again.st_uid == visible_again.st_uid == uid and
               inode == (pinned_again.st_dev, pinned_again.st_ino) ==
               (visible_again.st_dev, visible_again.st_ino) and
               time.monotonic() < deadline, "PROC_PAIR")
        result = (fd, path, inode)
        fd = None
        return result
    except Exception:
        return None
    finally:
        if fd is not None:
            try: os.close(fd)
            except OSError: pass


def observe_reaped_descendant(pin, uid, deadline):
    """Metadata after existing natural-reap checks; never exit authority."""
    if time.monotonic() >= deadline:
        return reap_probe_unobserved("DEADLINE")
    try:
        fd, path, inode = pin
        after = os.fstat(fd)
        owner = "EXPECTED" if after.st_uid == uid else T.owner_class(after.st_uid)
        visible = S.first_seen_visible(path, after, uid)
        # Reuse the exact finite nested-schema validator. The synthetic
        # outer fields are discarded and never asserted as a refusal.
        valid = T.owner_diagnostic(dict(site="PINNED_FSTAT",
            ownerClass="ROOT" if owner == "ROOT" else "OTHER", pidfdRole="NONE",
            heldExit="UNOBSERVED", sampledInode="UNOBSERVED", firstSeenVisible=visible))
        T.need(valid is not None and time.monotonic() < deadline, "PROC_PAIR")
        return dict(outcome="OBSERVED", ownerAfter=owner,
                    inodeAfter="SAME" if inode == (after.st_dev, after.st_ino) else "DIFFERENT",
                    visible=valid["firstSeenVisible"])
    except Exception:
        return reap_probe_unobserved("SAMPLE_UNAVAILABLE")


def run_parent(env, *, observe_procfd_reap=False):
    request(env)
    T.need(type(observe_procfd_reap) is bool, "REQUEST")
    uid,_=T.nonroot_runner()
    tempbase=Path(env["RUNNER_TEMP"]).resolve(strict=True)
    T.need(tempbase.is_dir() and shutil.disk_usage(tempbase).free>=T.MIN_DISK_FREE,"DISK")
    root=Path(tempfile.mkdtemp(prefix="rf-trusted-evidence-",dir=tempbase)).resolve()
    phase="ROOT_PRIVATE";child=None;known=[];clean=False;ok=False;limits_verified=False;census_verified=False
    pin=None;reap_probe=reap_probe_unobserved()
    try:
        T.need(root.parent==tempbase,"ROOT_PRIVATE")
        for n in ("home","tmp","work","evidence"):(root/n).mkdir(mode=0o700)
        scope(root);env_child=T.trusted_env(root/"home",root/"tmp")
        T.need(T.bounded_tree(root,MAX_SYNTHETIC_BYTES,32)["bytes"]==0,"ROOT_PRIVATE")
        phase="LIMITS"
        with (root/"evidence/stdout").open("xb") as stdout,(root/"evidence/stderr").open("xb") as stderr:
            child=subprocess.Popen([str(Path(sys.executable).resolve()),"-I","-B",str(Path(__file__).resolve()),"worker",str(root)],
                env=env_child,cwd=root/"work",stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                start_new_session=True,preexec_fn=T.child_limits)
            deadline=time.monotonic()+DEADLINE
            phase="WORKER"
            ready=wait_file(root/"work/ready.json",deadline,child,root)
            root_row=T.proc_record(child.pid,uid);desc=T.proc_record(ready["descendant"]["pid"],uid)
            T.need(root_row==ready["root"] and desc==ready["descendant"],"PROC_PAIR")
            known=[root_row,desc]
            phase="PROC_CENSUS"
            T.verify_owned_pair(T.owned_census(uid,child.pid),root_row,desc);census_verified=True
            phase="PROC_LIMITS"
            T.need(T.verify_live_limits(child.pid,uid)==ready["limits"]==T.verify_live_limits(desc["pid"],uid),"PROC_LIMITS")
            limits_verified=True
            if observe_procfd_reap:
                pin = pin_owned_descendant(uid, root_row, desc, deadline)
                reap_probe = reap_probe_unobserved("PIN_UNAVAILABLE" if pin is None else "NATURAL_REAP_NOT_VERIFIED")
            T.write_json(root/"work/release.json",{"release":True})
            phase="WORKER"
            while child.poll() is None:
                T.need(time.monotonic()<deadline,"WORKER")
                T.bounded_tree(root,MAX_SYNTHETIC_BYTES,32);time.sleep(.02)
            T.need(child.returncode==0,"WORKER")
        # Exact private stdout marker, no arbitrary raw worker output emitted.
        with (root/"evidence/stdout").open("rb") as f:out=f.read(257)
        T.need(out==b"ANDROID_TRUSTED_SYNTHETIC_WORKER_VERIFIED\n" and
               (root/"evidence/stderr").stat().st_size==0,"WORKER")
        T.need(not T.owned_census(uid,child.pid),"PROC_CENSUS")
        for r in known:
            try:current=T.proc_record(r["pid"],uid)
            except (FileNotFoundError,ProcessLookupError):continue
            T.need(current["start"]!=r["start"],"PROC_CENSUS")
        T.bounded_tree(root,MAX_SYNTHETIC_BYTES,32)
        T.need(shutil.disk_usage(tempbase).free>=T.MIN_DISK_FREE,"DISK")
        ok=True;clean=True
        # Only after all original natural-exit, marker, scope and identity
        # checks succeeded. The optional result never participates in ok.
        if pin is not None:
            reap_probe = observe_reaped_descendant(pin, uid, deadline)
    except Exception:pass
    finally:
        if pin is not None:
            try: os.close(pin[0])
            except OSError: reap_probe = reap_probe_unobserved("CLOSE_UNAVAILABLE")
        if child is not None and not clean:clean=T.cleanup_owned_group(child,uid,known)
        elif child is None:clean=True
        if clean:
            try:
                T.need(root.parent==tempbase and root.resolve(strict=True)==root,"CLEANUP")
                T.bounded_tree(root,MAX_SYNTHETIC_BYTES,32)
                shutil.rmtree(root);clean=not root.exists()
            except Exception:clean=False
        if not clean:phase="CLEANUP";ok=False
    result = {"schema":"android-trusted-public-capability-v1","qualified":ok,
            "runId":int(env["GITHUB_RUN_ID"]),"recipeRevision":env["GITHUB_SHA"],
            "phase":"VERIFIED" if ok else phase,"qualificationOnly":True,
            "hardLimitsAndNnpObserved":limits_verified,"ownedProcessPairSampled":census_verified,
            "ownedCleanupVerified":clean,"nativeBuildInvoked":False,"artifactPublished":False,
            **T.AUTH_FALSE}
    if observe_procfd_reap:
        result["ownedDescendantProcfdAfterReap"] = reap_probe
    return result

def main():
    if len(sys.argv)>1:
        try:
            if len(sys.argv)==3 and sys.argv[1]=="worker":worker(Path(sys.argv[2]))
            elif len(sys.argv)==3 and sys.argv[1]=="descendant":descendant(Path(sys.argv[2]))
            else:raise T.Refused("REQUEST")
            return 0
        except Exception:return 125
    # Only the direct qualification-only workflow opts in. The internal
    # same-job capture caller retains its original default result/behavior.
    try:result=run_parent(os.environ,observe_procfd_reap=True)
    except Exception as exc:
        phase=str(exc) if isinstance(exc,T.Refused) and str(exc) in PHASES else "REQUEST"
        result={"schema":"android-trusted-public-capability-v1","qualified":False,"phase":phase,
                "qualificationOnly":True,"hardLimitsAndNnpObserved":False,"ownedProcessPairSampled":False,
                "ownedCleanupVerified":True,"nativeBuildInvoked":False,"artifactPublished":False,**T.AUTH_FALSE,
                "ownedDescendantProcfdAfterReap":reap_probe_unobserved()}
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
    return 0 if result["qualified"] else 125
if __name__=="__main__":sys.exit(main())
