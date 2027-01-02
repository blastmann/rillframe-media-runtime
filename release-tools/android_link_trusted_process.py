"""Distinct trusted-public-source ordinary hosted-runner process contract.

Not a rootless/mount/cgroup/security sandbox. No adversarial containment, no
egress, no aggregate write quota or link/release authority is asserted here.
The trusted route requires separate exact run approval.
"""
from __future__ import annotations
import ctypes,hashlib,json,os,re,signal,stat,subprocess,sys,time
from pathlib import Path

MODE="gpl-trusted-public-observation-v1"
PREFLIGHT="gpl-trusted-capability-v1"
MAX_PROC_ROWS=8192
MAX_TREE_ENTRIES=32768
MAX_TREE_BYTES=12*1024**3
MIN_DISK_FREE=2*1024**3
LIMITS={"CORE":0,"FSIZE":512*1024**2,"AS":8*1024**3,"CPU":180,"NOFILE":4096,"NPROC":512}
AUTH_FALSE={"actualLinkClosureVerified":False,"relinkVerified":False,
    "completeCorrespondingSourceVerified":False,"distributionRightsVerified":False,"releaseAuthorized":False,
    "adversarialSandboxVerified":False,"cgroupIsolationVerified":False,"readOnlyMountVerified":False,
    "noEgressVerified":False,"aggregateQuotaVerified":False}

class Refused(Exception):
    pass


class ProcOwnerRefused(Refused):
    """Existing strict PROC_OWNER refusal, finite diagnostic only."""
    def __init__(self, site, owner_class, pidfd_role="NONE", held_exit="UNOBSERVED",
                 sampled_inode="UNOBSERVED"):
        super().__init__("PROC_OWNER")
        self.diagnostic = dict(site=site, ownerClass=owner_class, pidfdRole=pidfd_role,
                               heldExit=held_exit, sampledInode=sampled_inode)


def owner_class(observed_uid):
    return "ROOT" if observed_uid == 0 else "OTHER"


def owner_diagnostic(value):
    """Only finite values; no identity, path, errno, credential or raw UID."""
    enums = dict(site=("DIRECT_STAT", "PINNED_FSTAT", "VISIBLE_STAT"),
                 ownerClass=("ROOT", "OTHER"),
                 pidfdRole=("NONE", "PRIOR_HELD", "NEWLY_BOUND", "UNSPECIFIED"),
                 heldExit=("UNOBSERVED", "READABLE", "NOT_READABLE", "UNKNOWN"),
                 sampledInode=("UNOBSERVED", "SAME", "DIFFERENT"))
    if type(value) is not dict or set(value) not in (set(enums), set(enums) | {"firstSeenVisible"}):
        return None
    if not all(type(value[k]) is str and value[k] in allowed for k, allowed in enums.items()):
        return None
    if value["pidfdRole"] != "PRIOR_HELD" and value["heldExit"] != "UNOBSERVED":
        return None
    if (value["site"] != "VISIBLE_STAT") != (value["sampledInode"] == "UNOBSERVED"):
        return None
    result = dict(value)
    if "firstSeenVisible" in value:
        if value["site"] != "PINNED_FSTAT" or value["pidfdRole"] != "NONE":
            return None
        first = value["firstSeenVisible"]
        allowed = dict(presence=("PRESENT", "MISSING", "UNKNOWN"),
                       inode=("SAME", "DIFFERENT", "UNOBSERVED"),
                       owner=("EXPECTED", "ROOT", "OTHER", "UNOBSERVED"))
        if type(first) is not dict or set(first) != set(allowed):
            return None
        if not all(type(first[k]) is str and first[k] in states for k, states in allowed.items()):
            return None
        if first["presence"] == "PRESENT":
            if first["inode"] == "UNOBSERVED" or first["owner"] == "UNOBSERVED":
                return None
        elif first["inode"] != "UNOBSERVED" or first["owner"] != "UNOBSERVED":
            return None
        result["firstSeenVisible"] = dict(first)
    return result

def need(ok,reason):
    if not ok:raise Refused(reason)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def proc_read(path,cap=65536):
    with Path(path).open("rb") as f:raw=f.read(cap+1)
    need(len(raw)<=cap,"PROC_BOUND")
    return raw.decode("ascii")

def status_fields(path="/proc/self/status"):
    return dict(s.split(":",1) for s in proc_read(path).splitlines() if ":" in s)

def nonroot_runner():
    need(sys.platform=="linux","LINUX_ONLY")
    uid=os.getuid();gid=os.getgid();status=status_fields()
    need(uid!=0 and gid!=0 and os.geteuid()==uid and os.getegid()==gid and
         int(status["CapEff"].strip(),16)==0 and status["Uid"].split()==[str(uid)]*4 and
         status["Gid"].split()==[str(gid)]*4,"RUNNER_IDENTITY")
    return uid,gid

def private_root(path):
    p=Path(path)
    need(p.is_absolute() and p.resolve(strict=True)==p,"ROOT_PATH")
    s=p.lstat()
    need(stat.S_ISDIR(s.st_mode) and not p.is_symlink(),"ROOT_DIRECTORY")
    if sys.platform=="linux":
        need(s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700,"ROOT_PRIVATE")
    return p

def bounded_tree(root,max_bytes=MAX_TREE_BYTES,max_entries=MAX_TREE_ENTRIES,*,ledger_state_cap=None):
    """Read-only exact ordinary private evidence tree census, not disk quota."""
    root=private_root(root);count=0;total=0
    # Only the active owner's ledger uses atomic state publication. Reserve
    # both state slots even between directory samples; the publisher caps each.
    state_keys={root/"owner-state.json",root/"owner-state.next"}
    if ledger_state_cap is not None:
        need(root.name=="ledger" and type(ledger_state_cap) is int and
             0<ledger_state_cap<=512*1024,"TREE_STATE_SCOPE")
        count,total=2,2*ledger_state_cap
        need(count<=max_entries and total<=max_bytes,"TREE_STATE_CAP")
        committed=root/"owner-state.json"
        st=committed.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<st.st_size<=ledger_state_cap
             and (sys.platform!="linux" or st.st_uid==os.getuid()),"TREE_STATE_FILE")
    stack=[root]
    while stack:
        parent=stack.pop()
        for p in parent.iterdir():
            need(p.parent==parent,"TREE_ALIAS")
            if ledger_state_cap is not None and p in state_keys:
                try:s=p.lstat()
                except FileNotFoundError:
                    # Exact owned atomic temporary name may disappear only
                    # on replacement. No other missing file is tolerated.
                    if p!=root/"owner-state.next":raise
                    s=committed.lstat()
                    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=ledger_state_cap
                         and (sys.platform!="linux" or s.st_uid==os.getuid()),"TREE_STATE_FILE")
                    continue
                need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<=s.st_size<=ledger_state_cap
                     and (sys.platform!="linux" or s.st_uid==os.getuid()),"TREE_STATE_FILE")
                if p==committed:need(s.st_size>0,"TREE_STATE_FILE")
                continue
            need(not p.is_symlink(),"TREE_ALIAS")
            s=p.lstat();count+=1;need(count<=max_entries,"TREE_COUNT")
            if sys.platform=="linux":need(s.st_uid==os.getuid(),"TREE_OWNER")
            if stat.S_ISDIR(s.st_mode):
                need(p.resolve(strict=True)==p,"TREE_ALIAS");stack.append(p)
            else:
                need(stat.S_ISREG(s.st_mode) and s.st_nlink==1,"TREE_FILE")
                total+=s.st_size;need(total<=max_bytes,"TREE_BYTES")
    return {"entries":count,"bytes":total}

def parse_proc_stat(raw):
    """Linux comm may have embedded spaces/parentheses; last ')' is delimiter."""
    left,sep,right=raw.rpartition(")")
    need(bool(sep) and "(" in left,"PROC_STAT")
    pid_text,blob=left.split("(",1);fields=right.split()
    need(pid_text.strip().isdigit() and len(fields)>=20,"PROC_STAT")
    try:
        pid=int(pid_text);ppid=int(fields[1]);pgrp=int(fields[2]);sid=int(fields[3]);start=int(fields[19])
    except ValueError:raise Refused("PROC_STAT")
    need(pid>0 and ppid>=0 and pgrp>0 and sid>0 and start>0,"PROC_STAT")
    return {"pid":pid,"ppid":ppid,"pgrp":pgrp,"sid":sid,"start":start}

def proc_record(pid,uid,proc=Path("/proc")):
    need(type(pid) is int and pid>0,"PROC_PID")
    root=proc/str(pid)
    st=root.stat()
    if st.st_uid!=uid:raise ProcOwnerRefused("DIRECT_STAT", owner_class(st.st_uid))
    r=parse_proc_stat(proc_read(root/"stat",16384))
    need(r["pid"]==pid,"PROC_PID")
    return r

def owned_census(uid,pgid,proc=Path("/proc")):
    """Finite sampled same-UID group census, cannot prove no escaped tasks."""
    rows=[];count=0
    for p in proc.iterdir():
        if not p.name.isascii() or not p.name.isdigit():continue
        count+=1;need(count<=MAX_PROC_ROWS,"PROC_COUNT")
        try:
            if p.stat().st_uid!=uid:continue
            r=proc_record(int(p.name),uid,proc)
            if r["pgrp"]==pgid:rows.append(r)
        except (FileNotFoundError,ProcessLookupError):continue
    return rows

def verify_owned_pair(rows,root,child):
    need(type(root) is dict and type(child) is dict and root["pid"]!=child["pid"] and
         root["pgrp"]==root["sid"]==root["pid"] and child["ppid"]==root["pid"] and
         child["pgrp"]==child["sid"]==root["pid"],"PROC_PAIR")
    need(sorted(rows,key=lambda x:x["pid"])==sorted([root,child],key=lambda x:x["pid"]),"PROC_CENSUS")

def child_limits():
    """Apply only to just-forked child before exec; never alter parent limits."""
    import resource
    need(sys.platform=="linux","LINUX_ONLY")
    for n,value in LIMITS.items():
        res=getattr(resource,"RLIMIT_"+n)
        soft,hard=resource.getrlimit(res)
        need(hard==resource.RLIM_INFINITY or hard>=value,"LIMIT_INHERITED")
        resource.setrlimit(res,(value,value))
    libc=ctypes.CDLL(None,use_errno=True)
    need(libc.prctl(38,1,0,0,0)==0,"NNP")
    need(status_fields()["NoNewPrivs"].strip()=="1","NNP")

def observed_limits():
    import resource
    rows={}
    for n,value in LIMITS.items():
        pair=resource.getrlimit(getattr(resource,"RLIMIT_"+n))
        need(pair==(value,value),"LIMIT_OBSERVED")
        rows[n]=list(pair)
    need(status_fields()["NoNewPrivs"].strip()=="1","NNP")
    return rows

def trusted_env(home,tmp):
    private_root(home);private_root(tmp)
    # No inherited GitHub token, OIDC, credentials, compiler injection or
    # ambient loader settings. Actual future source/tool route may add only
    # independently reviewed finite exact values.
    return {"PATH":"/usr/bin:/bin","HOME":str(home),"TMPDIR":str(tmp),
            "LANG":"C","LC_ALL":"C","LC_CTYPE":"C","TZ":"UTC"}

def canonical_json(d):return (json.dumps(d,sort_keys=True,separators=(",",":"))+"\n").encode()

def write_json(path,d):
    raw=canonical_json(d);need(len(raw)<=16384,"RECEIPT_SIZE")
    with path.open("xb") as f:f.write(raw)

def read_json(path):
    s=path.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=16384,"RECEIPT_FILE")
    with path.open("rb") as f:b=f.read(s.st_size+1)
    need(len(b)==s.st_size,"RECEIPT_CHANGED")
    return json.loads(b)

def cleanup_owned_group(child,uid,known):
    """Bounded fail cleanup of exact owned process group only; no PID kill
    for unrelated/reused processes. Escaped tasks are not declared contained."""
    pgid=child.pid
    try:
        # If root still alive, its dedicated session is our owned group.
        if child.poll() is None:
            r=proc_record(pgid,uid)
            if r["pgrp"]!=pgid or r["sid"]!=pgid:return False
            os.killpg(pgid,signal.SIGKILL)
        else:
            rows=owned_census(uid,pgid)
            if rows:
                # Require a previously observed still-live physical member.
                if not any(r in known for r in rows):return False
                os.killpg(pgid,signal.SIGKILL)
        child.wait(timeout=5)
        deadline=time.monotonic()+3
        while owned_census(uid,pgid):
            if time.monotonic()>=deadline:return False
            time.sleep(.05)
        for r in known:
            try:current=proc_record(r["pid"],uid)
            except (FileNotFoundError,ProcessLookupError):continue
            if current["start"]==r["start"]:return False
        return True
    except Exception:return False

PROC_LIMIT_NAMES={"CORE":"Max core file size","FSIZE":"Max file size",
    "AS":"Max address space","CPU":"Max cpu time","NOFILE":"Max open files","NPROC":"Max processes"}

def parse_proc_limits(raw):
    result={}
    for key,label in PROC_LIMIT_NAMES.items():
        matches=[line[len(label):].split() for line in raw.splitlines() if line.startswith(label+" ")]
        need(len(matches)==1 and len(matches[0])>=2 and all(x.isdigit() for x in matches[0][:2]),"PROC_LIMITS")
        pair=[int(x) for x in matches[0][:2]]
        need(pair==[LIMITS[key],LIMITS[key]],"PROC_LIMITS");result[key]=pair
    return result

def verify_live_limits(pid,uid):
    proc_record(pid,uid)
    rows=parse_proc_limits(proc_read(Path("/proc")/str(pid)/"limits"))
    status=status_fields(Path("/proc")/str(pid)/"status")
    need(status["NoNewPrivs"].strip()=="1" and int(status["CapEff"].strip(),16)==0,"PROC_NNP")
    return rows