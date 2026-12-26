"""Fixed hosted retained materialization proof; no target build or raw upload."""
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import time
import direct_media_retained_handoff as handoff
import direct_media_material_review as review
import direct_media_profile as profile
import fresh_ffbuild_component_host as host
import fresh_ffbuild_iconv_guest as process
import fresh_ffbuild_source_stage as stage
import fresh_libiconv_index as index
import staged_source_manifest as manifest

MIB=1024**2
MOUNT_CAPS={"/work":2048*MIB,"/tmp":64*MIB,"/out":32*MIB}
TMPFS={"/work":"rw,exec,nosuid,nodev,size=2048m,mode=1777","/tmp":"rw,noexec,nosuid,nodev,size=64m,mode=1777","/out":"rw,noexec,nosuid,nodev,size=32m,mode=1777"}
MEMORY=4096*MIB
SHM=16*MIB
PRODUCER_CAP=32*MIB
PRODUCER_FILES=1024
RECEIPT_CAP=64*1024
EVIDENCE_CAP=128*1024
RUNNER_FILES=("direct_media_retained_driver.py","direct_media_retained_handoff.py","direct_media_offline_adapter.py","direct_media_material_review.py","direct_media_profile.py","fresh_ffbuild_component_host.py","fresh_ffbuild_source_consumer.py","zlib_proof_boundary.py","fresh_ffbuild_iconv_guest.py","fresh_ffbuild_iconv_bootstrap.py","fresh_ffbuild_iconv_recipe.py","fresh_ffbuild_iconv_diagnostics.py","fresh_ffbuild_source_stage.py","fresh_libiconv_index.py","archive_compare.py","staged_source_manifest.py")
TARGETS=tuple("/stage/direct/"+p for p in profile.PARTITIONS)+("/stage/adapter","/stage/producer","/runner","/evidence","/opt/ffbuild")
NEGATIVE=("target_build_executed","target_link_executed","target_execution_authorized","full_runtime_built","prefix_ready_verified","all_required_inputs_verified","source_complete","source_correspondence_verified","notice_policy_approved","relink_verified","release_authorized","raw_material_uploaded")
need=handoff.need
sha=handoff.sha
canonical=handoff.canonical
read=review.read_exact_owned

def strict(raw,cap):
    need(type(raw) is bytes and 0<len(raw)<=cap,"bounded canonical input")
    value=json.loads(raw,object_pairs_hook=manifest.distinct_pairs,parse_constant=manifest.bad_constant)
    need(canonical(value)==raw,"noncanonical input")
    return value

def material(raw):return {"bytes":len(raw),"sha256":sha(raw)}

def identity(env):
    ident=review.identity(env)
    need(env.get("RILLFRAME_DIRECT_MATERIALIZE")=="true" and env.get("RILLFRAME_DIRECT_CARGO_METADATA") in ("true","false"),"fixed retained proof request")
    return ident,env["RILLFRAME_DIRECT_CARGO_METADATA"]=="true"

def root_key(st):
    need(stat.S_ISDIR(st.st_mode),"ordinary held root")
    return {"dev":st.st_dev,"ino":st.st_ino,"mode":st.st_mode}

@contextmanager
def held_roots(paths,deadline):
    need(tuple(paths)==TARGETS,"fixed bind roots")
    with ExitStack() as stack:
        keys={};held={}
        for role,path in paths.items():
            fd,recheck=stack.enter_context(manifest.absolute_directory(manifest.absolute_parts(str(path)),deadline))
            keys[role]=root_key(os.fstat(fd));held[role]=(fd,recheck)
        need(len({(x["dev"],x["ino"]) for x in keys.values()})==len(keys),"physical bind alias")
        def verify():
            need(time.monotonic()<deadline,"held root deadline")
            for role,(fd,recheck) in held.items():
                recheck();need(root_key(os.fstat(fd))==keys[role] and root_key(paths[role].lstat())==keys[role],"held root changed")
        verify();yield keys,verify;verify()

def exact_small_tree(root,files,cap=4*MIB):
    need(type(files) is dict and len(files)<=64,"small tree entry cap")
    stage.no_symlink_chain(root)
    expect_dirs={"/".join(n.split("/")[:i]) for n in files for i in range(1,len(n.split("/")))}
    actual=set();dirs=set();total=0;dev=root.lstat().st_dev
    def fail(exc):raise exc
    for parent,ds,ns in os.walk(root,followlinks=False,onerror=fail):
        for name in ds+ns:
            path=Path(parent)/name;rel=path.relative_to(root).as_posix();manifest.path_parts("sources/"+rel)
            info=path.lstat();need(info.st_dev==dev,"small tree nested volume")
            if name in ds:
                need(stat.S_ISDIR(info.st_mode) and rel in expect_dirs,"unexpected small tree directory");dirs.add(rel)
            else:
                need(rel in files and stat.S_ISREG(info.st_mode) and info.st_nlink==1,"unexpected small tree file")
                raw=read(path,512*1024);need(material(raw)==files[rel],"small tree bytes differ");total+=len(raw);actual.add(rel)
                need(total<=cap,"small tree aggregate cap")
    need(actual==set(files) and dirs==expect_dirs,"small tree shape differs")
    return files

def put_tree(root,raw_files):
    root.mkdir()
    for rel,raw in sorted(raw_files.items()):
        manifest.path_parts("sources/"+rel)
        parent=stage.safe_mkdir(root,rel.rpartition("/")[0]);review.write_new(parent/rel.rpartition("/")[2],raw)
    files={n:material(b) for n,b in raw_files.items()};exact_small_tree(root,files);return files

PRODUCER_DRIVER="sources/producer/windows/direct_media_retained_driver.py"
PRODUCER_MARKER="tools/producer-driver.json"

def producer_tool_marker(revision,tree,driver):
    need(manifest.COMMIT.fullmatch(revision) and manifest.COMMIT.fullmatch(tree) and
         type(driver) is dict and set(driver)=={"bytes","sha256"} and type(driver["bytes"]) is int and
         0<driver["bytes"]<=512*1024 and re.fullmatch("[0-9a-f]{64}",driver["sha256"]),"producer tool marker identity")
    return canonical({"schema":"direct-retained-producer-tool-marker-v1","revision":revision,"tree":tree,
                      "driver_path":PRODUCER_DRIVER,"driver":driver})

def producer_manifest_rows(m,proof,ident,marker):
    manifest.validate_manifest(m)
    need(m["recipe_revision"]==ident["revision"] and m["counts"]["symlinks"]==0 and
         type(proof["tracked_count"]) is int and 0<proof["tracked_count"]<=PRODUCER_FILES and
         type(proof["tracked_bytes"]) is int and 0<proof["tracked_bytes"]<=PRODUCER_CAP,"producer snapshot cap")
    selected=[x for x in m["entries"] if x["kind"]=="file" and x["path"].startswith("sources/producer/")]
    need(len(selected)==proof["tracked_count"] and sum(x["bytes"] for x in selected)==proof["tracked_bytes"],"producer snapshot counts")
    files={x["path"]:x for x in m["entries"] if x["kind"]=="file"}
    expected={x["path"] for x in selected}|{"recipes/commit-body","recipes/shallow",PRODUCER_MARKER}
    need(set(files)==expected and PRODUCER_DRIVER in files,"producer snapshot extra or missing data")
    dirs={"/".join(n.split("/")[:i]) for n in expected for i in range(1,len(n.split("/")))}
    need({x["path"] for x in m["entries"] if x["kind"]=="directory"}==dirs,"producer snapshot directory set")
    driver={k:files[PRODUCER_DRIVER][k] for k in ("bytes","sha256")}
    marked={k:files[PRODUCER_MARKER][k] for k in ("bytes","sha256")}
    need(marker==producer_tool_marker(ident["revision"],proof["tree"],driver) and material(marker)==marked
         and marked==proof["tool_marker"],"producer tool marker mismatch")
    return selected

def producer_stage(cwd,dest,ident,runner):
    """Exact tracked snapshot; no checkout .git/config or extra files bound."""
    head=ident["revision"];handoff._checkout(runner,cwd,ident)
    tree=runner.run(stage.GIT+["rev-parse","HEAD^{tree}"],cwd).strip().decode()
    rows=stage.parse_tree(runner.run(stage.GIT+["ls-tree","-r","-z",head],cwd),"sources/producer")
    need(0<len(rows)<=PRODUCER_FILES and all(m in ("100644","100755") for _,m,_ in rows) and stage.tree_hash(rows)==tree,"exact producer tree")
    dest.mkdir()
    for role in manifest.ROLES:(dest/role).mkdir()
    src=dest/"sources/producer";src.mkdir();total=0
    for rel,mode,oid in rows:
        runner.check();b=read(cwd/rel,2*MIB);total+=len(b)
        need(total<=PRODUCER_CAP and hashlib.sha1(index.raw_object("blob",b)).hexdigest()==oid,"producer tracked blob differs")
        parent=stage.safe_mkdir(src,rel.rpartition("/")[0]);p=parent/rel.rpartition("/")[2]
        review.write_new(p,b);p.chmod(0o755 if mode=="100755" else 0o644)
    body=runner.run(stage.GIT+["cat-file","commit",head],cwd,cap=index.COMMIT_CAP)
    info=index.commit_object(body,head,tree);shallow=read(cwd/".git/shallow",41)
    index.shallow_identity(shallow,head,info["parents"],runner.run(stage.GIT+["rev-parse","--is-shallow-repository"],cwd).strip()==b"true")
    review.write_new(dest/"recipes/commit-body",body);review.write_new(dest/"recipes/shallow",shallow)
    marker=producer_tool_marker(head,tree,material(read(dest/PRODUCER_DRIVER,512*1024)))
    review.write_new(dest/PRODUCER_MARKER,marker)
    raw=manifest.capture(str(dest),head,deadline=runner.deadline);handoff._checkout(runner,cwd,ident)
    proof={"tree":tree,"manifest_sha256":sha(raw),"tracked_count":len(rows),"tracked_bytes":total,"tool_marker":material(marker)}
    producer_manifest_rows(strict(raw,manifest.MAX_MANIFEST),proof,ident,marker)
    return proof

def reconstruct_producer(root,proof,ident,work,runner):
    raw=manifest.capture(str(root),ident["revision"],deadline=runner.deadline)
    need(sha(raw)==proof["manifest_sha256"],"producer snapshot digest");m=strict(raw,manifest.MAX_MANIFEST)
    selected=producer_manifest_rows(m,proof,ident,read(root/PRODUCER_MARKER,4096))
    need(not work.exists(),"producer destination exists");work.mkdir()
    runner.run(index.LOCAL_GIT+["init","--template=","--object-format=sha1","."],work)
    runner.run(index.LOCAL_GIT+["config","--local","core.filemode","true"],work)
    objects=work/".git/objects";rows=[]
    for row in selected:
        runner.check();rel=row["path"].removeprefix("sources/producer/");manifest.path_parts("sources/"+rel)
        need(row["mode"] in (0o644,0o755),"producer tracked mode")
        parent=stage.safe_mkdir(work,rel.rpartition("/")[0])
        b=handoff._copy_file(root/row["path"],parent/rel.rpartition("/")[2],row["bytes"],row["sha256"],row["mode"])
        oid=index.object_writer(objects,"blob",b);rows.append((rel,"100755" if row["mode"]==0o755 else "100644",oid))
    tree=proof["tree"];head=ident["revision"]
    need(stage.tree_hash(rows)==tree and index.write_trees(objects,rows)==tree,"producer reconstructed tree")
    body=read(root/"recipes/commit-body",index.COMMIT_CAP);shallow=read(root/"recipes/shallow",41)
    info=index.commit_object(body,head,tree);index.shallow_identity(shallow,head,info["parents"],True)
    index.object_writer(objects,"commit",body,head);review.write_new(work/".git/shallow",shallow)
    runner.run(index.LOCAL_GIT+["update-ref","--no-deref","HEAD",head],work);runner.run(index.LOCAL_GIT+["read-tree",head],work)
    need(read(work/".git/HEAD",41)==head.encode()+b"\n" and runner.run(index.LOCAL_GIT+["rev-parse","--is-shallow-repository"],work).strip()==b"true","producer detached shallow")
    runner.run(index.LOCAL_GIT+["fsck","--strict","--no-reflogs","HEAD"],work)
    ix=runner.run(index.LOCAL_GIT+["ls-files","--stage","-z"],work)
    need(handoff.parse_index(ix)=={n:(m,h) for n,m,h in rows},"producer index mismatch")
    runner.run(index.LOCAL_GIT+["diff","--quiet","--no-ext-diff","--no-textconv","--"],work)
    runner.run(index.LOCAL_GIT+["diff","--cached","--quiet","--no-ext-diff","--no-textconv","--"],work)
    return {"tree":tree,"head":head,"tracked_count":len(rows),"index_sha256":sha(ix),"authentic_index_reconstructed":True}

def exact_boundary(rows,cid,user,paths,digest,cargo):
    need(type(rows) is list and len(rows)==1,"container inspect cardinality")
    row=rows[0];h=row["HostConfig"];c=row["Config"]
    need(re.fullmatch("[1-9][0-9]*:[1-9][0-9]*",user) and row["Id"]==cid and row["Image"]==host.CONFIG and c["User"]==user and c["Entrypoint"]==["/usr/bin/python3"] and c["Cmd"]==["-B","/runner/windows/direct_media_retained_driver.py","guest",digest,"cargo" if cargo else "no-cargo"],"container command identity")
    need(row["State"]["Status"]=="created" and row["State"]["Running"] is False,"container not fresh")
    need(h["NetworkMode"]=="none" and h["ReadonlyRootfs"] is True and h["Privileged"] is False and h["CapDrop"]==["ALL"] and h.get("CapAdd") in (None,[]) and h["SecurityOpt"] in (["no-new-privileges"],["no-new-privileges:true"]) and h["LogConfig"]["Type"]=="none","container isolation")
    for k,v in (("Memory",MEMORY),("MemorySwap",MEMORY),("NanoCpus",2_000_000_000),("PidsLimit",128),("ShmSize",SHM)):
        need(type(h[k]) is int and h[k]==v,"container resource cap")
    need(h["Tmpfs"]==TMPFS and h.get("Devices") in (None,[]) and h.get("DeviceRequests") in (None,[]) and h.get("PortBindings") in (None,{}) and h.get("PublishAllPorts") is False and h.get("PidMode") in ("","private") and h.get("IpcMode")=="private","container namespace or device")
    need(not any(k.split("=",1)[0] in ("GH_TOKEN","GITHUB_TOKEN","ACTIONS_RUNTIME_TOKEN","ACTIONS_ID_TOKEN_REQUEST_TOKEN") for k in c.get("Env",[])),"guest credential environment")
    expected={k:str(v.resolve(strict=True)) for k,v in paths.items()};seen=set();binds={}
    for m in row["Mounts"]:
        t=m["Destination"];need(t not in seen,"duplicate mount target");seen.add(t)
        if m["Type"]=="bind":
            need(t in expected and m["Source"]==expected[t] and m["RW"] is False and m["Propagation"]=="rprivate","exact readonly bind");binds[t]=m["Source"]
        else:need(m["Type"]=="tmpfs" and t in TMPFS and m["RW"] is True,"unexpected mount")
    need(binds==expected and tuple(paths)==TARGETS,"missing exact bind")
    return {"schema":"direct-retained-container-boundary-v1","container_id":cid,"image_config":host.CONFIG,"nonroot_user":user,"memory_bytes":MEMORY,"memory_swap_bytes":MEMORY,"nano_cpus":2_000_000_000,"pids_limit":128,"shm_bytes":SHM,"network_mode":"none","readonly_root":True,"writable_host_bind_count":0,"readonly_bind_targets":list(TARGETS),"tmpfs":TMPFS,"input_sha256":digest,"cargo_metadata_requested":cargo}

def guest_mounts(raw,keys):
    need(type(raw) is str and 0<len(raw)<=4*MIB,"guest mount table bound")
    found={};targets=set(TARGETS)|set(MOUNT_CAPS)|{"/","/dev/shm"}
    for line in raw.splitlines():
        x=line.split();need(len(x)>=10 and "-" in x,"mount record")
        p=x[4];sep=x.index("-")
        if p not in targets:
            need(not any(p.startswith(t+"/") for t in (*TARGETS,*MOUNT_CAPS)),"nested guest material mount");continue
        need(p not in found and x[0].isdigit() and int(x[0])>0,"mount identity")
        opts=set(x[5].split(","))
        if p in TARGETS or p=="/":need("ro" in opts and "rw" not in opts,"readonly guest mount")
        else:need("rw" in opts and x[sep+1]=="tmpfs","private tmpfs mount")
        if p in keys:
            k=keys[p];need(x[2]==f'{os.major(k["dev"])}:{os.minor(k["dev"])}',"guest mount physical device")
        found[p]={"mount_id":int(x[0]),"device":x[2],"filesystem":x[sep+1]}
    need(set(found)==targets and len({x["mount_id"] for x in found.values()})==len(found),"exact guest mount set")
    return found

class GuestRunner(process.GuestRunner):
    """Reuse PID1 owned group drain; cheap per-file live kernel checks.
    Full logical scan at final quiet boundary only; no continuous logical claim.
    """
    def live_check(self):
        need(time.monotonic()<self.deadline,"guest deadline");self.verify_scratch_roots()
        need(process.mount_snapshot(self.scratch_roots)==self.mounts,"guest scratch mount identity")
        used=sum(process.allocated_bytes(os.statvfs(p),cap) for p,cap in MOUNT_CAPS.items())
        need(used<=sum(MOUNT_CAPS.values()),"guest kernel allocation cap")
        self.verify_scratch_roots();need(process.mount_snapshot(self.scratch_roots)==self.mounts,"guest scratch mount identity")
        self.live_samples+=1;self.peak_allocated_bytes=max(self.peak_allocated_bytes,used)
    def check(self):self.live_check()
    def final_monitor(self):
        need(not process.other_live_guest_processes(),"guest residual process");self.check()
        logical=sum(process.strict_scratch_size(Path(p),self.deadline) for p in MOUNT_CAPS)
        need(logical<=sum(MOUNT_CAPS.values()) and self.drained_commands>0 and self.quiescent_samples==2*self.drained_commands,"guest final logical cap")
        self.check()
        return {"schema":"direct-retained-scratch-monitor-v1","mount_caps":MOUNT_CAPS,"aggregate_allocated_cap":sum(MOUNT_CAPS.values()),"peak_observed_allocated_bytes":self.peak_allocated_bytes,"live_samples":self.live_samples,"drained_commands":self.drained_commands,"quiescent_command_checks":self.quiescent_samples,"final_logical_bytes":logical,"continuous_logical_byte_bound_verified":False}

def cargo_metadata(runner,requested,lock, *, whole_tool=None):
    if not requested:return {"status":"NOT_RUN","metadata_verified":False}
    cwd=Path("/work/producer/work/mpv/subrandr");cargo_home=Path("/work/cargo-home")
    need(read(cwd/"Cargo.lock",62600)==lock,"Cargo lock before metadata")
    # Fixed tool in the immutable image. No network, bootstrap or toolchain install.
    tool=Path("/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo")
    if whole_tool is not None:
        # The fresh image selects its already present toolchain explicitly.
        # Do not let this option reinterpret the older proof's fixed path.
        need(isinstance(whole_tool,Path) and whole_tool.name=="cargo" and whole_tool.is_relative_to(Path("/opt/rustup/toolchains")),"whole concrete Cargo identity")
        tool=whole_tool
    rustc=tool.with_name("rustc")
    # Invoke concrete toolchain executables, not rustup shims (which could
    # attempt toolchain installation). Missing fixed binaries refuse safely.
    for executable in (tool,rustc):
        need(executable.is_file() and executable.resolve(strict=True)==executable and os.access(executable,os.X_OK),"fixed image Cargo/rustc unavailable")
    before=stage.sha_file(tool);rust_before=stage.sha_file(rustc)
    runner.env.update(CARGO_HOME=str(cargo_home),CARGO_NET_OFFLINE="true",RUSTC=str(rustc),
                      PATH=str(tool.parent)+":/usr/bin:/bin:/usr/local/bin")
    version=runner.run([str(tool),"--version"],cwd,cap=4096).decode().strip()
    need(re.fullmatch(r"cargo [0-9]+\.[0-9]+\.[0-9]+[^\r\n]{0,120}",version),"Cargo version")
    raw=runner.run([str(tool),"metadata","--locked","--offline","--format-version","1","--manifest-path",str(cwd/"Cargo.toml")],cwd,cap=32*MIB)
    need(read(cwd/"Cargo.lock",62600)==lock and stage.sha_file(tool)==before and stage.sha_file(rustc)==rust_before,"Cargo identity/lock changed")
    j=json.loads(raw,object_pairs_hook=manifest.distinct_pairs,parse_constant=manifest.bad_constant)
    need(type(j) is dict and type(j["packages"]) is list and 0<len(j["packages"])<=512,"Cargo metadata package count")
    crates=next(p["crates"] for p in profile.material_plan(lock)["partitions"] if p["name"]==profile.VENDOR_PARTITION)
    want={(p["name"],p["version"]) for p in crates};seen=set();local=set()
    for p in j["packages"]:
        k=(p["name"],p["version"]);src=p["source"];loc=Path(p["manifest_path"])
        need(k not in seen and k not in local,"Cargo duplicate package")
        if src is None:
            need(loc.is_relative_to(cwd) and loc.resolve(strict=True)==loc and loc.name=="Cargo.toml","Cargo local workspace path");local.add(k)
        else:
            need(src==profile.REGISTRY and k in want and loc==Path("/work/cargo-vendor")/(k[0]+"-"+k[1])/"Cargo.toml" and loc.resolve(strict=True)==loc,"Cargo registry package identity");seen.add(k)
    need(bool(seen) and bool(local),"Cargo empty metadata")
    return {"status":"PASS","metadata_verified":True,"cargo_sha256":before,"rustc_sha256":rust_before,"cargo_version":version,"metadata":material(raw),"registry_packages":len(seen),"local_packages":len(local),"lock_unchanged":True,"all_lock_registry_packages_in_metadata":seen==want}

def guest_main(digest,cargo):
    phase("guest_inputs")
    need(os.name=="posix" and os.getuid()>0 and os.getgid()>0 and os.getpid()==1 and re.fullmatch("[0-9a-f]{64}",digest),"guest identity")
    need(sorted(p.name for p in Path("/sys/class/net").iterdir())==["lo"],"guest network namespace")
    need(not any(k in os.environ for k in ("GH_TOKEN","GITHUB_TOKEN","ACTIONS_RUNTIME_TOKEN","ACTIONS_ID_TOKEN_REQUEST_TOKEN")),"guest credentials")
    ev=Path("/evidence");raw=read(ev/"input.json",EVIDENCE_CAP);need(sha(raw)==digest,"guest input digest")
    doc=strict(raw,EVIDENCE_CAP);need(set(doc)=={"schema","identity","plan_sha256","partitions","root_keys","producer","runner","adapter","cargo_metadata_requested"} and doc["schema"]=="direct-retained-guest-input-v1" and doc["cargo_metadata_requested"] is cargo,"guest input shape")
    paths={t:Path(t) for t in TARGETS};deadline=time.monotonic()+840
    with held_roots(paths,deadline) as (keys,verify):
        need(canonical(keys)==canonical(doc["root_keys"]),"guest physical bind root identity")
        def mount_witness():
            with Path("/proc/self/mountinfo").open("r",encoding="utf8") as f:raw_mount=f.read(4*MIB+1)
            return guest_mounts(raw_mount,keys)
        mounts=mount_witness();process.allocated_bytes(os.statvfs("/dev/shm"),SHM)
        need(not any(Path("/opt/ffbuild").iterdir()),"opaque prefix must be masked")
        exact_small_tree(Path("/runner"),doc["runner"]);exact_small_tree(Path("/stage/adapter"),doc["adapter"])
        need(set(p.name for p in ev.iterdir())=={"input.json"},"guest evidence set")
        scratch=Path("/work/scratch");scratch.mkdir();r=GuestRunner(scratch,Path("/out"));r.deadline=min(r.deadline,deadline)
        material_obj=handoff.Retained(doc["identity"],tuple(Path("/stage/direct")/n for n in profile.PARTITIONS),tuple(doc["partitions"]),doc["plan_sha256"])
        _,lock=handoff.verify_retained(material_obj,doc["identity"])
        phase("guest_producer");p=reconstruct_producer(Path("/stage/producer"),doc["producer"],doc["identity"],Path("/work/producer"),r)
        phase("guest_materialization");observed=handoff.assemble_guest_material(material_obj,doc["identity"],doc["producer"]["tree"],r)
        phase("guest_cargo_metadata");metadata=cargo_metadata(r,cargo,lock)
        phase("guest_recheck");handoff.verify_retained(material_obj,doc["identity"])
        verify();need(mount_witness()==mounts and not any(Path("/opt/ffbuild").iterdir()),"guest bindings changed")
        need(read(ev/"input.json",EVIDENCE_CAP)==raw,"guest evidence changed")
        exact_small_tree(Path("/runner"),doc["runner"]);exact_small_tree(Path("/stage/adapter"),doc["adapter"])
        monitor=r.final_monitor()
        receipt={"schema":"direct-retained-guest-receipt-v1","input_sha256":digest,"mounts_sha256":sha(canonical(mounts)),"physical_bind_roots_verified":True,"producer":p,"materialization":observed,"cargo_metadata":metadata,"scratch_monitor":monitor,**{k:False for k in NEGATIVE}}
        out=canonical(receipt);need(len(out)<=RECEIPT_CAP,"guest metadata cap");sys.stdout.buffer.write(out);sys.stdout.buffer.flush()

def validate_guest(raw,doc,digest):
    r=strict(raw,RECEIPT_CAP)
    need(set(r)=={"schema","input_sha256","mounts_sha256","physical_bind_roots_verified","producer","materialization","cargo_metadata","scratch_monitor",*NEGATIVE} and r["schema"]=="direct-retained-guest-receipt-v1" and r["input_sha256"]==digest and r["physical_bind_roots_verified"] is True and all(r[k] is False for k in NEGATIVE),"guest receipt shape/scope")
    need(re.fullmatch("[0-9a-f]{64}",r["mounts_sha256"]),"guest mount witness digest")
    p=r["producer"];need(set(p)=={"tree","head","tracked_count","index_sha256","authentic_index_reconstructed"} and p["tree"]==doc["producer"]["tree"] and p["head"]==doc["identity"]["revision"] and type(p["tracked_count"]) is int and p["tracked_count"]==doc["producer"]["tracked_count"] and p["authentic_index_reconstructed"] is True and re.fullmatch("[0-9a-f]{64}",p["index_sha256"]),"producer guest receipt")
    m=r["materialization"]
    need(set(m)=={"schema","plan_sha256","producer_tree","git","wraps","vendor","adapter_receipt_sha256","actual_guest_material_observed","actual_guest_binding_verified","prefix_ready_verified","cargo_vendor_validated","build_executed","source_complete","release_authorized"} and m["schema"]=="direct-media-guest-material-observation-v2" and m["plan_sha256"]==doc["plan_sha256"] and m["producer_tree"]==p["tree"] and m["actual_guest_material_observed"] is True and all(m[k] is False for k in ("actual_guest_binding_verified","prefix_ready_verified","cargo_vendor_validated","build_executed","source_complete","release_authorized")),"guest material scope")
    need(type(m["git"]) is list and len(m["git"])==len(profile.GIT),"guest git count")
    for row,pin in zip(m["git"],profile.GIT,strict=True):
        need(set(row)=={"role","commit","tree","index_sha256","authentic_index_reconstructed"} and row["role"]==pin.role and row["commit"]==pin.commit and row["tree"]==pin.tree and row["authentic_index_reconstructed"] is True and re.fullmatch("[0-9a-f]{64}",row["index_sha256"]),"guest direct Git identity")
    need(tuple(p["partition"] for p in doc["partitions"])==profile.PARTITIONS,"guest partition order")
    parts={p["partition"]:p for p in doc["partitions"]};v=parts[profile.VENDOR_PARTITION]
    handoff.validate_vendor_receipt(v)
    need(canonical(m["wraps"])==canonical({"assets_sha256":sha(canonical(parts[profile.ARCHIVE_PARTITION]["assets"])),"cppwinrt_extracted":True,"mujs_cache_verified":True}),"guest wraps receipt")
    vendor=m["vendor"]
    need(set(vendor)=={"crate_count","vendor_checksum_manifests_sha256","archive_inventory_sha256","vendor_inventory_policy","vendor_chunks","vendor_extracted","cargo_validated"} and type(vendor["crate_count"]) is int and vendor["crate_count"]==255 and vendor["archive_inventory_sha256"]==v["crate_inventory_sha256"] and vendor["vendor_inventory_policy"]==review.VENDOR_POLICY and canonical(vendor["vendor_chunks"])==canonical(v["chunks"]) and vendor["vendor_extracted"] is True and vendor["cargo_validated"] is False and re.fullmatch("[0-9a-f]{64}",vendor["vendor_checksum_manifests_sha256"]),"guest vendor receipt")
    need(m["adapter_receipt_sha256"]==doc["adapter"]["adapter-receipt.json"]["sha256"],"guest adapter receipt")
    c=r["cargo_metadata"]
    if doc["cargo_metadata_requested"]:
        need(set(c)=={"status","metadata_verified","cargo_sha256","rustc_sha256","cargo_version","metadata","registry_packages","local_packages","lock_unchanged","all_lock_registry_packages_in_metadata"} and c["status"]=="PASS" and c["metadata_verified"] is True and c["lock_unchanged"] is True and re.fullmatch("[0-9a-f]{64}",c["cargo_sha256"]) and re.fullmatch("[0-9a-f]{64}",c["rustc_sha256"]) and re.fullmatch(r"cargo [0-9]+\.[0-9]+\.[0-9]+[^\r\n]{0,120}",c["cargo_version"]) and type(c["registry_packages"]) is int and 0<c["registry_packages"]<=255 and type(c["local_packages"]) is int and 0<c["local_packages"]<=512 and type(c["all_lock_registry_packages_in_metadata"]) is bool and c["all_lock_registry_packages_in_metadata"]==(c["registry_packages"]==255) and set(c["metadata"])=={"bytes","sha256"} and type(c["metadata"]["bytes"]) is int and 0<c["metadata"]["bytes"]<=32*MIB and re.fullmatch("[0-9a-f]{64}",c["metadata"]["sha256"]),"guest Cargo metadata receipt")
    else:need(c=={"status":"NOT_RUN","metadata_verified":False},"unrequested Cargo metadata")
    mon=r["scratch_monitor"];keys={"schema","mount_caps","aggregate_allocated_cap","peak_observed_allocated_bytes","live_samples","drained_commands","quiescent_command_checks","final_logical_bytes","continuous_logical_byte_bound_verified"}
    need(set(mon)==keys and mon["schema"]=="direct-retained-scratch-monitor-v1" and canonical(mon["mount_caps"])==canonical(MOUNT_CAPS) and type(mon["aggregate_allocated_cap"]) is int and mon["aggregate_allocated_cap"]==sum(MOUNT_CAPS.values()) and mon["continuous_logical_byte_bound_verified"] is False and all(type(mon[k]) is int for k in ("peak_observed_allocated_bytes","live_samples","drained_commands","quiescent_command_checks","final_logical_bytes")) and 0<mon["drained_commands"]<=mon["live_samples"] and mon["quiescent_command_checks"]==2*mon["drained_commands"] and 0<=mon["final_logical_bytes"]<=sum(MOUNT_CAPS.values()) and 0<=mon["peak_observed_allocated_bytes"]<=sum(MOUNT_CAPS.values()),"guest scratch monitor")
    return r

PHASES=("identity","acquisition","producer","adapter","container","guest","source_recheck","publish","guest_inputs","guest_producer","guest_materialization","guest_cargo_metadata","guest_recheck")
phase_now="identity"
def phase(name):
    global phase_now
    need(name in PHASES,"fixed proof phase");phase_now=name
    print("RF_DIRECT_RETAINED_PHASE "+name,file=sys.stderr,flush=True)

def hosted_main():
    ident,cargo=identity(os.environ);cwd=Path(os.environ["GITHUB_WORKSPACE"]);temp=Path(os.environ["RUNNER_TEMP"])
    need(os.name=="posix" and cwd==Path.cwd() and shutil.disk_usage(temp).free>=16*1024**3,"hosted retained disk floor")
    phase("acquisition")
    with handoff.acquire_and_retain(cwd,temp,ident) as retained:
        with tempfile.TemporaryDirectory(prefix="rillframe-retained-proof-",dir=temp) as d:
            work=Path(d);scratch=work/"scratch";output=work/"output";scratch.mkdir();output.mkdir();sr=stage.Runner(scratch,output)
            phase("producer");prod=work/"producer";producer=producer_stage(cwd,prod,ident,sr)
            phase("adapter");derived=work/"adapter";out,_=handoff.derive_adapter_from_retained(retained,ident);adapter_files=put_tree(derived,out)
            runner=work/"runner";runner_files=put_tree(runner,{"windows/"+n:read(prod/"sources/producer/windows"/n,512*1024) for n in RUNNER_FILES})
            evidence=work/"evidence";evidence.mkdir();empty=work/"empty-prefix";empty.mkdir()
            paths={**{"/stage/direct/"+n:p for n,p in zip(profile.PARTITIONS,retained.roots,strict=True)},"/stage/adapter":derived,"/stage/producer":prod,"/runner":runner,"/evidence":evidence,"/opt/ffbuild":empty}
            with held_roots(paths,time.monotonic()+1500) as (keys,verify):
                doc={"schema":"direct-retained-guest-input-v1","identity":ident,"plan_sha256":retained.plan_sha256,"partitions":list(retained.partitions),"root_keys":keys,"producer":producer,"runner":runner_files,"adapter":adapter_files,"cargo_metadata_requested":cargo}
                raw=canonical(doc);need(len(raw)<=EVIDENCE_CAP,"bounded guest input");digest=sha(raw);review.write_new(evidence/"input.json",raw)
                phase("container");docker=host.Docker(work);docker.deadline=time.monotonic()+1350
                oci=docker.run(["manifest","inspect",host.IMAGE],60);host.check_oci(oci)
                docker.run(["pull","--platform","linux/amd64",host.IMAGE],300)
                need(docker.run(["image","inspect","--format","{{.Id}}",host.IMAGE],30).decode().strip()==host.CONFIG and docker.run(["image","inspect","--format","{{.Architecture}}/{{.Os}}",host.IMAGE],30).decode().strip()=="amd64/linux","image identity")
                sz=docker.run(["image","inspect","--format","{{.Size}}",host.IMAGE],30).decode().strip()
                need(sz.isdigit() and 0<int(sz)<=host.IMAGE_CAP and shutil.disk_usage(temp).free>=4*1024**3,"image/disk bound")
                user=f"{os.getuid()}:{os.getgid()}";need(os.getuid()>0 and os.getgid()>0,"nonroot user")
                args=["create","--pull","never","--platform","linux/amd64","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--log-driver","none","--ipc","private","--user",user,"--memory","4g","--memory-swap","4g","--cpus","2","--pids-limit","128","--shm-size","16m"]
                for n,opts in TMPFS.items():args+=["--tmpfs",n+":"+opts]
                for n,p in paths.items():args+=["--mount",host.bind(p,n)]
                args+=["--entrypoint","/usr/bin/python3",host.IMAGE,"-B","/runner/windows/direct_media_retained_driver.py","guest",digest,"cargo" if cargo else "no-cargo"]
                cid=docker.run(args,30).decode().strip();need(re.fullmatch("[0-9a-f]{64}",cid),"owned container ID")
                try:
                    boundary=exact_boundary(host.strict_json(docker.run(["inspect",cid],30)),cid,user,paths,digest,cargo);verify()
                    phase("guest")
                    try:observed=docker.run(["start","-a",cid],900,RECEIPT_CAP)
                    except Exception:
                        # No raw guest stderr/log. Only exact fixed phase names.
                        try:
                            log=read(work/"command.err",RECEIPT_CAP)
                            matches=[l.removeprefix(b"RF_DIRECT_RETAINED_PHASE ").decode("ascii") for l in log.splitlines() if l.startswith(b"RF_DIRECT_RETAINED_PHASE ")]
                            if matches and all(x in PHASES for x in matches):phase(matches[-1])
                        except Exception:pass
                        raise
                    need(docker.run(["inspect","--format","{{.State.ExitCode}}",cid],30).decode().strip()=="0","guest exit status")
                finally:docker.cleanup(cid)
                phase("source_recheck");verify();need(read(evidence/"input.json",EVIDENCE_CAP)==raw and not any(empty.iterdir()),"host guest input changed")
                exact_small_tree(runner,runner_files);exact_small_tree(derived,adapter_files)
                need(sha(manifest.capture(str(prod),ident["revision"]))==producer["manifest_sha256"],"producer snapshot changed")
                handoff.verify_retained(retained,ident);guest=validate_guest(observed,doc,digest)
                receipt={"schema":"direct-retained-materialization-proof-v1",**ident,"input_sha256":digest,"source_plan_sha256":retained.plan_sha256,"retained_partitions":list(retained.partitions),"producer_snapshot":producer,"runner_materials_sha256":sha(canonical(runner_files)),"adapter_materials_sha256":sha(canonical(adapter_files)),"readonly_input_unchanged":True,"image_manifest":host.IMAGE.split("@",1)[1],"image_config":host.CONFIG,"host_boundary":boundary,"guest_receipt":guest,"guest_receipt_sha256":sha(observed),"actual_guest_materialization_verified":True,"actual_guest_binding_verified":True,"cargo_metadata_verified":guest["cargo_metadata"]["metadata_verified"],**{k:False for k in NEGATIVE}}
                final=canonical(receipt);need(len(final)<=RECEIPT_CAP,"final sanitized receipt bound")
        # Complete the retained context's post-yield verification before publication.
    phase("publish");out=temp/"rillframe-direct-retained-proof";out.mkdir(exist_ok=False);review.write_new(out/"direct-retained-materialization-proof.json",final)

if __name__=="__main__":
    try:
        if len(sys.argv)==4 and sys.argv[1]=="guest" and sys.argv[3] in ("cargo","no-cargo"):
            guest_main(sys.argv[2],sys.argv[3]=="cargo")
        else:need(len(sys.argv)==1,"fixed hosted invocation");hosted_main()
    except Exception:
        print("RF_DIRECT_RETAINED_REFUSED "+phase_now,file=sys.stderr,flush=True)
        raise SystemExit("direct_retained_materialization_refused")
