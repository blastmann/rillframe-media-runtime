"""Whole-graph direct offline runtime; opt-in local review, no raw upload.

The existing prefix producer invokes this only in the explicit reviewed offline
mode or from a Python caller. Direct acquisition still uses the network in that SAME hosted
job; compilation happens in an owned fresh-image layer with network none and
only readonly source mounts. The default quarantine copies seven fixed files;
the reviewed local hook stages the complete observed local bytes.
"""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
import tomllib

import direct_media_retained_driver as driver
import direct_media_retained_handoff as handoff
import direct_media_material_review as review
import direct_media_profile as profile
import fresh_ffbuild_source_stage as stage
import fresh_ffbuild_component_host as host
import fresh_whole_prefix as whole
import staged_source_manifest as manifest

need=whole.need
WORK=Path("/work/producer")
TARGETS=tuple("/stage/direct/"+p for p in profile.PARTITIONS)+("/stage/adapter","/stage/producer","/stage/evidence")
ENTRY="/stage/producer/sources/producer/windows/whole_direct_runtime.py"
ROOT_ENV=("GITHUB_ACTIONS","RUNNER_OS","RUNNER_ENVIRONMENT","GITHUB_REPOSITORY","GITHUB_REF","GITHUB_EVENT_NAME","GITHUB_RUN_ID",
          "GITHUB_RUN_ATTEMPT","GITHUB_SHA","RILLFRAME_CANDIDATE_VERSION","GITHUB_WORKFLOW_REF","RILLFRAME_FRESH_WHOLE_PREFIX")
CREDENTIALS={"GH_TOKEN","GITHUB_TOKEN","ACTIONS_RUNTIME_TOKEN","ACTIONS_ID_TOKEN_REQUEST_TOKEN","ACTIONS_ID_TOKEN_REQUEST_URL"}
FILES={"prefix-before.json":whole.MAX_META,"prefix-after.json":whole.MAX_META,
       "out/build/fresh-candidate.json":whole.MAX_META,"out/build/link-material-preservation.json":whole.MAX_META,
       "out/runtime/libmpv-2.dll":2*whole.GIB,"out/SHA256SUMS":whole.MAX_META,
       "review-evidence/producer-link-intake.json":whole.MAX_META}


def env_map(values):
    result={}
    for row in values:
        key,sep,val=row.partition("=")
        need(bool(sep) and key not in result and key not in CREDENTIALS,"unexpected image/runtime environment")
        result[key]=val
    return result


def direct_env(env,image):
    handoff.expected_identity(env,whole=True)
    need(whole.IMAGE.fullmatch(image),"fresh direct image identity")
    return {**{k:env[k] for k in ROOT_ENV},"RILLFRAME_FRESH_PREFIX_IMAGE_ID":image,
            "HOME":"/work/home","CARGO_HOME":"/work/cargo-home","CARGO_NET_OFFLINE":"true",
            "RUSTUP_HOME":"/opt/rustup","WINEPREFIX":"/tmp/wine",
            "CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER":"x86_64-w64-mingw32-gcc",
            "CARGO_TARGET_X86_64_PC_WINDOWS_GNU_AR":"x86_64-w64-mingw32-gcc-ar","GIT_CONFIG_NOSYSTEM":"1",
            "GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0","PYTHONDONTWRITEBYTECODE":"1"}


@contextmanager
def held_inputs(paths, deadline):
    need(tuple(paths)==TARGETS,"fixed whole direct readonly roots")
    with ExitStack() as stack:
        entries={};keys={}
        for target,root in paths.items():
            fd,recheck=stack.enter_context(manifest.absolute_directory(manifest.absolute_parts(str(root)),deadline))
            keys[target]=driver.root_key(os.fstat(fd));entries[target]=(fd,recheck)
        need(len({(v["dev"],v["ino"]) for v in keys.values()})==len(keys),"direct physical root alias")
        def verify():
            need(time.monotonic()<deadline,"direct bound deadline")
            for target,(fd,recheck) in entries.items():
                recheck();need(driver.root_key(os.fstat(fd))==keys[target]==driver.root_key(paths[target].lstat()),"direct readonly root changed")
        verify();yield keys,verify;verify()


def inspect_boundary(info,cid,image,paths,env,digest,image_env):
    need(info["Id"]==cid and info["Image"]==image and info["State"]["Status"]=="created" and not info["State"]["Running"],"fresh direct container identity")
    cfg=info["Config"];h=info["HostConfig"]
    need(cfg["Entrypoint"]==["/usr/bin/python3"] and cfg["Cmd"]==["-B",ENTRY,"guest",digest]
         and cfg["WorkingDir"]=="/" and cfg["User"]=="0:0" and env_map(cfg["Env"])=={**image_env,**env},"direct command/env identity")
    need(h["NetworkMode"]=="none" and not h["Privileged"] and not h["ReadonlyRootfs"] and h["CapDrop"]==["ALL"]
         and h.get("CapAdd") in (None,[]) and h["SecurityOpt"] in (["no-new-privileges"],["no-new-privileges:true"])
         and h["LogConfig"]["Type"]=="none" and h.get("Devices") in (None,[]) and h.get("DeviceRequests") in (None,[])
         and h.get("PidMode") in ("","private") and h.get("IpcMode")=="private" and h.get("PortBindings") in (None,{})
         and h.get("PublishAllPorts") is False and h["PidsLimit"]==1024,"direct private runtime boundary")
    actual={}
    for m in info["Mounts"]:
        target=m["Destination"]
        need(target in paths and target not in actual and m["Type"]=="bind" and not m["RW"] and m["Propagation"]=="rprivate","direct writable/extra bind")
        actual[target]=m["Source"]
    need(actual=={k:str(v.resolve(strict=True)) for k,v in paths.items()},"direct readonly input mount set")


def guest_mounts(keys):
    raw=Path("/proc/self/mountinfo").read_bytes();need(0<len(raw)<=4*1024**2,"direct guest mount table bound")
    found={}
    for line in raw.decode("utf-8").splitlines():
        x=line.split();target=x[4];opts=set(x[5].split(","))
        if target in keys:
            need(target not in found and "ro" in opts and "rw" not in opts and x[2]==f'{os.major(keys[target]["dev"])}:{os.minor(keys[target]["dev"])}',"direct guest readonly identity")
            found[target]=x[0]
        else:need(not any(target.startswith(p+"/") for p in keys),"direct nested input mount")
        need(target not in ("/work","/opt/ffbuild"),"direct work/prefix unexpectedly mounted")
    need(set(found)==set(keys) and len(set(found.values()))==len(found),"direct guest mount coverage")
    return found


def copyout_identity(work,env):
    stage.no_symlink_chain(work)
    need(work.is_absolute() and work.resolve(strict=True)==work,"direct copyout root alias")
    rows={}
    for name,cap in FILES.items():
        path=work/name;stage.no_symlink_chain(path.parent)
        need(path.resolve(strict=True)==path,"direct copyout source alias")
        rows[name]=whole.file_identity(path,cap)
    need(all(row["bytes"]>0 for row in rows.values()),"direct output empty member")
    return {"identity":handoff.expected_identity(env,whole=True),"image":env["RILLFRAME_FRESH_PREFIX_IMAGE_ID"],"members":rows}


def validate_copyout(value,ident,image):
    need(type(value) is dict and set(value)=={"identity","image","members"} and value["identity"]==ident and value["image"]==image,"direct output identity")
    rows=value["members"];need(type(rows) is dict and set(rows)==set(FILES),"direct output member set")
    for name,row in rows.items():
        need(type(row) is dict and set(row)=={"bytes","sha256"} and type(row["bytes"]) is int and 0<row["bytes"]<=FILES[name]
             and whole.SHA.fullmatch(row["sha256"]),"direct output member bound")
    return rows


def phase(label):
    need(label in ("retained_acquisition","retained_reconstruction","cargo_metadata","runtime_build","runtime_posttest","copyout"),"fixed direct phase")
    print("RF_WHOLE_DIRECT_PHASE "+label,file=sys.stderr,flush=True)


RUNTIME_LOG_CAP=512*1024**2
RUNTIME_LINE_CAP=16*1024
RUNTIME_ERR_MARKER=re.compile(rb"RF_WHOLE_RUNTIME_ERR (producer|mingw) ([1-9][0-9]{0,4}) ([1-9][0-9]{0,2})")
RUNTIME_FAILURE_REASONS=("process_monitor","deadline","disk_floor","log_cap","wine_drain",
                         "process_inventory","owned_process_drain","build_exit","unexpected_live_process")
RUNTIME_STAGES=("setup","source_verification","compile","postcompile","link_evidence",
                "wine_smoke","meson_tests","verify_pointer","preserve_material",
                "candidate_manifest","output_checksums","complete")
RUNTIME_GROUPS={b"::group::Building FFmpeg":"ffmpeg",b"::group::Building LuaJIT":"luajit",
                b"::group::Building libsixel":"libsixel",b"::group::Building libarchive":"libarchive",
                b"::group::Building uchardet":"uchardet",b"::group::Building subrandr":"subrandr",
                b"::group::Building cppwinrt":"cppwinrt",b"::group::Building mpv":"mpv",
                b"::group::Packaging":"packaging"}
# Fixed predicates only. Do not print matching lines, capture groups, variable
# values or paths. These categories are clues, never acceptance evidence.
RUNTIME_CATEGORIES={
    "cargo_dependency_unavailable":(b"no matching package named",b"failed to download",b"attempting to make an http request"),
    "cargo_compile_error":(b"error: could not compile",),
    "compiler_fatal":(b"fatal error:",),
    "linker_error":(b"undefined reference to",b"cannot find -l",b"ld returned"),
    "missing_resource":(b"no such file or directory",b"no space left on device"),
    "process_killed":(b"killed signal",b"killed process"),
    "configure_error":(b"configure: error:",b"cmake error",b"meson.build: error:"),
    "test_failure":(b"fail:",b"failed:",b"failed test",b"unexpected pass"),
    "evidence_mismatch":(b"checksum did not match",b"material changed",b"hash mismatch"),
}


def runtime_log_diagnostics(log,size):
    """Inspect the owned, drained log; return only bounded diagnostic enums."""
    result={"phase":"unknown","subphase":"none","categories":[],"errors":[],"log_status":"ok"}
    if type(size) is not int or not 0<=size<=RUNTIME_LOG_CAP:
        result["log_status"]="over_cap";return result
    phase_index=-1;group_index=-1;groups=tuple(RUNTIME_GROUPS);categories=set();errors={}
    log.seek(0);remaining=size;discard=False
    while remaining:
        raw=log.readline(min(remaining,RUNTIME_LINE_CAP+1))
        if not raw:
            result["log_status"]="short_read";break
        remaining-=len(raw)
        complete=raw.endswith(b"\n")
        if discard or len(raw)>RUNTIME_LINE_CAP:
            discard=not complete;continue
        if not complete:continue # incomplete final line is not a marker
        line=raw.rstrip(b"\r\n")
        prefix=b"RF_WHOLE_RUNTIME_STAGE "
        if line.startswith(prefix):
            # The adapter only emits these literal names in sequence. A phase
            # label from arbitrary log text cannot affect any pass/fail check.
            expected=phase_index+1
            if expected<len(RUNTIME_STAGES) and line==prefix+RUNTIME_STAGES[expected].encode("ascii"):
                phase_index=expected;result["phase"]=RUNTIME_STAGES[phase_index]
                result["subphase"]="none";categories.clear();errors.clear()
            continue
        if result["phase"]=="compile" and line in RUNTIME_GROUPS:
            index=groups.index(line)
            if index>group_index:
                group_index=index;result["subphase"]=RUNTIME_GROUPS[line];categories.clear();errors.clear()
            continue
        if line.startswith(b"RF_WHOLE_RUNTIME_ERR "):
            marker=RUNTIME_ERR_MARKER.fullmatch(line)
            if marker and int(marker[2])<=10000 and int(marker[3])<=255:
                role=marker[1].decode("ascii")
                errors[role]={"role":role,"line":int(marker[2]),"exit_code":int(marker[3])}
            continue
        low=line.lower()
        for category,patterns in RUNTIME_CATEGORIES.items():
            if any(pattern in low for pattern in patterns):categories.add(category)
    result["categories"]=sorted(categories)
    result["errors"]=[errors[k] for k in sorted(errors)]
    return result


def report_runtime_failure(log,size,returncode,reason):
    # Only enums and numeric exit codes leave the private guest. Keep the
    # existing build failure unconditional even when diagnostics cannot read.
    try:obs=runtime_log_diagnostics(log,size)
    except (OSError,ValueError):obs={"phase":"unknown","subphase":"none","categories":[],"errors":[],"log_status":"unreadable"}
    obs["exit_code"]=returncode if type(returncode) is int and -255<=returncode<=255 else None
    obs["reason"]=reason if reason in RUNTIME_FAILURE_REASONS else "unknown"
    print("RF_WHOLE_RUNTIME_FAILURE "+json.dumps(obs,sort_keys=True,separators=(",",":")),file=sys.stderr,flush=True)


def validate_materialization(m,doc):
    need(set(m)=={"schema","plan_sha256","producer_tree","git","wraps","vendor","adapter_receipt_sha256","actual_guest_material_observed","actual_guest_binding_verified","prefix_ready_verified","cargo_vendor_validated","build_executed","source_complete","release_authorized"}
         and m["schema"]=="direct-media-guest-material-observation-v2" and m["plan_sha256"]==doc["plan_sha256"]
         and m["producer_tree"]==doc["producer"]["tree"] and m["actual_guest_material_observed"] is True
         and all(m[k] is False for k in ("actual_guest_binding_verified","prefix_ready_verified","cargo_vendor_validated","build_executed","source_complete","release_authorized")),"direct materialization shape/scope")
    need(len(m["git"])==len(profile.GIT),"direct Git observation count")
    for row,pin in zip(m["git"],profile.GIT,strict=True):
        need(set(row)=={"role","commit","tree","index_sha256","authentic_index_reconstructed"} and row["role"]==pin.role and row["commit"]==pin.commit and row["tree"]==pin.tree and row["authentic_index_reconstructed"] is True and whole.SHA.fullmatch(row["index_sha256"]),"direct Git observation")
    parts={p["partition"]:p for p in doc["partitions"]};need(tuple(parts)==profile.PARTITIONS,"direct observed partition order")
    v=parts[profile.VENDOR_PARTITION];handoff.validate_vendor_receipt(v)
    need(m["wraps"]=={"assets_sha256":whole.sha(whole.canonical(parts[profile.ARCHIVE_PARTITION]["assets"])),"cppwinrt_extracted":True,"mujs_cache_verified":True},"direct wraps observation")
    vendor=m["vendor"]
    need(set(vendor)=={"crate_count","vendor_checksum_manifests_sha256","archive_inventory_sha256","vendor_inventory_policy","vendor_chunks","vendor_extracted","cargo_validated"}
         and vendor["crate_count"]==255 and whole.SHA.fullmatch(vendor["vendor_checksum_manifests_sha256"])
         and vendor["archive_inventory_sha256"]==v["crate_inventory_sha256"] and vendor["vendor_inventory_policy"]==review.VENDOR_POLICY
         and vendor["vendor_chunks"]==v["chunks"] and vendor["vendor_extracted"] is True and vendor["cargo_validated"] is False,"direct vendor observation")
    need(m["adapter_receipt_sha256"]==doc["adapter"]["adapter-receipt.json"]["sha256"],"direct adapter observation")


def concrete_toolchain(env, cwd):
    # Resolve the image's existing toolchain without installing anything.
    # The base Dockerfile adds this target and cross linker/ar configuration.
    config=tomllib.loads(review.read_exact_owned(Path("/opt/cargo/config.toml"),64*1024).decode("utf-8"))
    linux=config.get("target",{}).get("x86_64-pc-windows-gnu",{})
    need(linux=={"linker":env["CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER"],"ar":env["CARGO_TARGET_X86_64_PC_WINDOWS_GNU_AR"]},"fresh image cross Cargo config differs")
    for name in linux.values():
        need(shutil.which(name,path=env["PATH"]) is not None,"fresh image cross Rust linker/ar missing")
    rustup=shutil.which("rustup",path=env["PATH"]);need(rustup is not None,"fresh image rustup missing")
    found={}
    for name in ("cargo","rustc"):
        raw=subprocess.check_output([rustup,"which",name],cwd=cwd,env=env,timeout=15)
        need(len(raw)<=8192,"Rust tool path bound");p=Path(raw.decode().strip())
        need(p.is_absolute() and p.is_relative_to(Path("/opt/rustup/toolchains")) and p.name==name and p.is_file() and p.resolve(strict=True)==p and os.access(p,os.X_OK),"fresh image concrete Rust tool")
        found[name]=p
    need(found["cargo"].parent==found["rustc"].parent,"inconsistent fresh Rust toolchain")
    raw=subprocess.check_output([rustup,"target","list","--installed"],cwd=cwd,env=env,timeout=15)
    need(len(raw)<=8192 and b"x86_64-pc-windows-gnu" in raw.splitlines(),"fresh image Windows Rust target missing")
    return found


def guest(digest):
    need(os.name=="posix" and os.getpid()==1 and os.getuid()==0 and not CREDENTIALS.intersection(os.environ)
         and sorted(p.name for p in Path("/sys/class/net").iterdir())==["lo"],"direct guest namespace")
    env=os.environ;ident=handoff.expected_identity(env,whole=True);image=env["RILLFRAME_FRESH_PREFIX_IMAGE_ID"]
    need(whole.IMAGE.fullmatch(image),"direct guest image")
    raw=review.read_exact_owned(Path("/stage/evidence/input.json"),driver.EVIDENCE_CAP);need(whole.sha(raw)==digest,"direct guest input digest")
    doc=driver.strict(raw,driver.EVIDENCE_CAP);need(set(doc)=={"identity","image","plan_sha256","partitions","producer","adapter","root_keys","retain_local_bytes","consumer_relink"} and doc["identity"]==ident and doc["image"]==image and type(doc["retain_local_bytes"]) is bool and type(doc["consumer_relink"]) is bool and (not doc["consumer_relink"] or doc["retain_local_bytes"]),"direct guest input shape")
    paths={p:Path(p) for p in TARGETS};deadline=time.monotonic()+8400
    with held_inputs(paths,deadline) as (keys,verify):
        need(keys==doc["root_keys"],"direct guest physical identity");mounts=guest_mounts(keys)
        if doc["consumer_relink"]:
            # Fail before reconstructing/compiling if the actual final prefix
            # cannot be relocated by this capability-dropped guest.
            from relink_smoke import verify_relink_prefix_directories
            verify_relink_prefix_directories(Path("/opt/ffbuild"))
        driver.exact_small_tree(Path("/stage/adapter"),doc["adapter"])
        root=WORK.parent;root.mkdir(exist_ok=True);need(not any(root.iterdir()) and root.resolve(strict=True)==root,"direct work already used")
        (root/"home").mkdir();scratch=root/"scratch";output=root/"scratch-out";scratch.mkdir();output.mkdir()
        r=stage.Runner(scratch,output)
        retained=handoff.Retained(ident,tuple(Path("/stage/direct")/n for n in profile.PARTITIONS),tuple(doc["partitions"]),doc["plan_sha256"])
        phase("retained_reconstruction");driver.reconstruct_producer(Path("/stage/producer"),doc["producer"],ident,WORK,r)
        observed=handoff.assemble_guest_material(retained,ident,doc["producer"]["tree"],r,whole=True)
        validate_materialization(observed,doc)
        verify();need(guest_mounts(keys)==mounts,"direct readonly mounts changed")
        _,lock=handoff.verify_retained(retained,ident,whole=True)
        phase("cargo_metadata");tools=concrete_toolchain(dict(env),WORK/"work/mpv/subrandr")
        cargo=driver.cargo_metadata(r,True,lock,whole_tool=tools["cargo"])
        need(cargo["metadata_verified"] is True and cargo["lock_unchanged"] is True,"direct Cargo metadata")
        whole.prefix_inventory(Path("/opt/ffbuild"),WORK/"prefix-before.json")
        # Real compiler uses the verified image's original env (not the older
        # proof Runner's tiny command env) and the generated isolated Cargo home.
        build_env={**env,"PATH":str(tools["cargo"].parent)+":"+env["PATH"],"RUSTC":str(tools["rustc"])}
        phase("runtime_build")
        with (root/"runtime-build.log").open("x+b") as log:
            proc=subprocess.Popen(["/bin/bash","/stage/adapter/producer/build-offline.sh"],cwd=WORK,env=build_env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
            unexpected_live=True;reason="process_monitor"
            try:
                try:
                    while not driver.process.leader_exited(proc.pid):
                        reason="deadline"
                        need(time.monotonic()<deadline,"direct runtime resource floor")
                        reason="disk_floor"
                        need(shutil.disk_usage(root).free>=2*whole.GIB,"direct runtime resource floor")
                        reason="log_cap"
                        need(log.tell()<=RUNTIME_LOG_CAP,"direct runtime resource floor")
                        reason="process_monitor";time.sleep(5)
                    # Wine servers may outlive the shell; give only the owned
                    # private-prefix server a bounded drain before hashing output.
                    reason="wine_drain"
                    server=shutil.which("wineserver",path=build_env["PATH"])
                    if server is not None:
                        subprocess.run([server,"-w"],env=build_env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=30,check=True)
                    reason="process_inventory"
                    unexpected_live=bool(driver.process.other_live_guest_processes())
                finally:
                    try:driver.process.drain_owned_group(proc)
                    except BaseException:
                        reason="owned_process_drain";raise
                print("RF_WHOLE_DIRECT_EXIT "+str(proc.returncode),file=sys.stderr,flush=True)
                reason="build_exit"
                need(proc.returncode==0,"direct runtime compile/tests/drain failed")
                reason="log_cap"
                need(log.tell()<=RUNTIME_LOG_CAP,"direct runtime compile/tests/drain failed")
                reason="unexpected_live_process"
                need(not unexpected_live and not driver.process.other_live_guest_processes(),"direct runtime compile/tests/drain failed")
            except BaseException:
                report_runtime_failure(log,log.tell(),proc.returncode,reason)
                raise
        phase("runtime_posttest");whole.prefix_inventory(Path("/opt/ffbuild"),WORK/"prefix-after.json")
        # Bind actual source material and runtime outcome prior to container exit.
        verify();need(guest_mounts(keys)==mounts and review.read_exact_owned(Path("/stage/evidence/input.json"),driver.EVIDENCE_CAP)==raw,"direct guest inputs changed")
        handoff.verify_retained(retained,ident,whole=True)
        driver.exact_small_tree(Path("/stage/adapter"),doc["adapter"])
        full=None;relink=None
        if doc["retain_local_bytes"]:
            # Build output includes its actual subrandr patch; verify against
            # the authentic local reconstructed index and exact derived file.
            from whole_candidate_handoff import runtime_stage, RUNTIME_RECEIPT, file_identity
            sub=WORK/"work/mpv/subrandr"
            role="subrandr/xtask/src/build.rs"
            need(file_identity(WORK/"work/mpv"/role,512*1024)==doc["adapter"][role],"direct derived Rust source changed")
            diff=whole.cmd(["git","-C",str(sub),"diff","--","xtask/src/build.rs"],capture=True,timeout=30)
            need(diff==whole.read(WORK/"out/build/subrandr-offline.patch",512*1024),"direct subrandr patch differs")
            runtime_root=root/"local-handoff";runtime_root.mkdir()
            receipt=runtime_stage(WORK,{"direct_build":WORK/"work/mpv/build","opaque_ffbuild_prefix":Path("/opt/ffbuild"),"cross_toolchain":Path("/opt/ct-ng")},
                                  runtime_root/"runtime",env,image,offline_adapter=doc["adapter"])
            full={"receipt_sha256":file_identity(runtime_root/"runtime"/RUNTIME_RECEIPT)["sha256"],
                  "member_bytes":receipt["member_bytes"],"member_count":len(receipt["members"])}
            if doc["consumer_relink"]:
                from relink_smoke import run_guest
                relink=run_guest(WORK,runtime_root/"runtime",receipt,build_env)
                verify();need(guest_mounts(keys)==mounts and not driver.process.other_live_guest_processes(),"replacement smoke input/process isolation changed")
        result={"copyout":copyout_identity(WORK,env),"materialization":observed,"cargo_metadata":cargo,"input_sha256":digest,"full_runtime_stage":full,"relink_smoke":relink}
        sys.stdout.buffer.write(whole.canonical(result));sys.stdout.buffer.flush()


def run(work,temp,top,image, *, handoff_root=None, consumer_relink=False):
    """Explicit same-run caller only; no workflow or public artifact path."""
    env=direct_env(os.environ,image);ident=handoff.expected_identity(os.environ,whole=True)
    need(os.name=="posix" and whole.hosted(os.environ)==(work,temp) and top.is_relative_to(temp)
         and top.resolve(strict=True)==top and shutil.disk_usage(temp).free>=10*whole.GIB,"whole direct hosted scratch")
    retain_local_bytes=handoff_root is not None
    need(type(consumer_relink) is bool and (not consumer_relink or retain_local_bytes),"replacement smoke requires local immutable stage")
    if retain_local_bytes:
        need(handoff_root==top/"local-handoff" and not handoff_root.exists() and not handoff_root.is_symlink()
             and shutil.disk_usage(temp).free>=25*whole.GIB,"direct full local scratch boundary")
        handoff_root.mkdir()
    image_info=json.loads(whole.cmd(["docker","image","inspect",image],capture=True))
    need(len(image_info)==1 and image_info[0]["Id"]==image and image_info[0]["Architecture"]=="amd64" and image_info[0]["Os"]=="linux","whole direct actual image")
    image_env=env_map(image_info[0]["Config"]["Env"])
    phase("retained_acquisition")
    with handoff.acquire_and_retain(work,temp,ident,whole=True) as retained:
        local=top/"direct-runtime";local.mkdir();scratch=local/"scratch";output=local/"scratch-out";scratch.mkdir();output.mkdir()
        r=stage.Runner(scratch,output);prod=local/"producer";producer=driver.producer_stage(work,prod,ident,r)
        derived=local/"adapter";out,_=handoff.derive_adapter_from_retained(retained,ident,whole=True);adapter=driver.put_tree(derived,out)
        evidence=local/"evidence";evidence.mkdir()
        paths={**{"/stage/direct/"+n:p for n,p in zip(profile.PARTITIONS,retained.roots,strict=True)},"/stage/adapter":derived,"/stage/producer":prod,"/stage/evidence":evidence}
        with held_inputs(paths,time.monotonic()+9000) as (keys,verify):
            doc={"identity":ident,"image":image,"plan_sha256":retained.plan_sha256,"partitions":list(retained.partitions),"producer":producer,"adapter":adapter,"root_keys":keys,"retain_local_bytes":retain_local_bytes,"consumer_relink":consumer_relink}
            raw=whole.canonical(doc);need(len(raw)<=driver.EVIDENCE_CAP,"direct guest input cap");digest=whole.sha(raw);review.write_new(evidence/"input.json",raw)
            flags=[v for k,val in env.items() for v in ("-e",f"{k}={val}")]
            mounts=[v for k,p in paths.items() for v in ("--mount",host.bind(p,k))]
            args=["docker","create","--pull","never","--platform","linux/amd64","--network","none","--cap-drop","ALL","--security-opt","no-new-privileges","--log-driver","none","--ipc","private","--user","0:0","--pids-limit","1024","--workdir","/",*flags,*mounts,"--entrypoint","/usr/bin/python3",image,"-B",ENTRY,"guest",digest]
            cid=whole.cmd(args,capture=True).decode().strip();need(re.fullmatch("[0-9a-f]{64}",cid),"owned direct runtime container")
            copy=local/"verified-output";copy.mkdir()
            try:
                info=json.loads(whole.cmd(["docker","inspect",cid],capture=True));need(len(info)==1,"direct inspect cardinality")
                inspect_boundary(info[0],cid,image,paths,env,digest,image_env);verify()
                raw_result=whole.cmd(["docker","start","-a",cid],capture=True,timeout=8700);need(len(raw_result)<=driver.EVIDENCE_CAP,"direct result bound")
                result=driver.strict(raw_result,driver.EVIDENCE_CAP);need(set(result)=={"copyout","materialization","cargo_metadata","input_sha256","full_runtime_stage","relink_smoke"} and result["input_sha256"]==digest,"direct result identity")
                observed=result["materialization"];validate_materialization(observed,doc)
                cargo=result["cargo_metadata"];need(cargo["metadata_verified"] is True and cargo["status"]=="PASS" and cargo["lock_unchanged"] is True and whole.SHA.fullmatch(cargo["cargo_sha256"]) and whole.SHA.fullmatch(cargo["rustc_sha256"]),"direct Cargo metadata receipt")
                state=json.loads(whole.cmd(["docker","inspect",cid],capture=True))[0]["State"];need(not state["Running"] and state["ExitCode"]==0,"direct guest exit")
                phase("copyout");rows=validate_copyout(result["copyout"],ident,image)
                for name,row in rows.items():
                    dst=copy/name;dst.parent.mkdir(parents=True,exist_ok=True);stage.no_symlink_chain(dst.parent)
                    whole.cmd(["docker","cp",cid+":"+str(WORK/name),str(dst)],timeout=180)
                    need(whole.file_identity(dst,FILES[name])==row,"direct copyout bytes changed")
                runtime=None;runtime_sha=None
                full=result["full_runtime_stage"]
                if retain_local_bytes:
                    from whole_candidate_handoff import verify_stage, same_run, RUNTIME_RECEIPT, file_identity, MAX_TOTAL, MAX_ROWS
                    need(type(full) is dict and set(full)=={"receipt_sha256","member_bytes","member_count"}
                         and whole.SHA.fullmatch(full["receipt_sha256"]) and type(full["member_bytes"]) is int and 0<full["member_bytes"]<=MAX_TOTAL
                         and type(full["member_count"]) is int and 0<full["member_count"]<=MAX_ROWS,"direct full runtime copyout receipt")
                    need(shutil.disk_usage(temp).free>=full["member_bytes"]+5*whole.GIB,"direct full runtime copyout scratch")
                    # Only copy the exact Stage-produced directory from the
                    # stopped owned container, never its workspace or prefix.
                    dest=handoff_root/"runtime";stage.no_symlink_chain(dest.parent);need(not dest.exists(),"direct runtime stage already exists")
                    whole.cmd(["docker","cp",cid+":/work/local-handoff/runtime",str(dest)],timeout=900)
                    runtime=verify_stage(dest,RUNTIME_RECEIPT,"runtime",same_run(env,image));runtime_sha=file_identity(dest/RUNTIME_RECEIPT)["sha256"]
                    need(runtime_sha==full["receipt_sha256"] and runtime["member_bytes"]==full["member_bytes"] and len(runtime["members"])==full["member_count"]
                         and runtime["offline_adapter_sha256"]==whole.sha(whole.canonical(adapter)),"direct full runtime stage receipt changed")
                else:need(full is None,"unexpected direct full runtime stage")
                if consumer_relink:
                    from relink_smoke import verify_receipt
                    verify_receipt(result["relink_smoke"],runtime)
                    import relink_sdk as sdk
                    export=top/"relink-sdk-export"
                    need(not export.exists(),"SDK export host scratch already exists")
                    whole.cmd(["docker","cp",cid+":/work/relink-smoke/sdk-export",str(export)],timeout=120)
                    smoke=result["relink_smoke"]
                    _,sdk_plan=sdk.verify_export(export,{"bytes":smoke["sdk_export_index_bytes"],"sha256":smoke["sdk_export_index_sha256"]})
                    sdk.verify_portable_plan(sdk_plan,runtime)
                    need(whole.sha(whole.canonical(sdk_plan))==smoke["sdk_plan_sha256"],"SDK plan differs after guest copyout")
                else:need(result["relink_smoke"] is None,"unexpected replacement smoke")
            finally:whole.cmd(["docker","rm","-f",cid])
            verify();need(review.read_exact_owned(evidence/"input.json",driver.EVIDENCE_CAP)==raw,"direct host input changed")
            driver.exact_small_tree(derived,adapter);need(whole.sha(manifest.capture(str(prod),ident["revision"]))==producer["manifest_sha256"],"direct producer snapshot changed")
            direct_sha=None
            if retain_local_bytes:
                from whole_candidate_handoff import direct_input_stage, DIRECT_INPUT_RECEIPT, file_identity
                direct_input=direct_input_stage(handoff_root/"direct",retained,prod,derived,raw,doc,env,image,runtime,runtime_sha)
                direct_sha=file_identity(handoff_root/"direct"/DIRECT_INPUT_RECEIPT)["sha256"]
            receipt={"schema":"whole-direct-runtime-local-v1","identity":ident,"image":image,"input_sha256":digest,"plan_sha256":retained.plan_sha256,
                     "partitions":list(retained.partitions),"materialization":observed,"cargo_metadata":result["cargo_metadata"],"copyout":rows,"runtime_build_network_none":True,
                     "producer":producer,"adapter":adapter,"runtime_stage_sha256":runtime_sha,"direct_input_stage_sha256":direct_sha,"relink_smoke":result["relink_smoke"],
                     "readonly_host_inputs":True,"source_acquisition_network_isolated":False,"source_complete":False,"actual_link_closure_verified":False,
                     "source_correspondence_verified":False,"notice_policy_approved":False,"relink_verified":False,
                     "release_authorized":False,"raw_material_uploaded":False}
    return copy,receipt


if __name__=="__main__":
    # No host CLI; only the fixed actual guest entry may execute this module.
    if sys.argv[1:2]==["guest"] and len(sys.argv)==3 and whole.SHA.fullmatch(sys.argv[2]):guest(sys.argv[2])
    else:raise SystemExit("unsupported whole direct runtime operation")
