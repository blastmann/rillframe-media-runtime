"""Private GPL evidence route: real outer admission and two exact NDK seams.

No current workflow is authorized to run this route. Real namespace/cgroup
provisioning and driver qualification must precede build invocation.
"""
import hashlib,json,os,re,stat,subprocess,sys,time
from pathlib import Path
import android_link_capture_v2 as C
import android_link_owner as O
import android_link_private_recipe as R

NDK_PROPERTIES="e73b7dc557cea2da9212c09ee1795434957d62e63b7550eef69fd1887a355d94"
TOOL_PINS={"clang":"ad535f0b6fc303edba958b51636169ff0291c6e36463236c99ff8abcaa34247c",
           "ld.lld":"e056852f9ab38648c7eed62e29673998e038110641b36d84d5556b5ffc2ecc0d",
           "llvm-readelf":"ef9d7956a96a76fe58e9dc532736a87873454739d154c1217b94249fb36fb5f1"}
SOURCE_SCRIPTS={
 "buildscripts/include/depinfo.sh":"fb1fce0b17b0b1335e9b5b08a85053e0f7dbaeb8c4129c118ac11b9a64da24db",
 "buildscripts/buildall.sh":"4cf0d6cc6e106c3f235ab9fa0227b4ee4bf8788d3c66b086f8a626e72ccf85b7",
 "buildscripts/scripts/ffmpeg.sh":"3d6693d3ef359437ca54cabaadb973901a95198d4d917a4438d8bf285af3f6fe",
 "buildscripts/scripts/mpv.sh":"043338c15fbbd79e505a7f96c3436fc6ba16f81e4cbd41351742e2d65f632853",
 "app/src/main/jni/Android.mk":"6baf03bfa52ee9ed4542a74f7e51a526009565a220cc767bb03533bc2c473c98",
}
MAX_MEMORY=16*1024**3
MAX_PIDS=512
FALSE=C.AUTHORITY

def require(ok,reason):
    if not ok:raise ValueError(reason)

def mount_rows(raw):
    require(type(raw) is str and len(raw)<=512*1024,"OUTER_MOUNT_SIZE")
    out={}
    for line in raw.splitlines():
        left,sep,right=line.partition(" - ")
        a=left.split();b=right.split()
        require(sep and len(a)>=6 and len(b)>=3,"OUTER_MOUNT_FORMAT")
        # Linux mountinfo escaping. Unrecognized escape refused.
        path=re.sub(r"\\(040|011|012|134)",lambda m:chr(int(m[1],8)),a[4])
        require(path.startswith("/") and not any(c in path for c in "\x00\r\n") and
                "\\" not in path and path not in out,"OUTER_MOUNT_PATH")
        flags=set(a[5].split(","))
        require(("ro" in flags)!=("rw" in flags),"OUTER_MOUNT_FLAGS")
        out[path]=("rw" in flags,b[0])
        require(len(out)<=4096,"OUTER_MOUNT_COUNT")
    return out

def validate_mounts(raw,work,evidence,overlay,source):
    """Strict root read-only; only exact private work and evidence mounts RW.
    Any other write mount is a fail-closed precompile refusal."""
    rows=mount_rows(raw)
    require(rows.get("/",(True,None))[0] is False,"OUTER_ROOT_WRITABLE")
    for p in (work,evidence):require(rows.get(str(p),(False,None))[0] is True,"OUTER_PRIVATE_RW")
    for p in (overlay,source):require(rows.get(str(p),(True,None))[0] is False,"OUTER_INPUT_WRITABLE")
    require({p for p,(rw,_) in rows.items() if rw}=={str(work),str(evidence)},"OUTER_EXTRA_WRITABLE")

def validate_cgroup(cgroup_text,memory,pids,cpu,procs,pid):
    raw=cgroup_text.strip().splitlines()
    require(len(raw)==1 and raw[0].startswith("0::/"),"OUTER_CGROUP_V2")
    name=raw[0][3:]
    require(name!="/" and all(re.fullmatch(r"[A-Za-z0-9_.-]+",x) and x not in (".","..")
                for x in name.lstrip("/").split("/")),"OUTER_CGROUP_PATH")
    require(memory.strip().isdigit() and 1024**3<=int(memory)<=MAX_MEMORY,"OUTER_MEMORY")
    require(pids.strip().isdigit() and 1<=int(pids)<=MAX_PIDS,"OUTER_PIDS")
    fields=cpu.split()
    require(len(fields)==2 and all(x.isdigit() for x in fields) and
            0<int(fields[0])<=32*int(fields[1]) and int(fields[1])>0,"OUTER_CPU")
    require(str(pid) in procs.splitlines(),"OUTER_CGROUP_MEMBERSHIP")
    return name

def read_bounded(path,cap=512*1024):
    with path.open("rb") as f:b=f.read(cap+1)
    require(len(b)<=cap,"OUTER_PROC_LIMIT")
    return b.decode("ascii")

def verify_outer(config_path,config_sha,outer_path,outer_sha):
    """Real Linux state only. Caller cannot pass synthetic mount/cgroup rows.
    A qualified external owner must provision and separately attest the scope."""
    require(sys.platform=="linux","OUTER_LINUX_ONLY")
    d,raw=O.bounded_json(C.canonical(config_path),32768);d=O.config_view(raw,config_sha)
    O.request_scope(os.environ,d)
    require(d["toolSha256"]==TOOL_PINS["ld.lld"] and d["sourceDateEpoch"]==R.SOURCE_DATE_EPOCH,"OUTER_TOOL_DATE")
    outer,raw=O.bounded_json(C.canonical(outer_path),32768)
    require(hashlib.sha256(raw).hexdigest()==outer_sha and outer["schema"]=="android-private-gpl-outer-admission-v1" and
            outer["configSha256"]==config_sha and outer["runId"]==d["runId"] and outer["recipeRevision"]==d["recipeRevision"],
            "OUTER_RECEIPT_PIN")
    source=O.private_dir(outer["source"]);work=O.private_dir(d["work"]);evidence=O.private_dir(d["evidence"]);overlay=O.private_dir(d["overlay"])
    O.disjoint(source,work,evidence,overlay)
    validate_mounts(read_bounded(Path("/proc/self/mountinfo")),work,evidence,overlay,source)
    status=read_bounded(Path("/proc/self/status"))
    fields=dict(line.split(":",1) for line in status.splitlines() if ":" in line)
    require(int(fields["CapEff"].strip(),16)==0 and int(fields["CapBnd"].strip(),16)==0 and
            fields["NoNewPrivs"].strip()=="1","OUTER_PRIVILEGES")
    # Exact parent/current distinct namespace identities, independently retained
    # by the external owner. This code does not establish the parent's trust.
    for n in ("mnt","pid","net"):
        actual=os.readlink("/proc/self/ns/"+n)
        pair=outer["namespaces"][n]
        require(actual==pair["child"] and actual!=pair["parent"],"OUTER_NAMESPACE")
    cg=read_bounded(Path("/proc/self/cgroup"),4096)
    name=cg.strip().split("::",1)[1]
    require(name==outer["cgroup"] and name.startswith("/") and ".." not in name.split("/"),"OUTER_CGROUP_ID")
    root=C.canonical(Path("/sys/fs/cgroup")/name.lstrip("/"))
    require(C.beneath(root,Path("/sys/fs/cgroup")),"OUTER_CGROUP_PATH")
    validate_cgroup(cg,read_bounded(root/"memory.max",128),read_bounded(root/"pids.max",128),
                    read_bounded(root/"cpu.max",128),read_bounded(root/"cgroup.procs",65536),os.getpid())
    for filename,key in (("materialization.json","materializationSha256"),("archive-recipe.json","archiveRecipeSha256")):
        require(C.digest(source/filename)["sha256"]==outer[key],"OUTER_SOURCE_RECEIPT")
    material,_=O.bounded_json(source/"materialization.json",256*1024)
    recipe,_=O.bounded_json(source/"archive-recipe.json",256*1024)
    require(material["schema"]=="android-private-gpl-source-materialization-v1" and
            material["seedMetadataSha256"]==O.GPL_SEED["seedMetadataSha256"] and
            material["archiveBytesReverified"] is True and material["extractionVerified"] is True and
            recipe["schema"]=="android-private-gpl-archive-recipe-v1" and
            recipe["seedMetadataSha256"]==O.GPL_SEED["seedMetadataSha256"] and
            recipe["sourceDateEpoch"]==R.SOURCE_DATE_EPOCH and recipe["newRecipeNotOriginalBinary"] is True and
            all(material[k] is False and recipe[k] is False for k in FALSE),"OUTER_SOURCE_BINDING")
    seed,seed_raw=O.bounded_json(source/"seed-metadata.json",1024*1024)
    require(hashlib.sha256(seed_raw).hexdigest()==O.GPL_SEED["seedMetadataSha256"] and
            len(seed["archives"])==len(material["groups"])==16,"OUTER_SEED_METADATA")
    result={r["archive"]:r for r in material["groups"]}
    require(set(result)==set(seed["archives"]) and
            {p.name for p in C.canonical(source/"archives").iterdir()}==set(result),"OUTER_ARCHIVE_CENSUS")
    for name,meta in seed["archives"].items():
        r=result[name]
        require(r["group"]==meta["group"] and r["tree"]==meta["tree"] and
                r["archiveBytes"]==meta["bytes"] and r["archiveSha256"]==meta["sha256"] and
                C.digest(source/"archives"/name,128*1024*1024)=={"bytes":meta["bytes"],"sha256":meta["sha256"]},
                "OUTER_ARCHIVE_PIN")
    host=work/"mpv-android";mpv=host/"buildscripts/deps/mpv"
    for n,(_,after) in R.JNI.items():R.exact_bytes(host/n,after)
    for n,meta in recipe["mpvReplacement"].items():
        require(n in ("common/meson.build","common/version.h.in"),"OUTER_RECIPE_PATH")
        R.exact_bytes(mpv/n,meta["after"])
    require(set(recipe["mpvReplacement"])=={"common/meson.build","common/version.h.in"},"OUTER_RECIPE_PATH")
    # Keep the actual source/tool/RSP physical custody, process-tree and driver
    # qualification independent; this route does not turn a receipt boolean
    # into native/release authority.
    return d,source

def seam_plan(work,overlay):
    """Exact pinned upstream buildall symlink and explicit JNI ndk-build path."""
    host=work/"mpv-android";build=host/"buildscripts"
    return {"sdkLink":build/"sdk/android-ndk-r30","sdkTarget":overlay,
            "buildCommands":[[str(build/"buildall.sh"),"--arch",a,"mpv"] for a in ("arm64","armv7l","x86_64")],
            "ndkCommand":[str(overlay/"ndk-build"),"-C",str(host/"app/src/main"),"-j4"],
            "prefix":{"PREFIX64":str(build/"prefix/arm64"),"PREFIX32":str(build/"prefix/armv7l"),
                      "PREFIX_X64":str(build/"prefix/x86_64")}}

def verify_seams(d):
    work=O.private_dir(d["work"]);overlay=O.private_dir(d["overlay"])
    host=C.canonical(work/"mpv-android")
    for n,pin in SOURCE_SCRIPTS.items():require(C.digest(host/n)["sha256"]==pin,"OUTER_RECIPE_SCRIPT")
    require(C.digest(overlay/"source.properties")["sha256"]==NDK_PROPERTIES,"OUTER_NDK_PROPERTIES")
    binpath=C.canonical(overlay/"toolchains/llvm/prebuilt/linux-x86_64/bin")
    for name in ("clang","llvm-readelf"):
        resolved=(binpath/name).resolve(strict=True)
        require(C.beneath(resolved,binpath) and C.digest(resolved)["sha256"]==TOOL_PINS[name],"OUTER_NDK_TOOL")
    require(C.digest(C.canonical(d["realTool"]))["sha256"]==TOOL_PINS["ld.lld"],"OUTER_NDK_TOOL")
    return seam_plan(work,overlay)

def install_sdk_seam(d):
    """Actual controlled SDK link create; only called after real outer proof."""
    require(sys.platform=="linux","OUTER_LINUX_ONLY")
    plan=verify_seams(d);link=plan["sdkLink"];parent=link.parent
    require(not parent.exists() and not parent.is_symlink(),"OUTER_SDK_EXISTS")
    parent.mkdir(mode=0o700);(parent/"bin").mkdir(mode=0o700)
    os.symlink(plan["sdkTarget"],link)
    gas=C.canonical(Path(d["work"])/"gas-preprocessor/gas-preprocessor.pl")
    info=C.digest(gas);target=parent/"bin/gas-preprocessor.pl"
    with gas.open("rb") as src,target.open("xb") as dst:dst.write(src.read(info["bytes"]+1))
    require(C.digest(target)==info and link.resolve(strict=True)==plan["sdkTarget"],"OUTER_SDK_BINDING")
    target.chmod(0o700)
    return plan
