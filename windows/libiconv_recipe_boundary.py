"""Exact guest container inspection, same hardened limits as zlib proof."""
import json
import re
from pathlib import Path
import sys
import tarfile
import full_git_stage as stage
from zlib_proof_boundary import TMPFS, need, unique_pairs

def exact_boundary(rows, cid, image, user, stage_path, evidence):
    need(isinstance(rows,list) and len(rows)==1 and isinstance(rows[0],dict),"Container inspect cardinality")
    row=rows[0]; host=row["HostConfig"]; cfg=row["Config"]
    need(re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*",user), "Expected nonroot numeric user")
    expected_cmd=["-c","exec python3 -B /evidence/tools/libiconv_recipe_guest.py"]
    need(row["Id"]==cid and row["Image"]==image and cfg["User"]==user
         and cfg["Entrypoint"]==["/bin/bash"] and cfg["Cmd"]==expected_cmd,
         "Container/image/user identity mismatch")
    need(row["State"]["Running"] is False and row["State"]["Status"]=="created","Container already started")
    need(host["NetworkMode"]=="none" and host["ReadonlyRootfs"] is True
         and host["Privileged"] is False and host["CapDrop"]==["ALL"]
         and host.get("CapAdd") in (None,[]) and host["SecurityOpt"] in
         (["no-new-privileges"],["no-new-privileges:true"])
         and host["LogConfig"]["Type"]=="none", "Container isolation mismatch")
    for field,value in (("Memory",2*1024**3),("NanoCpus",2_000_000_000),("PidsLimit",128)):
        need(type(host[field]) is int and host[field]==value,"Container resource limit mismatch")
    need(host["Tmpfs"]==TMPFS and host.get("Devices") in (None,[])
         and host.get("DeviceRequests") in (None,[]) and host.get("PortBindings") in (None,{})
         and host.get("PublishAllPorts") is False and host.get("PidMode") in ("", "private")
         and host.get("IpcMode") in ("private","none"), "Container scratch/device/namespace mismatch")
    expected={"/stage":str(Path(stage_path).resolve(strict=True))}
    expected["/evidence"]=str(Path(evidence).resolve(strict=True))
    need(not any(x.split("=",1)[0] in ("GH_TOKEN","GITHUB_TOKEN") for x in cfg.get("Env",[])), "token must not enter guest")
    binds={}; seen=set()
    for mount in row["Mounts"]:
        target=mount["Destination"]
        need(target not in seen,"Duplicate container mount")
        seen.add(target)
        if mount["Type"]=="bind":
            need(target in expected and mount["Source"]==expected[target]
                 and mount["RW"] is False and mount["Propagation"]=="rprivate",
                 "Container exact bind path or mode mismatch")
            binds[target]=mount["Source"]
        else:
            # Depending on daemon version tmpfs appears only in HostConfig
            # or also in Mounts. No anonymous volume/extra target accepted.
            need(mount["Type"]=="tmpfs" and target in TMPFS and mount["RW"] is True,
                 "Unexpected container mount")
    need(binds==expected,"Missing exact container bind")
    # Do not retain absolute host paths or raw Docker inspect/env.
    return {"schema":"libiconv-recipe-container-boundary-v1","container_id":cid,"image_config":image,
            "nonroot_user":user,"network_mode":"none","readonly_root":True,"privileged":False,
            "cap_drop":["ALL"],"no_new_privileges":True,"log_driver":"none",
            "memory_bytes":2*1024**3,"nano_cpus":2_000_000_000,"pids_limit":128,
            "tmpfs":TMPFS,"bind_targets_readonly_rprivate":sorted(expected),
            "writable_host_bind_count":0}

LIMITS={"bootstrap-log.json":24*1024**2,"generator-tools.json":64*1024,"extra-generator-tool.json":64*1024,
        "generated-diff.json":8*1024**2,"stage-verification.json":64*1024,"recipe-receipt.json":64*1024,
        "target-segment-metadata.json":64*1024,"target-tools.json":64*1024,"target-log.json":12*1024**2,
        "postprocess-log.json":2*1024**2,"archives.json":256*1024,
        "raw-libiconv.a":8*1024**2,"post-libiconv.a":8*1024**2,"raw-libcharset.a":8*1024**2,"post-libcharset.a":8*1024**2}
MISMATCH_NAMES={"generator-tools.json","extra-generator-tool.json","generated-diff.json","stage-verification.json","recipe-receipt.json"}
COMPLETE_NAMES=set(LIMITS)
MAX_OUTPUT=32*1024**2
MAX_STREAM=34*1024**2

def parse_output(raw):
    # The guest emits POSIX ustar, not a generic archive. Parse only literal
    # regular headers; tarfile's higher-level PAX/GNU extension processing is
    # intentionally not used. Entire bounded stream is checked before writes.
    need(type(raw) is bytes and 1024<=len(raw)<=MAX_STREAM and len(raw)%512==0,"Proof stream bound")
    pos=0; result={}; total=0
    while pos+512<=len(raw):
        header=raw[pos:pos+512]
        if header==b"\0"*512:
            need(len(raw)-pos>=1024 and not any(raw[pos:]),"Nonzero/truncated proof archive tail")
            need(set(result) in (COMPLETE_NAMES,MISMATCH_NAMES),"Missing fixed proof output")
            return result
        need(header[257:263]==b"ustar\0" and header[263:265]==b"00"
             and header[156:157]==b"0" and not any(header[157:257])
             and not any(header[345:500]),"Unexpected proof header/type/link/extension")
        info=tarfile.TarInfo.frombuf(header,"ascii","strict")
        name=info.name
        need(name in LIMITS and header[:100]==name.encode("ascii").ljust(100,b"\0")
             and re.fullmatch(rb"[0-7]{11}\0",header[124:136])
             and name not in result and type(info.size) is int
             and 0<info.size<=LIMITS[name],"Unexpected/duplicate proof member")
        pos+=512
        end=pos+info.size
        padded=(end+511)//512*512
        need(padded<=len(raw) and not any(raw[end:padded]),"Invalid proof member padding")
        total+=info.size
        need(total<=MAX_OUTPUT,"Proof aggregate output bound")
        result[name]=raw[pos:end]
        pos=padded
    raise ValueError("Proof stream missing termination")


if __name__=="__main__":
    try:
        need(len(sys.argv)==6,"exact index boundary arguments")
        raw=sys.stdin.buffer.read(1024*1024+1);need(0<len(raw)<=1024*1024,"container inspect bound")
        stage.no_symlink_chain(Path(sys.argv[4]));stage.no_symlink_chain(Path(sys.argv[5]))
        report=exact_boundary(json.loads(raw,object_pairs_hook=unique_pairs),*sys.argv[1:])
        print(json.dumps(report,sort_keys=True,separators=(",",":")))
    except (OSError,ValueError,KeyError,RuntimeError):
        raise SystemExit("exact_recipe_container_refused")
