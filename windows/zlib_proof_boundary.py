"""Strict host-side container boundary and bounded fixed-output stream checks."""
from __future__ import annotations

import os
import re
from pathlib import Path
import stat
import tarfile

LIMITS={"libz.a":16*1024**2,"build.log":8*1024**2,"toolchain.txt":64*1024,
        "archive-members.txt":128*1024,"archive-architecture.txt":1024*1024,
        "stage-verification.json":64*1024}
ZLIB_PREFIX_LIMITS={**LIMITS,"development-prefix.tar":18*1024**2,"prefix-mask.json":64*1024}
ICONV_LIMITS={"generated-diff.json":8*1024**2,"bootstrap-log.json":64*1024,"component-guest.json":64*1024,
              "raw-libiconv.a":8*1024**2,"raw-libcharset.a":8*1024**2,
              "post-libiconv.a":8*1024**2,"post-libcharset.a":8*1024**2}
LIBPNG_LIMITS={"png.h":512*1024,"pngconf.h":512*1024,"pnglibconf.h":512*1024,"raw-libpng18.a":8*1024**2,
               "libpng18.pc":64*1024,"probe-link.map":4*1024**2,"probe-link.trace":256*1024,"component-guest.json":256*1024}
ICONV_PREFIX_LIMITS={**ICONV_LIMITS,"development-prefix.tar":18*1024**2,"prefix-mask.json":64*1024}
XZ_LIMITS={"raw-liblzma.a":8*1024**2,"development-prefix.tar":18*1024**2,"component-guest.json":256*1024}
LEAF_LIMITS={n:{"raw-"+a:8*1024**2,"development-prefix.tar":18*1024**2,"component-guest.json":256*1024}
             for n,a in (("ogg","libogg.a"),("gmp","libgmp.a"),("libsamplerate","libsamplerate.a"))}
LEAF_A_ARCHIVES={"brotli":("libbrotlicommon.a","libbrotlidec.a","libbrotlienc.a"),"zstd":("libzstd.a",),"fribidi":("libfribidi.a",),"libunibreak":("libunibreak.a",)}
LEAF_LIMITS.update({n:{**{"raw-"+a:8*1024**2 for a in archives},"development-prefix.tar":18*1024**2,"component-guest.json":256*1024}
                    for n,archives in LEAF_A_ARCHIVES.items()})
LCMS_ARCHIVES=("liblcms2.a","liblcms2_fast_float.a","liblcms2_threaded.a")
LEAF_LIMITS["lcms2"]={**{"raw-"+a:8*1024**2 for a in LCMS_ARCHIVES},"development-prefix.tar":18*1024**2,"component-guest.json":256*1024}
XML_LIMITS={"raw-libxml2.a":8*1024**2,"development-prefix.tar":18*1024**2,"component-guest.json":256*1024}
MAX_OUTPUT=32*1024**2
MAX_STREAM=34*1024**2
TMPFS={"/work":"rw,exec,nosuid,nodev,size=512m,mode=1777",
       "/tmp":"rw,noexec,nosuid,nodev,size=64m,mode=1777",
       "/out":"rw,noexec,nosuid,nodev,size=32m,mode=1777"}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique_pairs(rows):
    result={}
    for key,value in rows:
        need(key not in result,"Duplicate container inspect field")
        result[key]=value
    return result


def exact_boundary(rows, cid, image, user, stage, evidence, runner, digest, *, profile='zlib', prefix_root=None, prefix_digest=None):
    need(isinstance(rows,list) and len(rows)==1 and isinstance(rows[0],dict),"Container inspect cardinality")
    row=rows[0]; host=row["HostConfig"]; cfg=row["Config"]
    need(re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*",user), "Expected nonroot numeric user")
    need(profile in ("zlib","libiconv","zlib_prefix","libpng","libiconv_prefix","libiconv_prefix_xz","libiconv_prefix_foundation","libiconv_prefix_leaf_c","xz","libxml2") or profile in LEAF_LIMITS,"Unknown fixed component profile")
    need((prefix_root is not None)==(profile in ("zlib_prefix","libpng","libiconv_prefix","libiconv_prefix_xz","libiconv_prefix_foundation","libiconv_prefix_leaf_c","xz","libxml2") or profile in LEAF_LIMITS),"Exact prefix mask profile required")
    need((prefix_digest is not None)==(profile in ("libpng","xz","libxml2")),"Exact dependent prefix manifest digest required")
    if profile in ("zlib","zlib_prefix"):
        entrypoint=["/bin/bash"]
        expected_cmd=["/runner/fresh_ffbuild_zlib_container.sh",digest]
    elif profile in ("libiconv","libiconv_prefix","libiconv_prefix_xz","libiconv_prefix_foundation","libiconv_prefix_leaf_c"):
        entrypoint=["/usr/bin/python3"]
        expected_cmd=["-B","/runner/windows/fresh_ffbuild_iconv_guest.py",digest]
        if profile=="libiconv_prefix":expected_cmd.append("capture-prefix")
        elif profile=="libiconv_prefix_xz":expected_cmd.append("capture-prefix-base-xz")
        elif profile=="libiconv_prefix_foundation":expected_cmd.append("capture-prefix-foundation")
        elif profile=="libiconv_prefix_leaf_c":expected_cmd.append("capture-prefix-leaf-c")
    elif profile in LEAF_LIMITS:
        entrypoint=["/usr/bin/python3"]
        expected_cmd=["-B","/runner/windows/fresh_ffbuild_lcms2_guest.py" if profile=="lcms2" else "/runner/windows/fresh_ffbuild_leaf_a_guest.py" if profile in LEAF_A_ARCHIVES else "/runner/windows/fresh_ffbuild_leaf_b_guest.py",profile,digest]
    else:
        need(type(prefix_digest) is str and re.fullmatch("[0-9a-f]{64}",prefix_digest),"Invalid dependency prefix digest")
        entrypoint=["/usr/bin/python3"]
        expected_cmd=["-B","/runner/windows/fresh_ffbuild_libpng_guest.py" if profile=="libpng" else "/runner/windows/fresh_ffbuild_libxml2_guest.py" if profile=="libxml2" else "/runner/windows/fresh_ffbuild_xz_guest.py",digest,prefix_digest]
    need(isinstance(digest,str) and re.fullmatch(r"[0-9a-f]{64}",digest),"Invalid expected stage digest")
    need(row["Id"]==cid and row["Image"]==image and cfg["User"]==user
         and cfg["Entrypoint"]==entrypoint and cfg["Cmd"]==expected_cmd,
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
    expected={"/stage":str(Path(stage).resolve(strict=True)),
              "/evidence":str(Path(evidence).resolve(strict=True)),
              "/runner":str(Path(runner).resolve(strict=True))}
    if profile in ("zlib_prefix","libpng","libiconv_prefix","libiconv_prefix_xz","libiconv_prefix_foundation","libiconv_prefix_leaf_c","xz","libxml2") or profile in LEAF_LIMITS:
        path=Path(prefix_root)
        need(path.is_absolute() and path.is_dir() and not path.is_symlink(),"Exact prefix mount directory required")
        need(any(path.iterdir())==(profile in ("libpng","xz","libxml2")),"Expected empty leaf or nonempty verified dependency prefix")
        expected["/opt/ffbuild"]=str(path.resolve(strict=True))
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
    result={"schema":"zlib-container-boundary-v2","container_id":cid,"image_config":image,
            "nonroot_user":user,"network_mode":"none","readonly_root":True,"privileged":False,
            "cap_drop":["ALL"],"no_new_privileges":True,"log_driver":"none",
            "memory_bytes":2*1024**3,"nano_cpus":2_000_000_000,"pids_limit":128,
            "tmpfs":TMPFS,"bind_targets_readonly_rprivate":sorted(expected),
            "writable_host_bind_count":0,"expected_stage_manifest_sha256":digest,"component_profile":profile}
    if profile in ("libpng","xz","libxml2"):result["expected_dependency_prefix_manifest_sha256"]=prefix_digest
    return result


def read_regular(path, max_bytes):
    info=path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and 0<info.st_size<=max_bytes,
         "Unexpected proof file type/size")
    pathfd=os.open(path,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC)
    fd=None
    try:
        held=os.fstat(pathfd)
        need((held.st_dev,held.st_ino,held.st_mode,held.st_nlink,held.st_size)==
             (info.st_dev,info.st_ino,info.st_mode,info.st_nlink,info.st_size),"Proof file replaced")
        fd=os.open(f"/proc/self/fd/{pathfd}",os.O_RDONLY|os.O_NONBLOCK|os.O_CLOEXEC)
        need(os.fstat(fd)==held,"Proof held file changed before reopen")
        with os.fdopen(fd,"rb",closefd=False) as stream:
            raw=stream.read(max_bytes+1)
        after=os.fstat(fd); named=path.lstat()
        witness=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(len(raw)==info.st_size and witness(after)==witness(named)==witness(held),"Proof file changed")
        return raw
    finally:
        if fd is not None:
            os.close(fd)
        os.close(pathfd)


def parse_output(raw, *, profile='zlib'):
    need(profile in ('zlib','libiconv','zlib_prefix','libpng','libiconv_prefix','libiconv_prefix_xz','libiconv_prefix_foundation','libiconv_prefix_leaf_c','xz','libxml2') or profile in LEAF_LIMITS,'Unknown fixed component profile')
    limits={'zlib':LIMITS,'libiconv':ICONV_LIMITS,'zlib_prefix':ZLIB_PREFIX_LIMITS,'libpng':LIBPNG_LIMITS,'libiconv_prefix':ICONV_PREFIX_LIMITS,'libiconv_prefix_xz':ICONV_PREFIX_LIMITS,'libiconv_prefix_foundation':ICONV_PREFIX_LIMITS,'libiconv_prefix_leaf_c':ICONV_PREFIX_LIMITS,'xz':XZ_LIMITS,'libxml2':XML_LIMITS,**LEAF_LIMITS}[profile]
    # The guest emits POSIX ustar, not a generic archive. Parse only literal
    # regular headers; tarfile's higher-level PAX/GNU extension processing is
    # intentionally not used. Entire bounded stream is checked before writes.
    need(type(raw) is bytes and 1024<=len(raw)<=MAX_STREAM and len(raw)%512==0,"Proof stream bound")
    pos=0; result={}; total=0
    while pos+512<=len(raw):
        header=raw[pos:pos+512]
        if header==b"\0"*512:
            need(len(raw)-pos>=1024 and not any(raw[pos:]),"Nonzero/truncated proof archive tail")
            need(set(result)==set(limits),"Missing fixed proof output")
            return result
        need(header[257:263]==b"ustar\0" and header[263:265]==b"00"
             and header[156:157]==b"0" and not any(header[157:257])
             and not any(header[345:500]),"Unexpected proof header/type/link/extension")
        info=tarfile.TarInfo.frombuf(header,"ascii","strict")
        name=info.name
        need(name in limits and header[:100]==name.encode("ascii").ljust(100,b"\0")
             and re.fullmatch(rb"[0-7]{11}\0",header[124:136])
             and name not in result and type(info.size) is int
             and 0<info.size<=limits[name],"Unexpected/duplicate proof member")
        pos+=512
        end=pos+info.size
        padded=(end+511)//512*512
        need(padded<=len(raw) and not any(raw[end:padded]),"Invalid proof member padding")
        total+=info.size
        need(total<=MAX_OUTPUT,"Proof aggregate output bound")
        result[name]=raw[pos:end]
        pos=padded
    raise ValueError("Proof stream missing termination")


def extract_output(path,dest, *, profile='zlib'):
    result=parse_output(read_regular(path,MAX_STREAM),profile=profile)
    dest.mkdir(exist_ok=False)
    for name,raw in result.items():
        with (dest/name).open("xb") as stream:
            stream.write(raw)


def exact_stage_verification(guest,host):
    a=read_regular(guest,64*1024); b=read_regular(host,64*1024)
    need(a==b,"Independent post-build stage verification differs")
    return True
