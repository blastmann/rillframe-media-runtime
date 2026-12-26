"""Fixed zlib leaf prefix mask and raw installed development bundle."""
import json
import errno
import os
from pathlib import Path
import re
import stat
import sys
import fresh_ffbuild_prefix_bundle as bundle
import fresh_ffbuild_source_stage as stage

def need(ok,msg):bundle.need(ok,msg)
def canonical(o):return bundle.canonical(o)
PHASES=("pre","pre_ok","recipe","recipe_ok","post","capture","pack","post_ok")
REASONS={"unexpected or missing exact prefix paths":"profile_paths_mismatch","unreviewed development path":"profile_extra_development_path",
         "unexpected linked/special install object":"install_link_or_special","install directory link":"install_directory_link",
         "prefix file mode/type/size":"install_file_mode_or_type","raw archive digest differs from accepted component observation":"raw_archive_mismatch",
         "unexpected pkg-config prefix":"pkgconfig_prefix","pkg-config path outside prefix":"pkgconfig_prefix",
         "unreviewed pkg-config compiler/link token":"pkgconfig_token","unknown or duplicate pkg-config variable":"pkgconfig_variable",
         "unknown or duplicate pkg-config field":"pkgconfig_field","pinned zlib pkg-config template mismatch":"pkgconfig_zlib_template","prefix mask changed during original recipe":"prefix_mask_changed",
         "readonly prefix mount required":"prefix_not_readonly","nonempty leaf prefix mask":"prefix_not_empty",
         "unexpected nested prefix mount":"prefix_nested_mount","exact prefix mount required":"prefix_mount_missing"}
IO={getattr(errno,n):"io_"+n.lower() for n in ("ENOENT","ENOSPC","EACCES","EPERM","EIO","EROFS","EFBIG") if hasattr(errno,n)}
ERRORS=set(REASONS.values())|set(IO.values())|{"io_error","other_value_error","other_error"}
current_phase="pre"
def phase(name):
    global current_phase
    need(name in PHASES,"fixed prefix phase")
    current_phase=name;print("RF_ZLIB_PREFIX_PHASE "+name,file=sys.stderr,flush=True)

def failure_reason(exc):
    if isinstance(exc,OSError):return IO.get(exc.errno,"io_error")
    if type(exc) is ValueError:
        value=exc.args[0] if len(exc.args)==1 and type(exc.args[0]) is str else None
        return REASONS.get(value,"other_value_error")
    return "other_error"

def parse_failure(raw):
    last=None;reason=None
    for line in raw.splitlines(keepends=True):
        try:
            if line.startswith((b"RF_ZLIB_PREFIX_PHASE ",b"RF_ZLIB_PREFIX_REFUSED ")):
                if not line.endswith(bytes([10])):return {"status":"INVALID","phase":None,"reason":None}
                line=line[:-1]
            if line.startswith(b"RF_ZLIB_PREFIX_PHASE "):
                name=line.split(b" ",1)[1].decode("ascii")
                if name not in PHASES or reason is not None or PHASES.index(name)!=(0 if last is None else PHASES.index(last)+1):
                    return {"status":"INVALID","phase":None,"reason":None}
                last=name
            elif line.startswith(b"RF_ZLIB_PREFIX_REFUSED "):
                parts=line.decode("ascii").split(" ")
                if len(parts)!=3 or parts[1]!=last or parts[2] not in ERRORS or reason is not None:return {"status":"INVALID","phase":None,"reason":None}
                reason=parts[2]
        except UnicodeError:return {"status":"INVALID","phase":None,"reason":None}
    return {"status":"OBSERVED" if last else "NOT_OBSERVED","phase":last,"reason":reason}

def load_identity(raw,digest):
    need(type(raw) is bytes and 0<len(raw)<=64*1024,"prefix identity bound")
    ident=json.loads(raw,object_pairs_hook=stage.manifest.distinct_pairs,parse_constant=stage.manifest.bad_constant)
    need(canonical(ident)==raw,"noncanonical prefix identity")
    bundle.identity(ident)
    need(ident["stage_manifest_sha256"]==digest,"prefix identity source stage mismatch")
    return ident

def mount_witness(mountinfo,ident,root,*,component="zlib"):
    need(component in ("zlib","libiconv","ogg","gmp","libsamplerate","brotli","zstd","fribidi","libunibreak","lcms2"),"fixed leaf prefix mask component")
    need(type(mountinfo) is str and len(mountinfo)<=4*1024**2,"prefix mount table bound")
    rows=[]
    for line in mountinfo.splitlines():
        fields=line.split()
        need(len(fields)>=10,"invalid mount record")
        if fields[4]=="/opt/ffbuild":
            need("ro" in fields[5].split(",") and fields[0].isdigit() and int(fields[0])>0,"readonly prefix mount required")
            rows.append(int(fields[0]))
        elif fields[4].startswith("/opt/ffbuild/"):
            raise ValueError("unexpected nested prefix mount")
    need(len(rows)==1,"exact prefix mount required")
    info=root.lstat()
    need(stat.S_ISDIR(info.st_mode) and not root.is_symlink() and not any(root.iterdir()),"nonempty leaf prefix mask")
    return {"schema":f"fresh-{component}-empty-prefix-mask-v1","identity_sha256":bundle.sha(canonical(ident)),
            "mount_id":rows[0],"mount_target":"/opt/ffbuild","guest_readonly_mount_observed":True,"empty":True,
            "complete_toolchain_source_verified":False,"release_authorized":False}

def validate_mask(raw,ident,*,component="zlib"):
    need(component in ("zlib","libiconv","ogg","gmp","libsamplerate","brotli","zstd","fribidi","libunibreak","lcms2"),"fixed leaf prefix mask component")
    d=json.loads(raw,object_pairs_hook=stage.manifest.distinct_pairs,parse_constant=stage.manifest.bad_constant)
    need(type(d) is dict and canonical(d)==raw,"noncanonical prefix mask witness")
    expected={"schema":f"fresh-{component}-empty-prefix-mask-v1","identity_sha256":bundle.sha(canonical(ident)),
              "mount_id":d.get("mount_id"),"mount_target":"/opt/ffbuild","guest_readonly_mount_observed":True,"empty":True,
              "complete_toolchain_source_verified":False,"release_authorized":False}
    need(type(d.get("mount_id")) is int and 0<d["mount_id"]<2**31 and canonical(d)==canonical(expected),"prefix mask witness mismatch")
    return d

def main():
    need(len(sys.argv)==3 and sys.argv[1] in ("pre","post") and re.fullmatch("[0-9a-f]{64}",sys.argv[2]),"fixed guest invocation")
    phase(sys.argv[1])
    need(os.name=="posix" and os.getuid()>0 and sorted(p.name for p in Path("/sys/class/net").iterdir())==["lo"],"isolated guest")
    need(os.environ.get("PKG_CONFIG_LIBDIR")=="/opt/ffbuild/lib/pkgconfig" and os.environ.get("PKG_CONFIG_PATH")=="","fixed pkg-config scope")
    ev=Path("/evidence/prefix-identity.json");ident=load_identity(bundle.read_regular(ev),sys.argv[2])
    with Path("/proc/self/mountinfo").open("r",encoding="utf-8") as f:mount=f.read(4*1024**2+1)
    before=canonical(mount_witness(mount,ident,Path("/opt/ffbuild")))
    out=Path("/out");pre=out/"prefix-mask-before.json"
    if sys.argv[1]=="pre":
        with pre.open("xb") as f:f.write(before)
        phase("pre_ok");return
    need(bundle.read_regular(pre)==before,"prefix mask changed during original recipe")
    phase("capture")
    files,excluded=bundle.capture(Path("/work/install/opt/ffbuild"),"zlib")
    archive=bundle.read_regular(out/"libz.a");digests={"lib/libz.a":bundle.sha(archive)}
    phase("pack")
    payload=bundle.pack("zlib",ident,files,digests,excluded)
    with (out/"development-prefix.tar").open("xb") as f:f.write(payload)
    with (out/"prefix-mask.json").open("xb") as f:f.write(before)
    pre.unlink() # exact generated pre-witness, never an external path
    phase("post_ok")
if __name__=="__main__":
    try:main()
    except Exception as exc:
        print("RF_ZLIB_PREFIX_REFUSED "+current_phase+" "+failure_reason(exc),file=sys.stderr,flush=True)
        raise SystemExit("fresh_zlib_prefix_guest_refused")
