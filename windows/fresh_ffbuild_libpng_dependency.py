"""Verified same-run zlib development input for future libpng component.

No source/build invocation or workflow. Only bounded input authentication,
exact receipt/ZIP/path checks and owned prefix materialization.
"""
from __future__ import annotations
import io
import os
import re
import stat
import zipfile
from pathlib import Path
import fresh_ffbuild_source_consumer as intake
import fresh_ffbuild_zlib_component as zlib
import fresh_ffbuild_prefix_bundle as prefix
import zlib_proof_boundary as boundary

ZIP_CAP=35*1024**2+64*1024
LIMITS={**boundary.ZLIB_PREFIX_LIMITS,"receipt.json":256*1024,"source-intake.json":256*1024,
        "container-boundary.json":64*1024,"oci-manifest.json":1024*1024,"stage-post-verify.json":64*1024}
def need(ok,msg):intake.need(ok,msg)
def canonical(o):return intake.stage.manifest.canonical_json(o)
def sha(b):return intake.sha(b)

def artifact_name(ident):return "rillframe-media-windows-zlib-candidate-"+ident["candidate_version"]+"-"+ident["producer_revision"]

def request_identity(env):
    ident,source_pin=intake.request_identity(env)
    need(intake.stage.source_group_from_env(env)in (intake.stage.LIBPNG_GROUP,intake.stage.FOUNDATION_GROUP),"explicit extended libpng source group required")
    aid=env.get("ZLIB_ARTIFACT_ID","");digest=env.get("ZLIB_ARTIFACT_DIGEST","")
    need(intake.stage.RUN.fullmatch(aid) and re.fullmatch("[0-9a-f]{64}",digest),"zlib artifact output identity")
    return ident,source_pin,{"id":int(aid),"digest":digest,"name":artifact_name(ident)}

def check_pin(ident,pin):
    need(type(pin) is dict and set(pin)=={"id","digest","name"} and type(pin["id"]) is int and
         intake.stage.RUN.fullmatch(str(pin["id"])) and type(pin["digest"]) is str and re.fullmatch("[0-9a-f]{64}",pin["digest"])
         and pin["name"]==artifact_name(ident),"invalid zlib candidate artifact pin")

def download(ident,pin,token):
    check_pin(ident,pin)
    return intake.download(ident,pin,token,max_bytes=ZIP_CAP)

def unzip(raw,ident,pin):
    check_pin(ident,pin)
    need(type(raw) is bytes and 0<len(raw)<=ZIP_CAP and sha(raw)==pin["digest"],"zlib component ZIP identity")
    out={}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=z.infolist()
        need(len(rows)==len(LIMITS) and {r.filename for r in rows}==set(LIMITS),"unexpected zlib component ZIP set")
        need(sum(r.file_size for r in rows)<=35*1024**2,"zlib ZIP uncompressed cap")
        for r in rows:
            mode=r.external_attr>>16
            need(r.orig_filename==r.filename and r.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and
                 not r.is_dir() and not r.flag_bits&1 and stat.S_IFMT(mode) in (0,stat.S_IFREG) and
                 0<r.file_size<=LIMITS[r.filename],"zlib ZIP member type/size")
            with z.open(r) as f:b=f.read(r.file_size+1)
            need(len(b)==r.file_size,"zlib ZIP member size")
            out[r.filename]=b
    return out

def compare_source_intakes(producer,current,*,group=intake.stage.LIBPNG_GROUP):
    need(group in (intake.stage.LIBPNG_GROUP,intake.stage.XZ_GROUP,intake.stage.FOUNDATION_GROUP),"fixed expanded source group")
    """Independent source witnesses must match; local Git tool identities
    may differ between hosted jobs, but both actual records stay explicit."""
    def normalized(obj):
        need(type(obj) is dict and obj.get("source_group")==group,"missing explicit extended source group witness")
        result=dict(obj);index=dict(result.get("libiconv_index",{}))
        digest=index.pop("git_tool_sha256",None);version=index.pop("git_version",None)
        need(type(digest) is str and re.fullmatch("[0-9a-f]{64}",digest) and type(version) is str and
             0<len(version)<=512 and all(32<=ord(c)<127 for c in version),"invalid local Git tool observation")
        result["libiconv_index"]=index
        return result
    need(canonical(normalized(producer))==canonical(normalized(current)),"different same-run source witnesses")

def check_boundary(row,source_pin,*,component_profile="zlib_prefix",prefix_digest=None):
    need(component_profile in ("zlib_prefix","libiconv_prefix_xz","libiconv_prefix_foundation","libpng","xz"),"fixed dependency boundary profile")
    need(type(row) is dict and type(row.get("container_id")) is str and re.fullmatch("[0-9a-f]{64}",row["container_id"]) and
         type(row.get("nonroot_user")) is str and re.fullmatch("[1-9][0-9]*:[1-9][0-9]*",row["nonroot_user"]),"zlib producer container identity")
    expected={"schema":"zlib-container-boundary-v2","container_id":row["container_id"],"image_config":zlib.CONFIG,
              "nonroot_user":row["nonroot_user"],"network_mode":"none","readonly_root":True,"privileged":False,
              "cap_drop":["ALL"],"no_new_privileges":True,"log_driver":"none","memory_bytes":2*1024**3,
              "nano_cpus":2_000_000_000,"pids_limit":128,"tmpfs":boundary.TMPFS,
              "bind_targets_readonly_rprivate":sorted(("/stage","/evidence","/runner","/opt/ffbuild")),
              "writable_host_bind_count":0,"expected_stage_manifest_sha256":source_pin["manifest_sha256"],
              "component_profile":component_profile}
    need((prefix_digest is not None)==(component_profile in ("libpng","xz")),"exact dependent prefix digest required")
    if prefix_digest is not None:
        need(type(prefix_digest) is str and re.fullmatch("[0-9a-f]{64}",prefix_digest),"dependent prefix digest shape")
        expected["expected_dependency_prefix_manifest_sha256"]=prefix_digest
    need(canonical(row)==canonical(expected),"zlib producer boundary witness mismatch")

def read_runner_file(path,cap):
    intake.stage.no_symlink_chain(path.parent)
    before=path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=cap,"zlib runner file bound")
    if os.name=="posix":return boundary.read_regular(path,cap)
    # Host production is Linux; this branch supports synthetic source tests
    # on Windows and requires identity/metadata stability as well.
    with path.open("rb") as f:b=f.read(cap+1)
    after=path.lstat()
    need(len(b)==before.st_size and (before.st_dev,before.st_ino,before.st_mode,before.st_nlink,before.st_size,before.st_mtime_ns)==
         (after.st_dev,after.st_ino,after.st_mode,after.st_nlink,after.st_size,after.st_mtime_ns),"zlib runner file changed")
    return b

def runner_digests(cwd):
    result={}
    for n in zlib.PREFIX_RUNNER_FILES:
        b=read_runner_file(cwd/"windows"/n,512*1024)
        result[n]={"bytes":len(b),"sha256":sha(b)}
    return result

def verify(raw,ident,source_pin,zlib_pin,current_source,stage_witness,cwd,*,group=intake.stage.LIBPNG_GROUP,dependent=None):
    need(group in (intake.stage.LIBPNG_GROUP,intake.stage.XZ_GROUP,intake.stage.FOUNDATION_GROUP),"fixed zlib dependency source group")
    """Recompute exact accepted zlib candidate receipt from its actual files."""
    dependent=dependent or ("libpng" if group==intake.stage.LIBPNG_GROUP else "xz")
    need((group,dependent) in ((intake.stage.LIBPNG_GROUP,"libpng"),(intake.stage.XZ_GROUP,"xz"),(intake.stage.FOUNDATION_GROUP,"libpng"),(intake.stage.FOUNDATION_GROUP,"xz")),"fixed zlib dependent role")
    files=unzip(raw,ident,zlib_pin)
    producer=intake.load(files["source-intake.json"]);compare_source_intakes(producer,current_source,group=group)
    need(files["stage-post-verify.json"]==files["stage-verification.json"]==stage_witness,"zlib source stage witness mismatch")
    boundary_row=intake.load(files["container-boundary.json"]);check_boundary(boundary_row,source_pin)
    zlib.check_oci(files["oci-manifest.json"])
    script=read_runner_file(cwd/"windows"/zlib.SCRIPT,64*1024)
    selected={n:files[n] for n in boundary.ZLIB_PREFIX_LIMITS}
    expected=zlib.build_receipt(ident,source_pin,producer,selected,files["oci-manifest.json"],
             sha(script),boundary_row,profile="zlib_prefix",group=group)
    expected["prefix_runner_files"]=runner_digests(cwd)
    need(canonical(expected)==files["receipt.json"],"zlib candidate receipt or material mismatch")
    value=prefix.parse(files["development-prefix.tar"],"zlib",zlib.prefix_identity(ident,source_pin),{"lib/libz.a":sha(files["libz.a"])})
    need(value[1]["lib/libz.a"]==files["libz.a"],"zlib accepted raw prefix bytes mismatch")
    return value,{"schema":"fresh-libpng-zlib-dependency-intake-v1" if dependent=="libpng" else "fresh-xz-zlib-dependency-intake-v1",
                  "zlib_artifact_id":zlib_pin["id"],"zlib_artifact_sha256":zlib_pin["digest"],
                  "zlib_candidate_receipt_sha256":sha(files["receipt.json"]),
                  "zlib_development_prefix_sha256":sha(files["development-prefix.tar"]),
                  "source_group":group,"source_artifact_id":source_pin["id"],
                  "source_artifact_sha256":source_pin["digest"],"stage_manifest_sha256":source_pin["manifest_sha256"],
                  "raw_zlib_archive_sha256":sha(files["libz.a"]),"same_run_dependency_intake_verified":True,
                  **({"actual_libpng_mount_verified":False,"libpng_build_performed":False} if dependent=="libpng" else {"actual_xz_mount_verified":False,"xz_build_performed":False}),"actual_link_closure_verified":False,
                  "release_authorized":False}

def prepare(raw,ident,source_pin,zlib_pin,current_source,stage_witness,cwd,dest,*,group=intake.stage.LIBPNG_GROUP):
    value,receipt=verify(raw,ident,source_pin,zlib_pin,current_source,stage_witness,cwd,group=group,dependent="libpng")
    manifest=prefix.materialize_zlib_dependency(value,zlib.prefix_identity(ident,source_pin),dest)
    receipt["materialized_prefix_manifest_sha256"]=sha(canonical(manifest))
    return manifest,receipt
