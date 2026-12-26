"""Exact same-run authenticated base development prefix for XZ only."""
from __future__ import annotations
import io
import re
import stat
import zipfile
import fresh_ffbuild_libpng_dependency as zdep
import fresh_ffbuild_iconv_component as iconv
import fresh_ffbuild_source_consumer as intake
import fresh_ffbuild_prefix_bundle as prefix
import zlib_proof_boundary as boundary

ZIP_CAP=36*1024**2+128*1024
LIMITS={**boundary.ICONV_PREFIX_LIMITS,"receipt.json":256*1024,"source-intake.json":256*1024,
        "container-boundary.json":64*1024,"oci-manifest.json":1024*1024,"stage-post-verify.json":64*1024}
GROUP=intake.stage.XZ_GROUP
def need(ok,msg):intake.need(ok,msg)
def canonical(o):return intake.stage.manifest.canonical_json(o)
def sha(b):return intake.sha(b)
def iconv_name(ident):return "rillframe-media-windows-iconv-candidate-"+ident["candidate_version"]+"-"+ident["producer_revision"]

def check_iconv_pin(ident,pin):
    need(type(pin) is dict and set(pin)=={"id","digest","name"} and type(pin["id"]) is int and
         intake.stage.RUN.fullmatch(str(pin["id"])) and type(pin["digest"]) is str and re.fullmatch("[0-9a-f]{64}",pin["digest"])
         and pin["name"]==iconv_name(ident),"invalid iconv candidate artifact pin")

def request_identity(env):
    ident,source_pin=intake.request_identity(env)
    need(intake.stage.source_group_from_env(env)in (GROUP,intake.stage.FOUNDATION_GROUP),"explicit base-xz source group required")
    def pin(role,name):
        aid=env.get(role+"_ARTIFACT_ID","");digest=env.get(role+"_ARTIFACT_DIGEST","")
        need(intake.stage.RUN.fullmatch(aid) and re.fullmatch("[0-9a-f]{64}",digest),"base dependency output identity")
        return {"id":int(aid),"digest":digest,"name":name}
    z=pin("ZLIB",zdep.artifact_name(ident));i=pin("ICONV",iconv_name(ident))
    need(len({z["id"],i["id"],source_pin["id"]})==3,"dependency artifact ID collision")
    return ident,source_pin,z,i

def download_iconv(ident,pin,token):
    check_iconv_pin(ident,pin)
    return intake.download(ident,pin,token,max_bytes=ZIP_CAP)

def unzip_iconv(raw,ident,pin):
    check_iconv_pin(ident,pin)
    need(type(raw) is bytes and 0<len(raw)<=ZIP_CAP and sha(raw)==pin["digest"],"iconv component ZIP identity")
    out={}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=z.infolist()
        need(len(rows)==len(LIMITS) and {r.filename for r in rows}==set(LIMITS),"unexpected iconv component ZIP set")
        need(sum(r.file_size for r in rows)<=36*1024**2,"iconv ZIP uncompressed cap")
        for r in rows:
            mode=r.external_attr>>16
            need(r.orig_filename==r.filename and r.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and
                 not r.is_dir() and not r.flag_bits&1 and stat.S_IFMT(mode) in (0,stat.S_IFREG) and
                 0<r.file_size<=LIMITS[r.filename],"iconv ZIP member type/size")
            with z.open(r) as f:b=f.read(r.file_size+1)
            need(len(b)==r.file_size,"iconv ZIP member size")
            out[r.filename]=b
    return out

def verify_iconv(raw,ident,source_pin,iconv_pin,current_source,stage_witness,m,tree_raw,metadata,stage_root,cwd,*,group=GROUP):
    files=unzip_iconv(raw,ident,iconv_pin)
    producer=intake.load(files["source-intake.json"])
    zdep.compare_source_intakes(producer,current_source,group=group)
    need(files["stage-post-verify.json"]==stage_witness,"iconv source stage witness mismatch")
    container=intake.load(files["container-boundary.json"])
    zdep.check_boundary(container,source_pin,component_profile=iconv.prefix_profile(group))
    iconv.host.check_oci(files["oci-manifest.json"])
    selected={n:files[n] for n in boundary.ICONV_PREFIX_LIMITS}
    guest=iconv.validate_guest(selected,producer,m,tree_raw,metadata,stage_root,cwd)
    tool={n:iconv.record(zdep.read_runner_file(cwd/"windows"/n,512*1024))
          for n in iconv.RUNNER_FILES+("fresh_ffbuild_prefix_bundle.py","fresh_ffbuild_zlib_prefix_guest.py")}
    published={n:b for n,b in files.items() if n!="receipt.json"}
    expected=iconv.build_receipt(ident,source_pin,producer,selected,published,guest,container,tool,capture_prefix=True,group=group)
    need(canonical(expected)==files["receipt.json"],"iconv candidate receipt or material mismatch")
    value=prefix.parse(files["development-prefix.tar"],"libiconv",zdep.zlib.prefix_identity(ident,source_pin),
                       {"lib/"+n:sha(files["raw-"+n]) for n in iconv.recipe.ARCHIVES})
    for n in iconv.recipe.ARCHIVES:need(value[1]["lib/"+n]==files["raw-"+n],"iconv accepted raw prefix bytes mismatch")
    return value,{"iconv_artifact_id":iconv_pin["id"],"iconv_artifact_sha256":iconv_pin["digest"],
                  "iconv_candidate_receipt_sha256":sha(files["receipt.json"]),
                  "iconv_development_prefix_sha256":sha(files["development-prefix.tar"]),
                  "raw_iconv_archive_digests":value[0]["raw_archive_digests"]}

def prepare(zraw,iraw,ident,source_pin,zpin,ipin,current_source,stage_witness,m,tree_raw,metadata,stage_root,cwd,dest,*,group=GROUP):
    need(len({zpin["id"],ipin["id"],source_pin["id"]})==3,"base dependency artifact ID collision")
    z,zrec=zdep.verify(zraw,ident,source_pin,zpin,current_source,stage_witness,cwd,group=group,dependent="xz")
    i,irec=verify_iconv(iraw,ident,source_pin,ipin,current_source,stage_witness,m,tree_raw,metadata,stage_root,cwd,group=group)
    manifest=prefix.materialize_base([z,i],zdep.zlib.prefix_identity(ident,source_pin),dest)
    receipt={"schema":"fresh-xz-base-dependency-intake-v1","source_group":group,
             "source_artifact_id":source_pin["id"],"source_artifact_sha256":source_pin["digest"],
             "stage_manifest_sha256":source_pin["manifest_sha256"],"materialized_prefix_manifest_sha256":sha(canonical(manifest)),
             "zlib_dependency":zrec,"iconv_dependency":irec,"same_run_base_dependency_intake_verified":True,
             "actual_xz_mount_verified":False,"xz_build_performed":False,"actual_link_closure_verified":False,"release_authorized":False}
    return manifest,receipt
