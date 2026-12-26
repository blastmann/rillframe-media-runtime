"""Exact leaf-C same-run zlib+iconv base dependency only; no XZ."""
import fresh_ffbuild_xz_dependency as prior
from fresh_ffbuild_xz_dependency import zdep,download_iconv,iconv_name,need,canonical,sha
import fresh_ffbuild_source_consumer as intake
import fresh_ffbuild_prefix_bundle as prefix
import re
GROUP=intake.stage.LEAF_C_GROUP

def request_identity(env):
    ident,source_pin=intake.request_identity(env)
    need(intake.stage.source_group_from_env(env)==GROUP,"explicit leaf-C group required")
    def pin(role,name):
        aid=env.get(role+"_ARTIFACT_ID","");digest=env.get(role+"_ARTIFACT_DIGEST","")
        need(intake.stage.RUN.fullmatch(aid) and re.fullmatch("[0-9a-f]{64}",digest),"base dependency output identity")
        return {"id":int(aid),"digest":digest,"name":name}
    z=pin("ZLIB",zdep.artifact_name(ident));i=pin("ICONV",iconv_name(ident))
    need(len({z["id"],i["id"],source_pin["id"]})==3,"dependency artifact ID collision")
    return ident,source_pin,z,i

def prepare(zraw,iraw,ident,source_pin,zpin,ipin,current_source,stage_witness,m,tree_raw,metadata,stage_root,cwd,dest):
    need(len({zpin["id"],ipin["id"],source_pin["id"]})==3,"base dependency artifact ID collision")
    z,zrec=zdep.verify(zraw,ident,source_pin,zpin,current_source,stage_witness,cwd,group=GROUP,dependent="libxml2")
    i,irec=prior.verify_iconv(iraw,ident,source_pin,ipin,current_source,stage_witness,m,tree_raw,metadata,stage_root,cwd,group=GROUP)
    manifest=prefix.materialize_base([z,i],zdep.zlib.prefix_identity(ident,source_pin),dest)
    receipt={"schema":"fresh-libxml2-base-dependency-intake-v1","source_group":GROUP,
             "source_artifact_id":source_pin["id"],"source_artifact_sha256":source_pin["digest"],
             "stage_manifest_sha256":source_pin["manifest_sha256"],"materialized_prefix_manifest_sha256":sha(canonical(manifest)),
             "zlib_dependency":zrec,"iconv_dependency":irec,"same_run_base_dependency_intake_verified":True,
             "actual_libxml2_mount_verified":False,"libxml2_build_performed":False,"actual_link_closure_verified":False,"release_authorized":False}
    return manifest,receipt
