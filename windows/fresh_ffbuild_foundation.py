"""Authenticate four same-run producer candidates; materialize candidate-only foundation."""
from __future__ import annotations

import io
import os
from pathlib import Path
import re
import shutil
import stat
import tarfile
import tempfile
import zipfile

import fresh_ffbuild_source_consumer as intake
import fresh_ffbuild_libpng_dependency as zdep
import fresh_ffbuild_xz_dependency as xdep
import fresh_ffbuild_libpng_component as png
import fresh_ffbuild_xz_component as xz
import fresh_ffbuild_prefix_bundle as prefix

GROUP=intake.stage.FOUNDATION_GROUP
OUT="fresh-ffbuild-foundation-out"
ROLES=("zlib","iconv","libpng","xz")
ZIP_CAP=35*1024**2+128*1024
DEPENDENT_META={"receipt.json":256*1024,"source-intake.json":256*1024,
                "dependency-intake.json":128*1024,"prefix-manifest.json":128*1024,
                "container-boundary.json":64*1024,"oci-manifest.json":1024*1024,
                "stage-post-verify.json":64*1024,"prefix-post-verify.json":64*1024}
need=intake.need
canonical=prefix.canonical
sha=prefix.sha

def artifact_name(ident,role):
    need(role in ROLES,"fixed foundation role")
    return "rillframe-media-windows-"+role+"-candidate-"+ident["candidate_version"]+"-"+ident["producer_revision"]

def check_pins(ident,sp,pins):
    need(type(pins) is dict and set(pins)==set(ROLES),"exact foundation producer roles")
    for role,p in pins.items():
        need(type(p) is dict and set(p)=={"id","digest","name"} and type(p["id"]) is int and
             intake.stage.RUN.fullmatch(str(p["id"])) and type(p["digest"]) is str and re.fullmatch("[0-9a-f]{64}",p["digest"])
             and p["name"]==artifact_name(ident,role),"foundation candidate artifact pin")
    need(len({sp["id"],*(p["id"] for p in pins.values())})==5,"foundation artifact ID collision")

def request(env):
    ident,sp=intake.request_identity(env)
    need(intake.stage.source_group_from_env(env)==GROUP,"explicit foundation source group")
    pins={}
    for role in ROLES:
        a=env.get(role.upper()+"_ARTIFACT_ID","")
        need(intake.stage.RUN.fullmatch(a),"foundation artifact ID")
        pins[role]={"id":int(a),"digest":env.get(role.upper()+"_ARTIFACT_DIGEST",""),"name":artifact_name(ident,role)}
    check_pins(ident,sp,pins)
    return ident,sp,pins

def unzip_dependent(raw,pin,role):
    need(role in ("libpng","xz"),"fixed dependent role")
    limits={**DEPENDENT_META,**(png.guest.OUTPUT_LIMITS if role=="libpng" else xz.guest.OUTPUT_LIMITS)}
    need(type(raw) is bytes and 0<len(raw)<=ZIP_CAP and sha(raw)==pin["digest"],"dependent ZIP identity")
    result={}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=z.infolist()
        need(len(rows)==len(limits) and {r.filename for r in rows}==set(limits) and
             sum(r.file_size for r in rows)<=35*1024**2,"dependent ZIP exact set or aggregate cap")
        for r in rows:
            need(r.orig_filename==r.filename and r.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)
                 and not r.is_dir() and not r.flag_bits&1 and stat.S_IFMT(r.external_attr>>16) in (0,stat.S_IFREG)
                 and 0<r.file_size<=limits[r.filename],"dependent ZIP member type/size")
            with z.open(r) as f:b=f.read(r.file_size+1)
            need(len(b)==r.file_size,"dependent ZIP member size")
            result[r.filename]=b
    return result

def dependent_common(raw,pin,role,current,sp,witness,dep,pm,before,cwd):
    files=unzip_dependent(raw,pin,role)
    producer=intake.load(files["source-intake.json"])
    zdep.compare_source_intakes(producer,current,group=GROUP)
    need(files["stage-post-verify.json"]==witness and files["dependency-intake.json"]==canonical(dep) and
         files["prefix-manifest.json"]==canonical(pm) and files["prefix-post-verify.json"]==canonical(before),
         "dependent source/base prefix witness mismatch")
    zdep.check_boundary(intake.load(files["container-boundary.json"]),sp,component_profile=role,prefix_digest=sha(canonical(pm)))
    xdep.iconv.host.check_oci(files["oci-manifest.json"])
    mod=png if role=="libpng" else xz
    selected={n:files[n] for n in mod.guest.OUTPUT_LIMITS}
    tools={n:mod.material(zdep.read_runner_file(cwd/"windows"/n,512*1024)) for n in mod.RUNNER_FILES}
    published={n:b for n,b in files.items() if n!="receipt.json"}
    return files,selected,tools,published

def verify_png(raw,ident,sp,pins,current,witness,dep,pm,before,m,cwd,zlib_raw):
    files,selected,tools,published=dependent_common(raw,pins["libpng"],"libpng",current,sp,witness,dep,pm,before,cwd)
    g=png.validate_guest(selected,ident,sp,dep,pm,before,m,cwd,zlib_raw)
    expected=png.candidate_receipt(ident,sp,pins["zlib"],dep,tools,published,selected)
    need(canonical(expected)==files["receipt.json"],"libpng candidate exact receipt mismatch")
    # Only canonical regular captured files; observed version aliases are
    # NOT materialized or promoted, and no header/pc/alias is synthesized.
    data={n:files[f] for n,f in png.guest.CANONICAL.items()}
    value=prefix.manifest("libpng",pm["identity"],data,{"lib/libpng18.a":sha(files["raw-libpng18.a"])},
                          g["installed_development_observation"]["excluded_install_entries"])
    return (value,data),sha(files["receipt.json"])

def verify_xz(raw,ident,sp,pins,current,witness,dep,pm,before,m,cwd):
    files,selected,tools,published=dependent_common(raw,pins["xz"],"xz",current,sp,witness,dep,pm,before,cwd)
    g,observed=xz.validate_guest(selected,ident,sp,dep,pm,before,m,cwd)
    expected=xz.candidate_receipt(ident,sp,pins["zlib"],pins["iconv"],dep,tools,published,observed,g)
    need(canonical(expected)==files["receipt.json"],"XZ candidate exact receipt mismatch")
    value=prefix.parse(files["development-prefix.tar"],"xz",pm["identity"],{"lib/liblzma.a":sha(files["raw-liblzma.a"])})
    need(value[1]["lib/liblzma.a"]==files["raw-liblzma.a"],"XZ candidate raw prefix mismatch")
    return value,sha(files["receipt.json"])

def pack_merged(manifest,files):
    need(manifest["schema"]=="fresh-ffbuild-foundation-prefix-v1" and
         manifest["files"]=={n:prefix.record(b) for n,b in sorted(files.items())},"foundation merged material mismatch")
    mb=canonical(manifest);need(len(mb)<=prefix.MAX_JSON,"foundation manifest cap")
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as t:
        for n,b in [("manifest.json",mb),*sorted(files.items())]:
            prefix.path_name(n)
            info=tarfile.TarInfo(n);info.size=len(b);info.mode=0o644;info.uid=0;info.gid=0;info.mtime=0
            t.addfile(info,io.BytesIO(b))
    raw=out.getvalue();need(len(raw)<=prefix.MAX_STREAM,"foundation stream cap")
    return raw

def aggregate(work,cwd,ident,sp,pins,source_raw,raws):
    check_pins(ident,sp,pins)
    need(set(raws)==set(ROLES),"missing foundation candidate artifact")
    current=intake.prepare_group(source_raw,ident,sp,cwd,work,group=GROUP)
    zipped=intake.unzip(source_raw,sp)
    tr=zipped["full-git-trees.json"];metadata=intake.load(zipped["libiconv-commit-metadata.json"]);del zipped
    staged=work/"staged.json";m=intake.stage.manifest.parse_manifest(staged.read_bytes(),sp["manifest_sha256"])
    witness=canonical(intake.stage.manifest.verify(str(work/"stage"),str(staged),sp["manifest_sha256"]))
    ident2=zdep.zlib.prefix_identity(ident,sp)
    z,zrec=zdep.verify(raws["zlib"],ident,sp,pins["zlib"],current,witness,cwd,group=GROUP,dependent="libpng")
    i,irec=xdep.verify_iconv(raws["iconv"],ident,sp,pins["iconv"],current,witness,m,tr,metadata,work/"stage",cwd,group=GROUP)
    # Reconstruct both distinct child inputs using exactly the existing
    # producer validators and owned materialization, never assume receipts.
    pmz=prefix.materialize_zlib_dependency(z,ident2,work/"png-base")
    zrec["materialized_prefix_manifest_sha256"]=sha(canonical(pmz))
    beforez=prefix.verify_materialized(work/"png-base",pmz)
    p,psha=verify_png(raws["libpng"],ident,sp,pins,current,witness,zrec,pmz,beforez,m,cwd,z[1]["lib/libz.a"])
    pmx,dpx=xdep.prepare(raws["zlib"],raws["iconv"],ident,sp,pins["zlib"],pins["iconv"],current,witness,m,tr,metadata,work/"stage",cwd,work/"xz-base",group=GROUP)
    beforex=prefix.verify_materialized_base(work/"xz-base",pmx)
    x,xsha=verify_xz(raws["xz"],ident,sp,pins,current,witness,dpx,pmx,beforex,m,cwd)
    values=[z,i,p,x];man,files=prefix.merge_foundation(values,ident2)
    prefix._materialize(man,files,work/"foundation")
    observed=prefix.verify_materialized(work/"foundation",man)
    b=pack_merged(man,files)
    checks={"zlib":zrec["zlib_candidate_receipt_sha256"],"iconv":irec["iconv_candidate_receipt_sha256"],"libpng":psha,"xz":xsha}
    receipt={"schema":"fresh-ffbuild-foundation-candidate-v1",**ident,"source_group":GROUP,
             "source_artifact":sp,"source_intake_sha256":sha(canonical(current)),
             "producer_candidates":{r:{**pins[r],"receipt_sha256":checks[r],"raw_archive_digests":v[0]["raw_archive_digests"],
                                        "component_prefix_manifest_sha256":sha(canonical(v[0]))} for r,v in zip(ROLES,values,strict=True)},
             "foundation_prefix_tar":png.material(b),"foundation_prefix_manifest":png.material(canonical(man)),
             "materialized_prefix_verification":observed,"all_four_same_run_candidate_receipts_verified":True,
             "canonical_regular_development_paths_only":True,"libpng_aliases_materialized":False,
             "full_runtime_built":False,"complete_runtime_prefix_verified":False,"source_assembly_verified":False,
             "all_required_inputs_verified":False,"actual_link_closure_verified":False,"notice_completeness_verified":False,
             "relink_verified":False,"release_authorized":False}
    need(canonical(intake.stage.manifest.verify(str(work/"stage"),str(staged),sp["manifest_sha256"]))==witness,
         "foundation source stage changed")
    return b,canonical(man),canonical(receipt)

def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux","hosted proof only")
    ident,sp,pins=request(os.environ)
    token=os.environ.pop("GH_TOKEN","")
    source=intake.download(ident,sp,token)
    raws={r:intake.download(ident,p,token,max_bytes=(zdep.ZIP_CAP if r=="zlib" else xdep.ZIP_CAP if r=="iconv" else ZIP_CAP))
          for r,p in pins.items()}
    del token
    tmp=Path(os.environ["RUNNER_TEMP"]);intake.stage.no_symlink_chain(tmp)
    need(shutil.disk_usage(tmp).free>=2*1024**3,"foundation owned scratch floor")
    cwd=Path.cwd()
    with tempfile.TemporaryDirectory(prefix="foundation-",dir=tmp) as temp:
        b,m,r=aggregate(Path(temp),cwd,ident,sp,pins,source,raws)
        need(len(m)<=prefix.MAX_JSON and len(r)<=256*1024,"foundation metadata cap")
        out=cwd/OUT;out.mkdir(exist_ok=False)
        for name,data in (("foundation-prefix.tar",b),("foundation-manifest.json",m),("receipt.json",r)):
            with (out/name).open("xb") as f:f.write(data)
    print("foundation_candidate_verified_not_released")

if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("fresh_foundation_candidate_refused")
