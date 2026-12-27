"""Stage a conventional runtime ZIP + source companion from the same observed build.

No egress/publication, rights approval, or completeness claim. Caller must own a
frozen runner-local tree; no concurrent writers or hostile path race claims.
"""
from __future__ import annotations
import hashlib
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import tarfile
import sys
import zipfile

import fresh_whole_prefix as whole
import whole_candidate_handoff as h
import source_archive_member_manifest as archive
import staged_source_manifest as direct_manifest
import direct_media_profile as profile
import public_source_policy as public_policy
import opus_model_policy as opus_policy
import lame_svn_policy as lame_policy
import glib_wrap_policy as glib_policy
import opus_default_off as opus_profile
import toolchain_notices as tc
import public_source_notices as notice_policy
import relink_smoke as relink
import relink_sdk as sdk
import candidate_source_scope_report as scope_report

MANDATORY={"runtime/libmpv-2.dll","runtime/LICENSE.LGPL","runtime/build-details.md",
           "sources/mpv.tar.gz","sources/ffmpeg.tar.gz","build/recipe.txt",
           "build/config.h","build/intro-dependencies.json"}
FFMPEG_LICENSES={"licenses/ffmpeg/COPYING.LGPLv2.1","licenses/ffmpeg/COPYING.LGPLv3",
                 "licenses/ffmpeg/COPYING.GPLv3","licenses/ffmpeg/LICENSE.md"}
RUNTIME_ALLOWED=MANDATORY|FFMPEG_LICENSES
ZIP_PATH=re.compile(r"[A-Za-z0-9._+-]+(?:/[A-Za-z0-9._+-]+)*\Z")
MAX_ZIP=1900*1024**2


def check_runtime_config(raw):
    for name,value in {"GPL":0,"NONFREE":0,"VERSION3":1,"LCMS2":1,"VULKAN":1}.items():
        rows=re.findall(rb"(?m)^#define CONFIG_"+name.encode()+rb" ([0-9]+)\r?$",raw)
        h.need(rows==[str(value).encode()], "unexpected FFmpeg CONFIG_"+name)


def runtime_names(rows):
    names={n[4:] for n in rows if n.startswith("out/")}
    selected={n for n in names if n in RUNTIME_ALLOWED or n.startswith("licenses/")}
    h.need(RUNTIME_ALLOWED<=selected,"missing required runtime or LGPL/GPL notice text")
    h.need(all(ZIP_PATH.fullmatch(n) and all(x not in (".","..") for x in n.split("/")) for n in selected)
           and len(set(n.casefold() for n in selected))==len(selected),"consumer ZIP path incompatible")
    return sorted(selected)


def digest_zip_member(stream):
    digest=hashlib.sha256();size=0
    while block:=stream.read(1024**2):
        size+=len(block);digest.update(block)
    return {"bytes":size,"sha256":digest.hexdigest()}


def write_zip(dest, entries, extra):
    """Write exact ordinary inputs, then verify every actual ZIP member and byte."""
    h.ordinary(dest.parent,True)
    h.need(not dest.exists() and not dest.is_symlink(),"candidate ZIP already exists")
    names=[*entries,*extra]
    h.need(len(names)==len(set(names)) and len(set(n.casefold() for n in names))==len(names),"duplicate or aliased candidate ZIP path")
    for name in names:h.relative(name)
    expected={};h.need(sum(row["bytes"] for _,row in entries.values())+sum(len(raw) for raw in extra.values())<=MAX_ZIP,"candidate ZIP uncompressed cap")
    with zipfile.ZipFile(dest,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=3) as z:
        for name,(source,row) in sorted(entries.items()):
            h.need(h.file_identity(source)==row,"candidate ZIP source identity differs")
            info=zipfile.ZipInfo(name);info.compress_type=(zipfile.ZIP_STORED if name.endswith((".tar.xz",".tar.gz",".zip")) else zipfile.ZIP_DEFLATED);info.external_attr=0o100644<<16
            with source.open("rb") as src,z.open(info,"w",force_zip64=True) as dst:
                digest=hashlib.sha256();size=0
                while block:=src.read(1024**2):
                    size+=len(block);h.need(size<=row["bytes"],"candidate ZIP source grew")
                    digest.update(block);dst.write(block)
            h.need({"bytes":size,"sha256":digest.hexdigest()}==row,"candidate ZIP source changed")
            expected[name]=row
        for name,raw in sorted(extra.items()):
            h.need(name not in expected,"duplicate generated ZIP member")
            z.writestr(name,raw);expected[name]={"bytes":len(raw),"sha256":whole.sha(raw)}
    h.need(dest.stat().st_size<=MAX_ZIP,"candidate ZIP compressed cap")
    with zipfile.ZipFile(dest) as z:
        h.need(len(z.infolist())==len(expected) and set(z.namelist())==set(expected),"candidate ZIP membership differs")
        for row in z.infolist():
            with z.open(row) as stream:h.need(digest_zip_member(stream)==expected[row.filename],"candidate ZIP member differs")
    return h.file_identity(dest),expected


def stage_runtime_zip(root, runtime, run, companion_sha, output, toolchain_entries=None, public_notice_entries=None):
    rows=runtime["members"]
    h.need(h.file_identity(root/"out/build/config.h")==rows["out/build/config.h"],"staged FFmpeg config identity")
    check_runtime_config(whole.read(root/"out/build/config.h"))
    h.need(whole.read(root/"out/build/recipe.txt")== (run["recipe_revision"]+"\n").encode(),"staged recipe revision differs")
    names=runtime_names(rows)
    h.need(rows["out/runtime/libmpv-2.dll"]["sha256"]==runtime["runtime_binary_sha256"],"staged runtime binary bind")
    entries={n:(root/"out"/n,rows["out/"+n]) for n in names}
    if toolchain_entries is not None:
        h.need(set(toolchain_entries)=={"licenses/toolchain/"+n for n in (*tc.PINS,"same-image.json")} and not set(entries)&set(toolchain_entries),
               "toolchain notice entry coverage")
        entries.update(toolchain_entries)
    if public_notice_entries is not None:
        h.need("licenses/third-party/index.json" in public_notice_entries and all(n.startswith("licenses/third-party/") for n in public_notice_entries)
               and not set(entries)&set(public_notice_entries),"public source notice entry coverage")
        entries.update(public_notice_entries)
    manifest=whole.canonical({"schema":"windows-consumer-package-candidate-v1",**run,**h.NEGATIVE,
             "runtime_binary_sha256":runtime["runtime_binary_sha256"],"source_companion_index_sha256":companion_sha,
             "status":"LOCAL_CONSUMER_LAYOUT_ONLY","original_runtime_stage_sha256":h.file_identity(root/h.RUNTIME_RECEIPT)["sha256"]})
    checksum_rows={n:r["sha256"] for n,(_,r) in entries.items()}
    checksum_rows["build/consumer-candidate.json"]=whole.sha(manifest)
    checksums="".join(f"{digest}  ./{n}\n" for n,digest in sorted(checksum_rows.items())).encode("ascii")
    ident,_=write_zip(output,entries,{"build/consumer-candidate.json":manifest,"SHA256SUMS":checksums})
    return {"name":output.name,**ident,"checksums_sha256":whole.sha(checksums),"runtime_binary_sha256":runtime["runtime_binary_sha256"]}


def safe_source_link(row, rows):
    target=row["link_target"]
    if target is None:return
    def target_parts(text):
        h.need(text and not text.startswith("/") and "\\" not in text and not re.match(r"^[A-Za-z]:",text),"external source archive link")
        return text.split("/")
    implicit_dirs={p.as_posix() for n in rows for p in PurePosixPath(n).parents}|{"."}
    if row["type"]=="hardlink":
        parts=[]
        raw_parts=[x for x in target_parts(target) if x not in ("", ".")]
        for i,part in enumerate(raw_parts):
            if part in ("", "."):continue
            h.need(part!=".." and part.casefold() not in (".git",".svn",".hg"),"escaping or Git-admin source hardlink")
            parts.append(part);current="/".join(parts)
            if current in rows and i<len(raw_parts)-1:
                h.need(rows[current]["type"]=="directory","hardlink traverses non-directory")
        path="/".join(parts)
        h.need(path in rows and rows[path]["type"]=="file","unresolved source archive hardlink")
        return
    current=list(PurePosixPath(row["path"]).parent.parts)
    pending=target_parts(target);seen={row["path"]};steps=0
    while pending:
        steps+=1;h.need(steps<=256,"source symlink resolution bound")
        part=pending.pop(0)
        if part in ("", "."):continue
        if part=="..":
            h.need(bool(current),"escaping or Git-admin source link")
            current.pop();continue
        h.need(part.casefold() not in (".git",".svn",".hg"),"escaping or Git-admin source link")
        current.append(part);name="/".join(current)
        item=rows.get(name)
        if item and item["type"]=="symlink":
            h.need(name not in seen,"cyclic source archive link")
            seen.add(name);current.pop();pending=target_parts(item["link_target"])+pending
        elif pending:
            h.need((item and item["type"]=="directory") or (item is None and name in implicit_dirs),"source link traverses non-directory")
        else:
            h.need(item is not None or name in implicit_dirs,"unresolved source archive link")


def generated_omission_projection(witness):
    """Recognize only the two distinct, acquisition-verified generated roles."""
    autotools=witness.get("verified_regenerated_omissions",[])
    markers=witness.get("verified_meson_wrap_markers",[])
    locks=witness.get("verified_meson_wrap_lock",[])
    projection={}
    if autotools:
        h.need(lame_policy.valid_svn_witness(witness) and not markers and not locks,
               "unexpected regenerated Autotools witness role")
        projection["regenerated_autotools_omission"]={"recipe":"autoreconf -i",
            "svn_origin":witness["public_origin"],"svn_revision":witness["svn_revision"],"members":autotools}
    if markers:
        path=glib_policy.PREFIX+"/"+glib_policy.MESON_MARKER
        h.need(witness.get("stage")==glib_policy.STAGE and len(markers)==1 and not autotools,
               "unexpected generated Meson wrap marker role")
        marker=markers[0]
        h.need(marker["path"]==path and marker["type"]=="file" and marker["bytes"]==65
               and marker["link_target"] is None and marker["mode"]<=0o777 and marker["mode"]&0o111==0
               and {"path":path,"reason":"verified_meson_wrap_hash_marker","content_sha256":marker["content_sha256"]}
                   in witness["excluded"],"generated Meson wrap marker disposition differs")
        projection["generated_meson_wrap_marker_omission"]={"wrap_git_blob":witness["wrap_git_blob"],
            "wrap_archive_sha256":witness["wrap_archive_sha256"],"members":markers}
    if locks:
        h.need(witness.get("stage")==glib_policy.STAGE and len(locks)==1 and not autotools,
               "unexpected generated Meson directory lock role")
        lock=locks[0];digest=whole.sha(b"")
        h.need(lock["path"]==glib_policy.MESON_LOCK and lock["type"]=="file" and lock["bytes"]==0
               and lock["content_sha256"]==digest and lock["link_target"] is None and lock["mode"]<=0o777 and lock["mode"]&0o111==0
               and {"path":glib_policy.MESON_LOCK,"reason":"verified_meson_directory_lock","content_sha256":digest} in witness["excluded"],
               "generated Meson directory lock disposition differs")
        projection["generated_meson_wrap_lock_omission"]={"members":locks}
    return projection


def source_without_git(source,row,dest,witness, notice_capture=None):
    """Emit only exact acquisition-authenticated tracked source members."""
    verified_svn=lame_policy.valid_svn_witness(witness)
    h.need((verified_svn or (witness.get("schema")==public_policy.SCHEMA and witness.get("status")=="PINNED_PUBLIC_GIT_TRACKED_SELECTION"))
           and witness.get("source_rights_reviewed") is False and witness.get("complete_corresponding_source_verified") is False,
           "no pinned public Git/SVN source selection")
    expected={r["path"]:r for r in witness["selected"]}
    h.need(expected and len(expected)==len(witness["selected"]),"empty or duplicate tracked source selection")
    allowed=set(expected)|{p.as_posix() for name in expected for p in PurePosixPath(name).parents}
    for name,record in expected.items():
        h.need(record.get("type") in ("file","symlink"),"tracked source witness kind")
        public_policy.path_parts(name)
        h.need((not public_policy.secret_name(name) or public_policy.public_vendor_binding_for_witness(record,witness))
               and (not public_policy.archive_name(name,b"") or opus_policy.checkpoint_allowed(witness,name,record) or public_policy.public_vendor_archive_for_witness(record,witness)),"unreviewed sensitive or nested archive selection")
    h.ordinary(dest.parent,True)
    with lzma.open(dest,"xb",preset=1) as filtered:
        def check_source_content(name,head):
            h.need(not public_policy.archive_name(name,head) or opus_policy.checkpoint_allowed(witness,name,expected[name]) or public_policy.public_vendor_archive_for_witness(expected[name],witness),"unreviewed nested archive payload")
        notices,roots=notice_policy.selected_notices(witness) if notice_capture is not None else ({},{})
        captured={}
        old=archive.checked_manifest(source,row["sha256"],filtered_tar=filtered,allowed_paths=allowed,validate_content=check_source_content,
                                     capture_paths=set(notices) if notice_capture is not None else None,captured=captured if notice_capture is not None else None,
                                     capture_limit=notice_policy.stage_notice_limit(witness) if notice_capture is not None else notice_policy.MAX_STAGE_NOTICES,
                                     capture_prefixes=notice_policy.embedded_capture_prefixes(notices) if notice_capture is not None else None)
    observed={r["path"]:r for r in old["members"]}
    h.need(all(observed.get(name)==value for name,value in expected.items()),"tracked source acquisition bytes/mode differ from cache")
    generated_omissions=generated_omission_projection(witness)
    for record in witness.get("verified_unused_models",[])+[r for role in generated_omissions.values() for r in role["members"]]:
        h.need(observed.get(record["path"])==record,"omitted verified acquisition bytes differ from cache")
    if notice_capture is not None:
        notice_capture.update(source_roots=roots,files={name:(notice_policy.notice_bytes(captured[name],record),record) for name,record in notices.items()})
    actual=h.file_identity(dest);new=archive.checked_manifest(dest,actual["sha256"])
    wanted=[r for r in old["members"] if r["path"] in allowed]
    h.need(wanted and new["members"]==wanted and new["git_admin_member_count"]==0,"filtered source member equivalence differs")
    names={r["path"]:r for r in wanted}
    for r in wanted:
        h.need(r["mode"]<=0o777,"unsafe special source archive mode")
        h.need(r["path"] in expected or r["type"]=="directory","unselected source payload")
        safe_source_link(r,names)
        for parent in PurePosixPath(r["path"]).parents:
            if parent.as_posix() in names:h.need(names[parent.as_posix()]["type"]=="directory","source member below non-directory")
    excluded_paths={r["path"] for r in witness.get("excluded",[])}
    h.need(not excluded_paths&set(expected),"conflicting source witness disposition")
    def svn_admin(path):return verified_svn and path.split("/")[0]==".svn"
    unknown_rows=public_policy.unknown_acquisition_rows(old["members"],witness,verified_svn=verified_svn)
    unknown=len(unknown_rows)
    if unknown_rows:
        print(f"RF_UNKNOWN_ACQUISITION {witness['stage']} "+whole.canonical(public_policy.unknown_acquisition_diagnostic(unknown_rows)).decode("ascii").strip(),file=sys.stderr,flush=True)
    return {**generated_omissions,"original":old["archive"],"filtered":actual,"selected_member_manifest_sha256":new["member_manifest_sha256"],
            "members":len(wanted),"excluded_git_admin_members":old["git_admin_member_count"],"excluded_other_members":len(old["members"])-len(wanted)-old["git_admin_member_count"],"unknown_payload_member_count":unknown,
            **({"excluded_svn_admin_members":sum(svn_admin(r["path"]) for r in old["members"])} if verified_svn else {})}


def direct_source_tar(root, rows, name, dest, run):
    """Turn a bound direct CAS partition into an ordinary path/mode source TAR."""
    identity=rows[name];path=root/name
    h.need(h.file_identity(path)==identity,"direct source manifest identity")
    doc=direct_manifest.parse_manifest(whole.read(path,direct_manifest.MAX_MANIFEST),identity["sha256"])
    h.need(doc["recipe_revision"]==run["recipe_revision"] and doc["counts"]["symlinks"]==0,"direct archive ownership")
    expected=[];h.ordinary(dest.parent,True)
    partition=PurePosixPath(name).stem
    known_archives={}
    if partition==profile.ARCHIVE_PARTITION:
        known_archives={"sources/"+n:digest for n,_,_,digest in profile.WRAP_ASSETS}
        known_archives["sources/"+profile.CPP_ARCHIVE[0]]=profile.CPP_ARCHIVE[3]
    elif partition==profile.VENDOR_PARTITION:
        lock=[e for e in doc["entries"] if e["path"]=="recipes/Cargo.lock" and e["kind"]=="file"]
        h.need(len(lock)==1,"missing exact direct vendor Cargo.lock")
        lock_raw=whole.read(root/"blobs"/lock[0]["sha256"],128*1024)
        h.need(whole.sha(lock_raw)==lock[0]["sha256"],"direct vendor lock digest")
        plan=profile.material_plan(lock_raw)
        vendor=next(p for p in plan["partitions"] if p["name"]==profile.VENDOR_PARTITION)
        known_archives={"sources/"+r["name"]+"-"+r["version"]+".crate":r["sha256"] for r in vendor["crates"]}
    producer_files={"sources/producer/windows/candidate_source_scope_report.py","sources/producer/windows/relink_sdk.py","sources/producer/windows/relink_smoke.py","sources/producer/windows/relink_smoke.c","sources/producer/windows/public_source_notices.py","sources/producer/windows/toolchain_notices.py","sources/producer/build.sh","sources/producer/windows/ffmpeg-vulkan-portability-subset.patch",
                    "sources/producer/windows/fresh_whole_prefix.py","sources/producer/windows/direct_media_offline_adapter.py",
                    "sources/producer/windows/public_source_policy.py","sources/producer/windows/public-source-origin-pins.json",
                    "sources/producer/windows/special_source_policy.py","sources/producer/windows/glib_wrap_policy.py",
                    "sources/producer/windows/opus_model_policy.py","sources/producer/windows/opus_default_off.py","sources/producer/windows/lame_svn_policy.py",
                    "sources/producer/windows/lame-svn-source-pins.json",
                    "sources/producer/windows/consumer_package.py","sources/producer/windows/source_archive_member_manifest.py",
                    "sources/producer/windows/link_evidence.py","sources/producer/windows/archive_evidence.py",
                    "sources/producer/windows/candidate_manifest.py","sources/producer/windows/link_material_preservation.py"}
    # Exact executable producer/rebuild module closure; no unrelated scratch,
    # raw maps, credentials or private application files.
    producer_files.update({"sources/producer/.github/workflows/windows-whole-fresh-prefix.yml",
        "sources/producer/docs/experiments/workflows/build.sh","sources/producer/docs/experiments/workflows/windows.yml",
        *{"sources/producer/windows/"+name for name in (
        "whole_direct_runtime.py","whole_candidate_handoff.py","whole_stage_observer.py","whole_stage_provenance.py",
        "whole_source_notice_index.py","whole_export_monitor.py","direct_media_retained_driver.py","direct_media_retained_handoff.py",
        "direct_media_material_review.py","direct_media_profile.py","fresh_ffbuild_source_stage.py","fresh_ffbuild_component_host.py",
        "fresh_ffbuild_source_consumer.py","zlib_proof_boundary.py","fresh_ffbuild_iconv_guest.py","fresh_ffbuild_iconv_bootstrap.py",
        "fresh_ffbuild_iconv_recipe.py","fresh_ffbuild_iconv_diagnostics.py","fresh_libiconv_index.py","archive_compare.py",
        "staged_source_manifest.py","reviewed_candidate_scope.py")}})
    selected=[];selected_paths=set()
    for e in doc["entries"]:
        if e["kind"]!="file" or not (e["path"].startswith("sources/") or (partition==profile.VENDOR_PARTITION and e["path"]=="recipes/Cargo.lock")):continue
        if partition=="producer" and e["path"] not in producer_files:continue
        blob="blobs/"+e["sha256"];expected_row={"sha256":e["sha256"],"bytes":e["bytes"]}
        h.need(rows[blob]==expected_row and h.file_identity(root/blob)==expected_row,"direct source blob identity")
        with (root/blob).open("rb") as stream:head=stream.read(512)
        if public_policy.secret_name(e["path"]):continue
        if public_policy.archive_name(e["path"],head):
            if known_archives.get(e["path"])!=e["sha256"]:continue
        elif e["path"] in known_archives:h.need(known_archives[e["path"]]==e["sha256"],"direct fixed public archive checksum")
        selected.append(e);selected_paths.add(e["path"])
    h.need(selected and set(known_archives)<=selected_paths,"missing direct fixed public source subset")
    directory_paths={p.as_posix() for n in selected_paths for p in PurePosixPath(n).parents}
    entries=[e for e in doc["entries"] if e["path"] in selected_paths or (e["kind"]=="directory" and e["path"] in directory_paths)]
    with tarfile.open(dest,"x:xz",format=tarfile.PAX_FORMAT,preset=1) as z:
        for e in entries:
            member=tarfile.TarInfo(e["path"]);member.mode=e["mode"]
            if e["kind"]=="directory":
                member.type=tarfile.DIRTYPE;z.addfile(member)
                expected.append({"path":e["path"],"type":"directory","mode":e["mode"],"bytes":0,"content_sha256":None,"link_target":None})
            else:
                h.need(e["kind"]=="file","unsupported direct source kind")
                blob="blobs/"+e["sha256"];member.size=e["bytes"]
                with (root/blob).open("rb") as stream:z.addfile(member,stream)
                expected.append({"path":e["path"],"type":"file","mode":e["mode"],"bytes":e["bytes"],"content_sha256":e["sha256"],"link_target":None})
    output=h.file_identity(dest)
    actual=archive.checked_manifest(dest,output["sha256"])
    h.need(actual["members"]==expected and actual["git_admin_member_count"]==0,"direct source TAR manifest differs")
    return output


def stage_source_companion(root, graph, direct, runtime, output, run):
    """Explicit known public-acquisition roles only; never raw map/scratch/prefix."""
    stage=h.Stage(output)
    selected={};unresolved=[];notice_index={};notice_bytes_total=0
    source_rows=graph["members"]
    if relink.GME_PROOF in source_rows:
        role=relink.GME_PROOF;row=source_rows[role];path=root/"graph"/role
        h.need(h.file_identity(path)==row and source_rows["recipe/"+relink.GME_RECIPE]["sha256"]==relink.GME_EFFECTIVE_RECIPE_SHA,
               "GME exact profile stage/recipe identity")
        proof=h.read_json(path);inventories=[]
        for name in ("prefix-before.json","prefix-after.json"):
            role="prefix-inventory/"+name;inp=root/"graph"/role
            h.need(h.file_identity(inp)==source_rows[role],"GME prefix inventory stage identity")
            inventories.append(h.read_json(inp))
        h.need(all(proof.get(k)==v for k,v in run.items()) and relink.gme_proof(proof["archive_members"].encode("ascii"),*inventories)==proof["verified"],
               "GME retained profile differs")
        stage.add("rebuild/gme-lgpl-profile.json",path,row["sha256"],row["bytes"])
    if relink.PROOF in source_rows:
        role=relink.PROOF;row=source_rows[role]
        proof_path=root/"graph"/role
        h.need(h.file_identity(proof_path)==row,"replacement smoke stage identity")
        proof=h.read_json(proof_path)
        h.need(all(proof.get(k)==v for k,v in run.items()),"replacement smoke same-run identity")
        relink.verify_receipt({k:v for k,v in proof.items() if k not in run},runtime)
        stage.add("rebuild/relink-smoke.json",proof_path,row["sha256"],row["bytes"])
        material=h.read_json(root/"runtime/out/build/link-material-preservation.json")
        libraries=relink.selected_lgpl_archives(material,runtime["members"])
        sdk_root=root/"graph/rebuild-sdk"
        identity={"bytes":proof["sdk_export_index_bytes"],"sha256":proof["sdk_export_index_sha256"]}
        index,plan=sdk.verify_export(sdk_root,identity)
        roles=sdk.verify_portable_plan(plan,runtime)
        h.need(whole.sha(whole.canonical(plan))==proof["sdk_plan_sha256"],"clean SDK matching test plan")
        for name,row in index["members"].items():
            stage.add("rebuild/sdk/"+name,sdk_root/name,row["sha256"],row["bytes"])
        stage.add("rebuild/sdk/"+sdk.SDK_INDEX,sdk_root/sdk.SDK_INDEX,identity["sha256"],identity["bytes"])
        role_paths={}
        for key,row in plan["inputs"].items():
            target="rebuild/sdk/"+key
            stage.add(target,root/"runtime"/roles[key],row["sha256"],row["bytes"])
            role_paths[roles[key]]=target
        h.need(all(library["role"] in role_paths for library in libraries.values()),"uncombined archives outside clean SDK")
        h.bytes_member(stage,"rebuild/uncombined/index.json",whole.canonical({"schema":"windows-observed-uncombined-library-archives-v2",**run,
            "libraries":{name:{**{k:v for k,v in library.items() if k!="role"},"path":role_paths[library["role"]]} for name,library in sorted(libraries.items())},
            "complete_relink_rights_reviewed":False}))
    if tc.PROBE in source_rows:
        for role in (*[tc.ROOT+n for n in tc.PINS],tc.PROBE):
            row=source_rows[role]
            stage.add("producer/licenses/toolchain/"+role.removeprefix(tc.ROOT),root/"graph"/role,row["sha256"],row["bytes"])
    for name,row in sorted(source_rows.items()):
        if name.startswith("source-cache/") and name.endswith(".tar.xz"):
            witness_name="source-policy/"+PurePosixPath(name).name+".json"
            h.need(witness_name in source_rows,"missing acquisition public source subset witness")
            witness_path=root/"graph"/witness_name;witness_row=source_rows[witness_name]
            h.need(h.file_identity(witness_path)==witness_row,"public source witness stage integrity")
            witness=h.read_json(witness_path)
            match=whole.CACHE.fullmatch(".cache/downloads/"+PurePosixPath(name).name)
            h.need(match is not None and witness.get("stage")==match.group(1) and witness.get("download_command_sha256")==match.group(2),"source witness archive identity")
            if witness.get("status")!="PINNED_PUBLIC_GIT_TRACKED_SELECTION" and not lame_policy.valid_svn_witness(witness):
                unresolved.append({"source":name,"reason":"explicit_public_source_policy_missing"});continue
            if witness.get("generated_autotools_output_terms_reviewed") is False:
                h.need(lame_policy.valid_svn_witness(witness),"unexpected generated SVN source terms witness")
                # Exact regenerated Autotools files are rebuildable from the
                # pinned pristine SVN tree by the original autoreconf -i recipe.
                regenerated={r["path"]:(r["actual_bytes"],r["actual_sha256"]) for r in witness["generated_autotools_members"]}
                removed=[r for r in witness["selected"] if r["path"] in regenerated]
                h.need(len(removed)==len(regenerated) and all((r["bytes"],r["content_sha256"])==regenerated[r["path"]] for r in removed),
                       "LAME regenerated output disposition differs")
                witness={**witness,"selected":[r for r in witness["selected"] if r["path"] not in regenerated],
                         "excluded":witness["excluded"]+[{"path":r["path"],"reason":"verified_recipe_regenerates_autotools"} for r in removed],
                         "verified_regenerated_omissions":removed}
            if witness.get("public_model_checkpoint_terms_reviewed") is False:
                h.need(witness.get("stage")==opus_policy.STAGE and witness.get("model_source_sha256")==opus_policy.MODEL_ARCHIVE_SHA,
                       "unexpected model terms witness")
                if opus_profile.PROOF in source_rows:
                    h.need(source_rows["recipe/"+opus_policy.RECIPE]["sha256"]==opus_profile.EFFECTIVE_RECIPE_SHA,
                           "Opus effective recipe identity for model omission")
                    evidence={}
                    for role in (opus_profile.PROOF,"prefix-inventory/prefix-before.json","prefix-inventory/prefix-after.json"):
                        path=root/"graph"/role
                        h.need(h.file_identity(path)==source_rows[role],"Opus profile staged identity")
                        evidence[role]=h.read_json(path)
                    proof=evidence[opus_profile.PROOF];verified=proof["verified"]
                    h.need(opus_profile.verify(proof["marker"].encode("ascii"),proof["archive_members"].encode("ascii"),
                        verified["archive_sha256"],evidence["prefix-inventory/prefix-before.json"],
                        evidence["prefix-inventory/prefix-after.json"])==verified,"Opus retained profile differs")
                    witness=opus_profile.omit_unused_models(witness,verified)
                    stage.add(opus_profile.PROOF,root/"graph"/opus_profile.PROOF,source_rows[opus_profile.PROOF]["sha256"],source_rows[opus_profile.PROOF]["bytes"])
                else:
                    unresolved.append({"source":name,"reason":"public_model_checkpoint_terms_unreviewed"})
            if witness.get("unresolved_gitlinks"):
                unresolved.append({"source":name,"reason":"unacquired_public_gitlinks","gitlinks":witness["unresolved_gitlinks"]})
            if not witness.get("tracked_selection_complete") and witness.get("excluded"):
                unresolved.append({"source":name,"reason":"tracked_nested_or_sensitive_members_unreviewed"})
            dest=stage.root/name;dest.parent.mkdir(parents=True,exist_ok=True)
            captured={}
            record=source_without_git(root/"graph"/name,row,dest,witness,captured)
            notices=[]
            stage_notice_bytes=sum(len(raw) for raw,_ in captured["files"].values())
            print(f"RF_PUBLIC_NOTICE_STAGE {witness['stage']} count={len(captured['files'])} bytes={stage_notice_bytes} "
                  f"aggregate_bytes={notice_bytes_total+stage_notice_bytes}",file=sys.stderr,flush=True)
            for i,(path,(raw,info)) in enumerate(sorted(captured["files"].items()),1):
                notice_bytes_total+=len(raw);h.need(notice_bytes_total<=notice_policy.MAX_TOTAL,
                    f"{witness['stage']}: aggregate public notices byte cap ({notice_bytes_total}/{notice_policy.MAX_TOTAL})")
                target=f"licenses/third-party/{witness['stage']}/{i:04d}-{PurePosixPath(path).name}"
                if "embedded" in info:target+=".NOTICE.txt"
                h.bytes_member(stage,target,raw)
                notices.append({"path":target,"source_path":path,"source":info["source"],"source_root":info["root"],
                                "relative_path":info["relative_path"],"sha256":whole.sha(raw),"bytes":len(raw),
                                **({"embedded":info["embedded"]} if "embedded" in info else {})})
            notice_index[witness["stage"]]={"source_roots":captured["source_roots"],"notices":notices}
            record["acquisition_tracked_witness_sha256"]=witness_row["sha256"]
            record["omission_dispositions"]=[{"reason":r["reason"],"identity_sha256":whole.sha(whole.canonical(r))}
                                               for r in sorted(witness.get("excluded",[]),key=lambda x:x["path"])]
            if witness.get("verified_unused_models"):
                record["unused_model_profile"]={"model_source_url":witness["model_source_url"],
                    "model_source_sha256":witness["model_source_sha256"],"model_source_bytes":witness["model_source_bytes"],
                    "omitted_member_count":len(witness["verified_unused_models"]),"proof":source_rows[opus_profile.PROOF]}
            if witness.get("acquired_gitlinks"):
                record["acquired_gitlinks"]=witness["acquired_gitlinks"]
            if witness.get("recipe_overridden_gitlinks"):
                record["recipe_overridden_gitlinks"]=witness["recipe_overridden_gitlinks"]
                unresolved.append({"source":name,"reason":"recipe_override_parent_gitlink_not_acquired","gitlinks":witness["recipe_overridden_gitlinks"]})
            if witness.get("explicit_source_roots"):
                record["explicit_source_roots"]=witness["explicit_source_roots"]
                record["archive_root_relative"]=witness["archive_root_relative"]
            if record["unknown_payload_member_count"]:
                unresolved.append({"source":name,"reason":"untracked_acquisition_payload_unreviewed"})
            stage.rows[name]=record["filtered"];stage.total+=record["filtered"]["bytes"]
            h.need(stage.total<=stage.budget,"source companion byte bound")
            selected[name]=record
        elif (name.startswith("recipe/scripts.d/") and name.endswith(".sh")) or name in {"recipe/Dockerfile","recipe/download.sh","recipe/util/dl_functions.sh","recipe/util/run_stage.sh","recipe/util/vars.sh","recipe/generate.sh","original-graph.Dockerfile"} or (name.startswith("source-cache/rillframe-meta-") and name.endswith(".json")):
            stage.add(name,root/"graph"/name,row["sha256"],row["bytes"])
    h.need(len(selected|{x["source"]:None for x in unresolved})==graph["selected_graph_source_archives"],"source companion graph coverage accounting")
    # Materialize direct source roles into conventional TARs rather than
    # publish an opaque content store; include original manifests separately.
    direct_rows=direct["members"]
    expected_direct={"manifests/"+role+".json" for role in (*profile.PARTITIONS,"producer")}
    h.need({n for n in direct_rows if n.startswith("manifests/")}==expected_direct,"source companion direct manifest coverage")
    for name,row in sorted(direct_rows.items()):
        if name in expected_direct:
            stage.add("direct/"+name,root/"direct"/name,row["sha256"],row["bytes"])
            archive_name="direct/"+PurePosixPath(name).stem+".tar.xz"
            output_file=stage.root/archive_name
            item=direct_source_tar(root/"direct",direct_rows,name,output_file,run)
            stage.rows[archive_name]=item;stage.total+=item["bytes"]
            h.need(stage.total<=stage.budget,"source companion direct byte bound")
        elif name in {"adapter/"+x for x in h.OFFLINE_ADAPTER_ROLES}:
            stage.add("direct/"+name,root/"direct"/name,row["sha256"],row["bytes"])
    for name,row in sorted(runtime["members"].items()):
        if name.startswith("out/licenses/") or name in {"out/build/build.sh","out/build/config.h","out/build/mpv-build.patch","out/build/ffmpeg-vulkan-portability-subset.patch","out/build/build-offline.sh","out/build/forward-offline.patch","out/build/subrandr-offline.patch","out/runtime/LICENSE.LGPL"}:
            stage.add("producer/"+name[4:],root/"runtime"/name,row["sha256"],row["bytes"])
    h.bytes_member(stage,"licenses/third-party/index.json",whole.canonical({"schema":"windows-public-source-notice-bundle-v1",**run,"stages":notice_index,
                    "complete_notices_verified":False,"source_rights_reviewed":False}))
    if "rebuild/relink-smoke.json" in stage.rows:
        rebuild=Path(__file__).with_name("REBUILD-WINDOWS-CONSUMER.md").read_bytes()
        h.bytes_member(stage,"rebuild/README.md",rebuild)
    h.bytes_member(stage,"README.txt",b"""Windows media runtime source companion candidate

Extract all numbered source ZIP parts into one directory (no runtime installation).
source-companion-index.json binds original acquisition and filtered source identities.
source-cache/*.tar.xz preserve only acquisition-witnessed selected Git/locked-vendor
source bytes; unknown and nested/sensitive material remains unresolved.
recipe/ records selected original/effective build inputs.
direct/*.tar.xz are ordinary selected public-source path/mode trees reconstructed
from exact retained source blobs; original direct manifests and fixed adapter are included.
producer/ contains observed source snapshots, direct notices, configuration/patches.
This is not a complete-source or license/rights/relink approval. Exact Git-admin
reconstitution, generated inputs, base toolchain source and a successful independent
source rebuild/relink have not been verified. Do not publish or update client locks.
""")
    linked_roles=[]
    resource_proof=runtime.get("mpv_resource_proof")
    if resource_proof is not None:
        h.need("stage-observer/resolution.json" in source_rows and "rebuild/relink-smoke.json" in stage.rows and scope_report.RESOURCE_SDK in plan["inputs"],
               "resource actual independently exercised SDK input absent")
        scope_report.validate_resource_proof(resource_proof,run,object_identity=plan["inputs"][scope_report.RESOURCE_SDK],
                                            archive_identity=runtime["members"]["out/sources/mpv.tar.gz"])
        h.need(h.file_identity(root/"runtime"/scope_report.RESOURCE_MEMBER)==resource_proof["object"],"resource actual retained object changed")
    if "stage-observer/resolution.json" in source_rows:
        observed={}
        for role in ("stage-observer/stage-plan.json","stage-observer/resolution.json"):
            path=root/"graph"/role
            h.need(h.file_identity(path)==source_rows[role],"actual linked component projection source identity")
            observed[role]=h.read_json(path)
        material_path=root/"runtime/out/build/link-material-preservation.json"
        h.need(h.file_identity(material_path)==runtime["members"]["out/build/link-material-preservation.json"],"actual linked component projection material identity")
        linked_roles=scope_report.actual_roles(observed["stage-observer/stage-plan.json"],observed["stage-observer/resolution.json"],h.read_json(material_path),
                                             resource_proof=resource_proof,run=run)
    receipt=stage.receipt("source-companion-index.json",{"schema":"windows-source-companion-candidate-v1",**run,**h.NEGATIVE,
             "actual_linked_component_roles":linked_roles,"mpv_resource_proof":resource_proof,
             "mpv_resource_diagnostic":runtime.get("mpv_resource_diagnostic"),
             "status":"LOCAL_FILTERED_SOURCE_ASSEMBLY_NOT_COMPLETENESS","source_cache_selection":selected,
             "unresolved_source_policy":unresolved,"public_source_policy_complete":False,
             "base_toolchain_full_source_verified":False,"bytes_uploaded":False})
    return stage,receipt


def stage_source_zip_parts(stage, receipt, dest, version):
    h.need(whole.VERSION.fullmatch(version),"source package version")
    # GitHub release asset limit is 2 GiB each. Bound by *uncompressed* size,
    # leaving margin for ZIP overhead and the shared source index.
    groups=[];entries={};total=0
    for name,row in sorted(stage.rows.items()):
        h.need(row["bytes"]<=MAX_ZIP-32*1024**2,"single source member exceeds release asset cap")
        if total+row["bytes"]>MAX_ZIP-32*1024**2:
            groups.append(entries);entries={};total=0
        entries[name]=(stage.root/name,row);total+=row["bytes"]
    if entries:groups.append(entries)
    h.need(0<len(groups)<=16,"source ZIP part count")
    index=whole.read(stage.root/"source-companion-index.json")
    h.need(index==whole.canonical(receipt),"source companion receipt changed")
    index_sha=whole.sha(index)
    results=[]
    for i,entries in enumerate(groups,1):
        path=dest/f"rillframe-media-windows-x64-{version}-source-{i:02d}.zip"
        checksum_rows={n:r["sha256"] for n,(_,r) in entries.items()}
        if i==1:checksum_rows["source-companion-index.json"]=index_sha
        checksums="".join(f"{digest}  ./{n}\n" for n,digest in sorted(checksum_rows.items())).encode("ascii")
        ident,_=write_zip(path,entries,{"SHA256SUMS":checksums,**({"source-companion-index.json":index} if i==1 else {})})
        results.append({"name":path.name,**ident,"checksums_sha256":whole.sha(checksums)})
    return {"index_sha256":index_sha,"parts":results}


def stage_consumer_candidate(root,result,output,scratch,env):
    """Call only after original local handoff verification in the same owned job."""
    run=h.same_run(env,result["fresh_local_image_id"])
    h.need(all(result.get(k)==v for k,v in run.items()) and all(result.get(k) is False for k in h.NEGATIVE)
           and result["runtime_build_network_none"] is True,"unexpected local candidate identity")
    frozen=whole.read(root/"local-handoff.json")
    h.need(frozen==whole.canonical(result),"local candidate receipt differs")
    stage_receipts={}
    for part,receipt,key in (("runtime",h.RUNTIME_RECEIPT,"runtime_stage_sha256"),
                             ("graph",h.FINAL_RECEIPT,"graph_stage_sha256"),
                             ("direct",h.DIRECT_INPUT_RECEIPT,"direct_input_stage_sha256")):
        path=root/part/receipt
        h.need(h.file_identity(path)["sha256"]==result[key],"candidate original stage digest differs")
        stage_receipts[part]=h.read_json(path)
    graph_rows=stage_receipts["graph"]["members"]
    h.need(tc.PROBE in graph_rows,"missing same-image toolchain notice proof")
    probe_path=root/"graph"/tc.PROBE
    h.need(h.file_identity(probe_path)==graph_rows[tc.PROBE],"toolchain same-image receipt identity")
    proof=h.read_json(probe_path)
    material_path=root/"runtime/out/build/link-material-preservation.json"
    h.need(h.file_identity(material_path)==stage_receipts["runtime"]["members"]["out/build/link-material-preservation.json"],
           "toolchain actual material receipt changed")
    material=h.read_json(material_path)
    h.need(all(proof.get(k)==v for k,v in run.items()) and tc.verify_probe(proof["probe"].encode("ascii"),material)==proof["verified"]
           and proof["pinned_base_image"]==whole.BASE,"toolchain same-image proof changed")
    h.need(tc.notice_rows(root/"graph"/tc.ROOT)==proof["notices"],"toolchain public texts differ")
    toolchain_entries={"licenses/toolchain/"+role.removeprefix(tc.ROOT):(root/"graph"/role,graph_rows[role])
                       for role in (*[tc.ROOT+n for n in tc.PINS],tc.PROBE)}
    h.ordinary(output.parent,True);output.mkdir();h.ordinary(output,True)
    stage,receipt=stage_source_companion(root,stage_receipts["graph"],stage_receipts["direct"],stage_receipts["runtime"],scratch,run)
    public_notice_entries={n:(stage.root/n,row) for n,row in stage.rows.items() if n.startswith("licenses/third-party/")}
    source=stage_source_zip_parts(stage,receipt,output,run["candidate_version"])
    if receipt["actual_linked_component_roles"]:
        notice_index=h.read_json(stage.root/"licenses/third-party/index.json")
        report=scope_report.review_report(receipt,notice_index,receipt["actual_linked_component_roles"],run)
        destination=output.parent/scope_report.REPORT
        with destination.open("xb") as stream:stream.write(report)
    runtime=stage_runtime_zip(root/"runtime",stage_receipts["runtime"],run,source["index_sha256"],
                              output/f"rillframe-media-windows-x64-{run['candidate_version']}.zip",toolchain_entries,public_notice_entries)
    manifest={"schema":"windows-consumer-candidate-package-set-v1",**run,**h.NEGATIVE,"status":"LOCAL_CONSUMER_LAYOUT_AND_FILTERED_SOURCE_ONLY",
              "runtime":runtime,"source":source,"bytes_uploaded":False,"base_toolchain_full_source_verified":False,"public_source_policy_complete":False}
    whole.write(output/"package-set.json",manifest)
    h.need(whole.read(root/"local-handoff.json")==frozen,"candidate receipt changed during packaging")
    return manifest


def verify_package_set(output, env):
    """Rehash fixed local candidate assets; not authority to upload them."""
    h.ordinary(output,True)
    raw=whole.read(output/"package-set.json",64*1024)
    doc=json.loads(raw,object_pairs_hook=whole.unique_json_object)
    run=h.same_run(env,doc["fresh_local_image_id"])
    fields={"schema","status",*run,*h.NEGATIVE,"runtime","source","bytes_uploaded","base_toolchain_full_source_verified","public_source_policy_complete"}
    h.need(set(doc)==fields and raw==whole.canonical(doc) and all(doc.get(k)==v for k,v in run.items())
           and doc.get("schema")=="windows-consumer-candidate-package-set-v1"
           and doc.get("status")=="LOCAL_CONSUMER_LAYOUT_AND_FILTERED_SOURCE_ONLY"
           and all(doc.get(k) is False for k in h.NEGATIVE)
           and doc.get("bytes_uploaded") is False and doc.get("base_toolchain_full_source_verified") is False and doc.get("public_source_policy_complete") is False,"candidate package-set identity")
    prefix=f"rillframe-media-windows-x64-{run['candidate_version']}"
    runtime=doc["runtime"];source=doc["source"]
    h.need(set(source)=={"index_sha256","parts"} and type(source["parts"]) is list and 0<len(source["parts"])<=16
           and whole.SHA.fullmatch(source["index_sha256"]),"candidate package source parts")
    names=[prefix+".zip",*(prefix+f"-source-{i:02d}.zip" for i in range(1,len(source["parts"])+1))]
    rows=[runtime,*source["parts"]]
    h.need([r["name"] for r in rows]==names and {p.name for p in output.iterdir()}==set(names)|{"package-set.json"},"candidate upload membership")
    for i,r in enumerate(rows):
        fields={"name","bytes","sha256","checksums_sha256"}|({"runtime_binary_sha256"} if i==0 else set())
        h.need(set(r)==fields,"candidate asset record shape")
        h.need(type(r["bytes"]) is int and 0<r["bytes"]<=MAX_ZIP and whole.SHA.fullmatch(r["sha256"])
               and whole.SHA.fullmatch(r["checksums_sha256"]),"candidate asset identity shape")
        h.need(h.file_identity(output/r["name"])=={k:r[k] for k in ("bytes","sha256")},"candidate upload asset differs")
    with zipfile.ZipFile(output/runtime["name"]) as z:
        names=z.namelist();expected={*runtime_names({"out/"+n:{} for n in names}),"SHA256SUMS","build/consumer-candidate.json"}
        h.need(len(names)==len(expected) and set(names)==expected,"runtime candidate upload ZIP membership")
        h.need(z.getinfo("SHA256SUMS").file_size<=whole.MAX_META and whole.sha(z.read("SHA256SUMS"))==runtime["checksums_sha256"],"runtime candidate checksum identity")
    source_names=set();source_index=None
    for i,row in enumerate(source["parts"]):
        with zipfile.ZipFile(output/row["name"]) as z:
            names=z.namelist();h.need(len(names)==len(set(names)) and "SHA256SUMS" in names,"source part duplicate or missing manifest")
            h.need(z.getinfo("SHA256SUMS").file_size<=whole.MAX_META and whole.sha(z.read("SHA256SUMS"))==row["checksums_sha256"],"source part checksum identity")
            if i==0:
                h.need("source-companion-index.json" in names and z.getinfo("source-companion-index.json").file_size<=whole.MAX_META,"missing bounded source index")
                index=z.read("source-companion-index.json")
                h.need(whole.sha(index)==source["index_sha256"],"source index digest differs")
                source_index=json.loads(index,object_pairs_hook=whole.unique_json_object)
                h.need(source_index.get("schema")=="windows-source-companion-candidate-v1" and all(source_index.get(k)==v for k,v in run.items())
                       and all(source_index.get(k) is False for k in h.NEGATIVE),"source index identity")
            else:h.need("source-companion-index.json" not in names,"duplicate source index")
            part=set(names)-{"SHA256SUMS","source-companion-index.json"}
            h.need(not source_names&part,"duplicate source part member");source_names.update(part)
    h.need(source_names==set(source_index["members"]),"source part member coverage differs")
    return doc


if __name__=="__main__":
    args=sys.argv[1:];work,temp=whole.hosted(os.environ)
    if args==["verify-reviewed-scope-request"]:
        import reviewed_candidate_scope as review
        review.load_review(work,os.environ)
        print("Reviewed candidate scope request identity verified; no egress yet")
    elif args in (["verify-local-package-set"],["verify-reviewed-public-package-set"]):
        output=temp/f"rillframe-windows-consumer-{os.environ['RILLFRAME_CANDIDATE_VERSION']}-{os.environ['GITHUB_SHA']}"
        package=verify_package_set(output,os.environ)
        if args==["verify-reviewed-public-package-set"]:
            import reviewed_candidate_scope as review
            scope=review.load_review(work,os.environ)
            review.verify_public_package(output,os.environ,scope,package)
            print("Verified exact ordinary candidate assets against reviewed public scope; no formal release claim")
        else:print("Verified local candidate package assets; no egress performed")
    else:raise SystemExit("unsupported candidate package operation")
