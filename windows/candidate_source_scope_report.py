"""Bounded same-run reviewer projection: source-role IDs, never raw map paths."""
from pathlib import PurePosixPath
import re
import fresh_whole_prefix as whole
import whole_candidate_handoff as h

REPORT="candidate-source-scope-review.json"
MAX_REPORT=2*1024**2
DIRECT_LIBS={
    "libavcodec.a":"ffmpeg","libavdevice.a":"ffmpeg","libavfilter.a":"ffmpeg","libavformat.a":"ffmpeg",
    "libavutil.a":"ffmpeg","libswresample.a":"ffmpeg","libswscale.a":"ffmpeg",
    "libluajit-5.1.a":"LuaJIT","libluajit.a":"LuaJIT","libarchive.a":"libarchive","libsixel.a":"libsixel",
    "libuchardet.a":"uchardet","libsubrandr.a":"subrandr","libmujs.a":"mujs"}

def safe_archive_name(path):
    name=PurePosixPath(path).name
    return name if re.fullmatch(r"[A-Za-z0-9_.+-]+\.a",name,re.I) else None

def actual_roles(plan,resolution,material):
    desc={d["ordinal"]:d for d in plan}
    material_rows={r["path"]:r for r in material["materials"]}
    h.need(len(material_rows)==len(material["materials"]) and {r["path"] for r in resolution["materials"]}==set(material_rows),
           "candidate actual linked material role coverage")
    result={}
    for row in resolution["materials"]:
        path=row["path"];actual=material_rows[path];status=row["status"];domain=row["domain"]
        h.need(row["sha256"]==actual["sha256"] and row["bytes"]==actual["bytes"] and domain==actual["domain"],
               "candidate actual linked material role identity")
        candidates=[]
        for ordinal in row["candidate_stage_ordinals"]:
            d=desc[ordinal]
            if d["source"] is not None:candidates.append(PurePosixPath(d["recipe"]).stem)
        name=safe_archive_name(path);role=None;source_state="unresolved_required_source"
        if domain=="opaque_ffbuild_prefix" and status=="unique_observed_stage_output" and len(candidates)==1:
            role="stage:"+candidates[0];source_state="observed_stage_public_source_selection_review_required"
        elif domain=="opaque_ffbuild_prefix" and status=="runtime_overlay_added_or_changed" and name in DIRECT_LIBS:
            role="direct:"+DIRECT_LIBS[name];source_state="direct_pinned_source_route_review_required"
        elif domain=="direct_build":
            if name in DIRECT_LIBS:role="direct:"+DIRECT_LIBS[name]
            elif not name and PurePosixPath(path).is_relative_to("/work/producer/work/mpv/build/libmpv-2.dll.p"):role="direct:mpv-objects"
            if role:source_state="direct_pinned_source_route_review_required"
        elif domain=="cross_toolchain":
            tool_name=PurePosixPath(path).name
            if re.fullmatch(r"[A-Za-z0-9_.+-]+\.(?:o|obj|a)",tool_name,re.I):
                role="toolchain:"+tool_name
                source_state="pinned_toolchain_release_source_exception_review_required"
        # Group actual linked material at component/source-role granularity;
        # exact material identities remain locally verified, not raw path export.
        detail={"domain":domain,"ownership_status":status,"source_role":role,"archive_name":name,"candidate_stages":sorted(set(candidates)),
                "required_source_status":source_state}
        key=whole.sha(whole.canonical(detail));out=result.setdefault(key,{**detail,"role_id":key,"materials":0,"selected_member_records":0,"load_records":0})
        out["materials"]+=1;out["selected_member_records"]+=actual["selected_member_records"];out["load_records"]+=actual["load_records"]
    h.need(len(result)<=512 and sum(r["materials"] for r in result.values())==len(material_rows),"candidate bounded linked component report")
    return sorted(result.values(),key=lambda r:r["role_id"])

def root_notice_id(stage,root,locator):
    return whole.sha(whole.canonical({"stage":stage,"root":root,"source":locator}))

def review_report(index,notices,linked,run):
    stages={}
    for source,row in index["source_cache_selection"].items():
        match=whole.CACHE.fullmatch(".cache/downloads/"+PurePosixPath(source).name)
        h.need(match is not None,"candidate source role report stage")
        name=match.group(1);notice=notices["stages"][name]
        roots=[{"origin":r["origin"],"revision":r["revision"],"kind":r["kind"],"source_root":p,"notice_absence_identity_sha256":root_notice_id(name,p,r),
                "notice_count":sum(n["source_root"]==p for n in notice["notices"])} for p,r in sorted(notice["source_roots"].items())]
        stages[name]={"notice_count":len(notice["notices"]),"source_root_status":roots,
                      "unknown_payload_member_count":row["unknown_payload_member_count"],
                      "omissions":row["omission_dispositions"],"required_source_status":"unresolved_required_source" if row["unknown_payload_member_count"] else "review_required"}
    unresolved=[{"stage":whole.CACHE.fullmatch(".cache/downloads/"+PurePosixPath(r["source"]).name).group(1),
                 "reason":r["reason"],"role_id":whole.sha(whole.canonical(r))} for r in index["unresolved_source_policy"]]
    report={"schema":"windows-candidate-source-scope-review-v1",**run,"stages":stages,"unresolved_source_roles":unresolved,
            "actual_linked_component_roles":linked,"source_and_notice_scope_reviewed":False,"complete_corresponding_source_verified":False,
            "release_authorized":False}
    raw=whole.canonical(report);h.need(0<len(raw)<=MAX_REPORT,"candidate scope report byte bound")
    return raw
