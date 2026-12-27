"""Explicit reviewed public candidate distribution scope (no default approval).

A scope decision is a checked-in reviewer artifact tied to a candidate version,
exact pin bytes, specific known omitted source roles and a replacement/source
route. No unknown omitted acquisition payload can be approved by this gate.
"""
from pathlib import Path
import re
import zipfile

import fresh_whole_prefix as whole
import whole_candidate_handoff as h

SCOPE_PATH="windows/reviewed-public-candidate-scope.json"
PINS_PATH="windows/public-source-origin-pins.json"
SCHEMA="windows-reviewed-public-candidate-scope-v1"
# Regenerable or explicit unused/pruned roles can be reviewed by stage/reason.
# Any other omission requires its exact member-path SHA and stage-specific review.
CATEGORY_REVIEWABLE={"recipe_removed","pinned_build_recipe_regenerates_autotools",
                     "verified_recipe_regenerates_autotools","verified_unused_default_off_model",
                     "verified_unused_default_off_model_archive","known_autoreconf_output_missing_after_acquisition",
                     "known_autoreconf_generated_link","known_autoreconf_temporary_backup",
                     "known_autoreconf_temporary_cache"}

def check_scope(scope,version,pins_sha):
    h.need(set(scope)=={"schema","candidate_version","source_pins_sha256","review_status","source_and_notice_scope_reviewed",
                        "required_corresponding_source_reviewed","replacement_or_relink_route_reviewed",
                        "source_replacement_route","reviewed_omission_categories","reviewed_exact_omissions",
                        "reviewed_notice_absence_stages"} and scope["schema"]==SCHEMA
           and scope["candidate_version"]==version and scope["source_pins_sha256"]==pins_sha
           and scope["review_status"]=="INDEPENDENT_SCOPE_REVIEWED" and all(scope[k] is True for k in
              ("source_and_notice_scope_reviewed","required_corresponding_source_reviewed","replacement_or_relink_route_reviewed")),
           "missing reviewed candidate distribution scope")
    h.need(isinstance(scope["source_replacement_route"],str) and 40<=len(scope["source_replacement_route"])<=8192,
           "missing documented reviewed source replacement/relink route")
    cats=scope["reviewed_omission_categories"];exact=scope["reviewed_exact_omissions"];notice=scope["reviewed_notice_absence_stages"]
    h.need(type(cats) is dict and type(exact) is dict and type(notice) is list and len(cats)<=90 and len(exact)<=90 and len(notice)==len(set(notice)),
           "invalid reviewed source omission roles")
    for stage,items in cats.items():
        h.need(type(stage) is str and type(items) is list and len(items)==len(set(items)) and set(items)<=CATEGORY_REVIEWABLE,
               "unreviewed omission category")
    for stage,items in exact.items():
        h.need(type(stage) is str and type(items) is list and len(items)<=4096 and len(items)==len(set(items))
               and all(whole.SHA.fullmatch(item) for item in items),"invalid reviewed exact omission identity")
    return scope

def load_review(work,env):
    path=work/SCOPE_PATH
    expected=env.get("RILLFRAME_REVIEWED_SCOPE_SHA256","")
    h.need(whole.SHA.fullmatch(expected) and path.is_file(),"reviewed candidate scope must be explicitly provided")
    raw=whole.read(path,512*1024)
    h.need(whole.sha(raw)==expected and raw==whole.cmd(["git","-C",str(work),"show","HEAD:"+SCOPE_PATH],capture=True),
           "reviewed candidate scope changed")
    pins=whole.read(work/PINS_PATH)
    scope=h.read_json(path,512*1024)
    return check_scope(scope,env["RILLFRAME_CANDIDATE_VERSION"],whole.sha(pins))

def omission_id(role):
    return whole.sha(whole.canonical(role))

def verify_public_scope(scope,index,notices,run):
    selected=index["source_cache_selection"]
    h.need(len(selected)==90 and len(notices["stages"])==90 and all(notices.get(k)==v for k,v in run.items()),
           "candidate notice/source strategy coverage")
    seen=set()
    for source,record in selected.items():
        match=whole.CACHE.fullmatch(".cache/downloads/"+Path(source).name)
        h.need(match is not None and match.group(1) not in seen,"candidate source stage identity")
        stage=match.group(1);seen.add(stage)
        h.need(record["unknown_payload_member_count"]==0,f"{stage}: {record['unknown_payload_member_count']} unknown source acquisition payload member(s) may be required; candidate egress blocked")
        h.need(stage in notices["stages"] and notices["stages"][stage]["source_roots"],"candidate public source locator absent")
        h.need(notices["stages"][stage]["notices"] or stage in scope["reviewed_notice_absence_stages"],
               f"{stage}: candidate stage missing reviewed notice")
        cats=set(scope["reviewed_omission_categories"].get(stage,[]))
        exact=set(scope["reviewed_exact_omissions"].get(stage,[]))
        for omitted in record["omission_dispositions"]:
            h.need(omitted["reason"] in cats or omitted["identity_sha256"] in exact,
                   f"{stage}: unreviewed source omission {omitted['reason']} {omitted['identity_sha256']}; egress blocked")
        if stage=="50-libopus":
            h.need(record.get("unused_model_profile",{}).get("omitted_member_count")==30,
                   "candidate Opus default-off proof absent")
    h.need(seen==set(notices["stages"]) and set(scope["reviewed_notice_absence_stages"])<=seen
           and set(scope["reviewed_omission_categories"])<=seen and set(scope["reviewed_exact_omissions"])<=seen,
           "candidate reviewed source scope differs")
    for row in index["unresolved_source_policy"]:
        match=whole.CACHE.fullmatch(".cache/downloads/"+Path(row["source"]).name)
        h.need(match is not None and match.group(1) in seen,"candidate unresolved source stage identity")
        # General incomplete-tracked summary is allowed only after the exact
        # underlying member omissions above were individually reviewed.
        if row["reason"]=="tracked_nested_or_sensitive_members_unreviewed":
            h.need(selected[row["source"]]["omission_dispositions"],"unclassified tracked source omission")
        else:
            h.need(omission_id(row) in scope["reviewed_exact_omissions"].get(match.group(1),[]),
                   f"{match.group(1)}: unreviewed unresolved source/rebuild role {row['reason']} {omission_id(row)}")
    h.need({"rebuild/relink-smoke.json","rebuild/uncombined/index.json","rebuild/gme-lgpl-profile.json"}<=set(index["members"]),
           "candidate mandatory same-run relink/GME/uncombined archive receipts absent")
    h.need(index.get("complete_corresponding_source_verified") is False and notices.get("complete_notices_verified") is False,
           "candidate scope must not fabricate source/relink completeness")

def digest_zip(z,name):
    import hashlib
    digest=hashlib.sha256();size=0
    with z.open(name) as stream:
        while block:=stream.read(1024*1024):
            size+=len(block);digest.update(block)
    return {"bytes":size,"sha256":digest.hexdigest()}

def verify_public_package(output,env,scope,package):
    run=h.same_run(env,package["fresh_local_image_id"])
    source=package["source"]
    with zipfile.ZipFile(output/source["parts"][0]["name"]) as z:
        index=whole.json.loads(z.read("source-companion-index.json"),object_pairs_hook=whole.unique_json_object)
    def source_json(name):
        found=[]
        for part in source["parts"]:
            with zipfile.ZipFile(output/part["name"]) as z:
                if name in z.namelist():
                    h.need(z.getinfo(name).file_size<=1024*1024,"candidate rebuild receipt size")
                    raw=z.read(name)
                    h.need(index["members"][name]=={"bytes":len(raw),"sha256":whole.sha(raw)},"candidate rebuild receipt identity")
                    found.append(whole.json.loads(raw,object_pairs_hook=whole.unique_json_object))
        h.need(len(found)==1,"candidate mandatory rebuild receipt coverage")
        return found[0]
    smoke=source_json("rebuild/relink-smoke.json");uncombined=source_json("rebuild/uncombined/index.json")
    gme=source_json("rebuild/gme-lgpl-profile.json")
    import relink_smoke as relink
    for receipt in (smoke,uncombined,gme):
        h.need(all(receipt.get(k)==v for k,v in run.items()),"candidate representative rebuild receipt run mismatch")
    h.need(smoke["schema"]=="windows-libavutil-relink-smoke-v1" and smoke["original_runtime_sha256"]==package["runtime"]["runtime_binary_sha256"]
           and smoke["baseline"]["api_version"]==smoke["replacement"]["api_version"] and smoke["baseline"]["modified_marker"] is False
           and smoke["replacement"]["modified_marker"] is True and all(item["synthetic_pcm_decoded"] is True and item["eof"] is True for item in (smoke["baseline"],smoke["replacement"]))
           and smoke["served_source_member_verified"] is True and smoke["full_companion_only_rebuild_verified"] is False
           and smoke["test_dll_uploaded"] is False and gme["verified"]["gpl_mame_member_absent"] is True,
           "candidate representative replacement/GME validation")
    libraries=uncombined["libraries"]
    h.need(relink.FFMPEG_ARCHIVES<=set(libraries)<=relink.FFMPEG_ARCHIVES|relink.OTHER_LGPL_ARCHIVES and
           libraries["libavutil.a"]["sha256"]==smoke["original_archive_sha256"],"candidate ordinary uncombined library coverage")
    for name,row in libraries.items():
        h.need(index["members"]["rebuild/uncombined/"+name]==row,"candidate exact uncombined archive identity")
    with zipfile.ZipFile(output/package["runtime"]["name"]) as z:
        ffmpeg_row=digest_zip(z,"sources/ffmpeg.tar.gz")
        h.need(ffmpeg_row["sha256"]==smoke["served_source_archive_sha256"],"candidate served FFmpeg source/replacement binding")
        path="licenses/third-party/index.json"
        notice_raw=z.read(path)
        notices=whole.json.loads(notice_raw,object_pairs_hook=whole.unique_json_object)
        h.need(index["members"][path]=={"bytes":len(notice_raw),"sha256":whole.sha(notice_raw)}
               and "licenses/toolchain/same-image.json" in z.namelist(),"candidate mandatory notice proof")
        expected={path}
        for stage in notices["stages"].values():
            for row in stage["notices"]:
                name=row["path"];expected.add(name)
                raw=z.read(name)
                h.need(0<len(raw)<=256*1024 and len(raw)==row["bytes"] and whole.sha(raw)==row["sha256"]
                       and index["members"][name]=={"bytes":len(raw),"sha256":whole.sha(raw)},"candidate exact source/runtime notice identity")
        h.need({n for n in z.namelist() if n.startswith("licenses/third-party/")}==expected,"candidate extra public notice material")
    verify_public_scope(scope,index,notices,run)
    return True
