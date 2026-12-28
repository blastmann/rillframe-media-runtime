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
import public_source_notices as notice_policy

SCOPE_PATH="windows/reviewed-public-candidate-scope.json"
PINS_PATH="windows/public-source-origin-pins.json"
SCHEMA="windows-reviewed-public-candidate-scope-v2"
# Regenerable or explicit unused/pruned roles can be reviewed by stage/reason.
# Any other omission requires its exact member-path SHA and stage-specific review.
CATEGORY_REVIEWABLE={"recipe_removed","pinned_build_recipe_regenerates_autotools",
                     "verified_recipe_regenerates_autotools","verified_unused_default_off_model",
                     "verified_unused_default_off_model_archive","known_autoreconf_output_missing_after_acquisition",
                     "known_autoreconf_generated_link","known_autoreconf_temporary_backup",
                     "known_autoreconf_temporary_cache"}

def reviewed_tree_sha(work,revision,*,require_scope=False):
    """Hash the immutable complete producer tree, excluding exactly the scope blob.

    NUL-delimited Git tree records retain modes, blob/tree/gitlink identities
    and literal paths. No text normalization or partial directory allowlist.
    """
    h.need(whole.HEX.fullmatch(revision),"reviewed producer revision identity")
    listing=whole.cmd(["git","-C",str(work),"ls-tree","-r","-z","--full-tree",revision],capture=True)
    h.need(listing.endswith(b"\0"),"reviewed producer tree listing shape")
    selected=[];scope_count=0;seen=set()
    for row in listing[:-1].split(b"\0"):
        meta,sep,path=row.partition(b"\t")
        h.need(sep and path and path not in seen and re.fullmatch(rb"(100644|100755|120000|160000) (blob|commit) [0-9a-f]{40}",meta),
               "reviewed producer tree member identity")
        seen.add(path)
        if path==SCOPE_PATH.encode("ascii"):
            h.need(meta.startswith(b"100644 blob "),"reviewed scope must be an ordinary non-executable tracked file")
            scope_count+=1
        else:selected.append(row+b"\0")
    h.need(selected and scope_count in (0,1) and (not require_scope or scope_count==1),"reviewed producer tree/scope coverage")
    return whole.sha(b"".join(selected))

def check_scope(scope,version,pins_sha,producer_tree_sha):
    h.need(set(scope)=={"schema","candidate_version","source_pins_sha256","reviewed_producer_tree_sha256","review_status","source_and_notice_scope_reviewed",
                        "required_corresponding_source_reviewed","replacement_or_relink_route_reviewed",
                        "source_replacement_route","reviewed_omission_categories","reviewed_exact_omissions",
                        "reviewed_notice_absence_roots","reviewed_linked_source_roles"} and scope["schema"]==SCHEMA
           and scope["candidate_version"]==version and scope["source_pins_sha256"]==pins_sha
           and whole.SHA.fullmatch(producer_tree_sha) and scope["reviewed_producer_tree_sha256"]==producer_tree_sha
           and scope["review_status"]=="INDEPENDENT_SCOPE_REVIEWED" and all(scope[k] is True for k in
              ("source_and_notice_scope_reviewed","required_corresponding_source_reviewed","replacement_or_relink_route_reviewed")),
           "missing reviewed candidate distribution scope")
    h.need(isinstance(scope["source_replacement_route"],str) and 40<=len(scope["source_replacement_route"])<=8192,
           "missing documented reviewed source replacement/relink route")
    cats=scope["reviewed_omission_categories"];exact=scope["reviewed_exact_omissions"];notice=scope["reviewed_notice_absence_roots"]
    h.need(type(cats) is dict and type(exact) is dict and type(notice) is list and len(cats)<=90 and len(exact)<=90 and len(notice)<=512 and len(notice)==len(set(notice))
           and all(whole.SHA.fullmatch(x) for x in notice),
           "invalid reviewed source omission roles")
    for stage,items in cats.items():
        h.need(type(stage) is str and type(items) is list and len(items)==len(set(items)) and set(items)<=CATEGORY_REVIEWABLE,
               "unreviewed omission category")
    for stage,items in exact.items():
        h.need(type(stage) is str and type(items) is list and len(items)<=4096 and len(items)==len(set(items))
               and all(whole.SHA.fullmatch(item) for item in items),"invalid reviewed exact omission identity")
    roles=scope["reviewed_linked_source_roles"]
    h.need(type(roles) is list and 0<len(roles)<=512 and len(roles)==len(set(roles))
           and all(re.fullmatch(r"(?:stage|direct|toolchain):[A-Za-z0-9_.+-]+",role) for role in roles),
           "missing exact reviewed linked component/source roles")
    return scope

def load_review(work,env):
    path=work/SCOPE_PATH
    expected=env.get("RILLFRAME_REVIEWED_SCOPE_SHA256","")
    h.need(whole.SHA.fullmatch(expected) and path.is_file(),"reviewed candidate scope must be explicitly provided")
    revision=env.get("GITHUB_SHA","")
    h.need(whole.HEX.fullmatch(revision) and whole.cmd(["git","-C",str(work),"rev-parse","HEAD"],capture=True).decode().strip()==revision,
           "reviewed producer checkout revision differs")
    h.need(not whole.cmd(["git","-C",str(work),"status","--porcelain=v1","-z","--untracked-files=all"],capture=True),
           "reviewed producer checkout has uncommitted changes")
    h.ordinary(path)
    tree=reviewed_tree_sha(work,revision,require_scope=True)
    raw=whole.read(path,512*1024)
    h.need(whole.sha(raw)==expected and raw==whole.cmd(["git","-C",str(work),"show","HEAD:"+SCOPE_PATH],capture=True),
           "reviewed candidate scope changed")
    pins=whole.read(work/PINS_PATH)
    scope=h.read_json(path,512*1024)
    return check_scope(scope,env["RILLFRAME_CANDIDATE_VERSION"],whole.sha(pins),tree)

def omission_id(role):
    return whole.sha(whole.canonical(role))

def verify_resource_scope(index,run):
    import candidate_source_scope_report as resource
    rows=[r for r in index["actual_linked_component_roles"] if r["source_role"]==resource.RESOURCE_ROLE]
    proof=index.get("mpv_resource_proof")
    diagnostic=index.get("mpv_resource_diagnostic")
    if not rows:
        h.need(proof is None and diagnostic!="verified","resource proof without actual linked role")
        return None
    detail={"domain":"direct_build","ownership_status":"unresolved_direct_build","source_role":resource.RESOURCE_ROLE,
            "archive_name":None,"candidate_stages":[],"required_source_status":"direct_pinned_source_route_review_required"}
    expected={**detail,"role_id":whole.sha(whole.canonical(detail)),"materials":1,"load_records":1,"selected_member_records":0}
    h.need(rows==[expected] and all(type(rows[0][k]) is int for k in ("materials","load_records","selected_member_records"))
           and diagnostic=="verified","candidate exact generated resource linked role")
    return resource.validate_resource_proof(proof,run)


def verify_public_scope(scope,index,notices,run):
    selected=index["source_cache_selection"]
    h.need(len(selected)==90 and len(notices["stages"])==90 and all(notices.get(k)==v for k,v in run.items()),
           "candidate notice/source strategy coverage")
    from candidate_source_scope_report import root_notice_id
    seen=set();root_ids=set()
    for source,record in selected.items():
        match=whole.CACHE.fullmatch(".cache/downloads/"+Path(source).name)
        h.need(match is not None and match.group(1) not in seen,"candidate source stage identity")
        stage=match.group(1);seen.add(stage)
        h.need(record["unknown_payload_member_count"]==0,f"{stage}: {record['unknown_payload_member_count']} unknown source acquisition payload member(s) may be required; candidate egress blocked")
        h.need(stage in notices["stages"] and notices["stages"][stage]["source_roots"],"candidate public source locator absent")
        stage_notices=notices["stages"][stage];roots=stage_notices["source_roots"];counts={p:0 for p in roots}
        for notice in stage_notices["notices"]:
            root=notice["source_root"]
            h.need(root in roots and notice["source"]==roots[root],"notice source root locator differs from actual acquisition")
            counts[root]+=1
        for root,locator in roots.items():
            identity=root_notice_id(stage,root,locator);root_ids.add(identity)
            h.need(counts[root]>0 or identity in scope["reviewed_notice_absence_roots"],
                   f"{stage}: actual source root missing reviewed notice {identity}")
        cats=set(scope["reviewed_omission_categories"].get(stage,[]))
        exact=set(scope["reviewed_exact_omissions"].get(stage,[]))
        for omitted in record["omission_dispositions"]:
            h.need(omitted["reason"] in cats or omitted["identity_sha256"] in exact,
                   f"{stage}: unreviewed source omission {omitted['reason']} {omitted['identity_sha256']}; egress blocked")
        if stage=="50-libopus":
            h.need(record.get("unused_model_profile",{}).get("omitted_member_count")==30,
                   "candidate Opus default-off proof absent")
    h.need(seen==set(notices["stages"]) and set(scope["reviewed_notice_absence_roots"])<=root_ids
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
    components=index["actual_linked_component_roles"]
    h.need(0<len(components)<=512,"missing actual linked component closure projection")
    verify_resource_scope(index,run)
    approved=set(scope["reviewed_linked_source_roles"])
    for row in components:
        h.need(row["required_source_status"]!="unresolved_required_source" and row["source_role"] in approved,
               f"candidate unreviewed actual linked source role {row['role_id']}")
        if row["source_role"].startswith("stage:"):
            h.need(row["source_role"].removeprefix("stage:") in seen,"actual linked stage source was not served")
    h.need({"rebuild/relink-smoke.json","rebuild/uncombined/index.json","rebuild/gme-lgpl-profile.json"}<=set(index["members"]),
           "candidate mandatory same-run relink/GME/uncombined archive receipts absent")
    h.need(index.get("complete_corresponding_source_verified") is False and notices.get("complete_notices_verified") is False,
           "candidate scope must not fabricate source/relink completeness")

def verify_gme_archive(libraries,gme):
    if "libgme.a" in libraries:
        h.need(libraries["libgme.a"]["sha256"]==gme["verified"]["archive_sha256"],"GME actual uncombined archive differs from LGPL profile")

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
    resource_proof=verify_resource_scope(index,run)
    def source_member(name,cap):
        found=[]
        for part in source["parts"]:
            with zipfile.ZipFile(output/part["name"]) as z:
                occurrences=z.namelist().count(name)
                if occurrences:
                    h.need(occurrences==1 and z.getinfo(name).file_size<=cap,"candidate rebuild member size or duplicate")
                    raw=z.read(name)
                    h.need(index["members"].get(name)=={"bytes":len(raw),"sha256":whole.sha(raw)},"candidate rebuild member identity")
                    found.append(raw)
        h.need(len(found)==1,"candidate mandatory rebuild member coverage")
        return found[0]
    def source_json(name):
        return whole.json.loads(source_member(name,1024*1024),object_pairs_hook=whole.unique_json_object)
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
    verify_gme_archive(libraries,gme)
    sdk_plan=source_json("rebuild/sdk/relink-plan.json")
    sdk_index=source_json("rebuild/sdk/sdk-index.json")
    h.need(whole.sha(whole.canonical(sdk_plan))==smoke["sdk_plan_sha256"] and whole.sha(whole.canonical(sdk_index))==smoke["sdk_export_index_sha256"]
           and smoke["clean_sdk_relink_verified"] is True and smoke["original_prefix_and_work_hidden_during_link"] is True,
           "candidate clean SDK relink plan identity")
    for key,row in sdk_plan["inputs"].items():
        h.need(index["members"].get("rebuild/sdk/"+key)==row,"candidate exact necessary SDK input identity")
    for key,row in sdk_index["members"].items():
        h.need(index["members"].get("rebuild/sdk/"+key)==row,"candidate exact generated SDK input identity")
    for name,row in libraries.items():
        h.need(row["path"].startswith("rebuild/sdk/inputs/") and index["members"][row["path"]]=={k:row[k] for k in ("bytes","sha256")},
               "candidate exact uncombined archive identity")
    import candidate_source_scope_report as resource
    member="rebuild/sdk/"+resource.RESOURCE_SDK
    # The SDK export index is generated headers and plan metadata only; the
    # actual ordinary linked object is retained separately from runtime inputs.
    h.need(resource.RESOURCE_SDK not in sdk_index["members"],"candidate resource ordinary input in SDK export index")
    h.need((resource.RESOURCE_SDK in sdk_plan["inputs"])==(resource_proof is not None)==(member in index["members"]),
           "candidate resource SDK role/proof coverage")
    if resource_proof is not None:
        resource_input=sdk_plan["inputs"].get(resource.RESOURCE_SDK)
        h.need(resource_input==resource_proof["object"],"candidate resource SDK plan input absent or differs")
        raw_resource=source_member(member,resource.RESOURCE_CAP)
        h.need(resource.resource_identity(raw_resource)==resource_input and resource.resource_object(raw_resource)==resource_proof["sections"],
               "candidate exact resource SDK object differs")
    with zipfile.ZipFile(output/package["runtime"]["name"]) as z:
        if resource_proof is not None:
            member="sources/mpv.tar.gz"
            h.need(z.namelist().count(member)==1 and z.getinfo(member).file_size==resource_proof["source_archive"]["bytes"],
                   "candidate resource source archive size or duplicate")
            resource.validate_resource_proof(resource_proof,run,object_identity=resource_input,archive_identity=digest_zip(z,member))
            with z.open(member) as stream:resource.verify_resource_archive(stream)
        from collections import Counter
        tc_receipt=whole.json.loads(z.read("licenses/toolchain/same-image.json"),object_pairs_hook=whole.unique_json_object)
        h.need(all(tc_receipt.get(k)==v for k,v in run.items()) and
               Counter((r["sha256"],r["bytes"]) for r in tc_receipt["verified"]["linked_toolchain_inputs"])==
               Counter((r["sha256"],r["bytes"]) for r in sdk_plan["toolchain"].values()),
               "candidate SDK selected toolchain differs from actual version/input receipt")
        ffmpeg_row=digest_zip(z,"sources/ffmpeg.tar.gz")
        h.need(ffmpeg_row["sha256"]==smoke["served_source_archive_sha256"],"candidate served FFmpeg source/replacement binding")
        path="licenses/third-party/index.json"
        notice_raw=z.read(path)
        notices=whole.json.loads(notice_raw,object_pairs_hook=whole.unique_json_object)
        h.need(index["members"][path]=={"bytes":len(notice_raw),"sha256":whole.sha(notice_raw)}
               and "licenses/toolchain/same-image.json" in z.namelist(),"candidate mandatory notice proof")
        expected={path}
        for stage_id,stage in notices["stages"].items():
            notice_policy.verify_embedded_notice_index(stage_id,stage)
            for row in stage["notices"]:
                name=row["path"];expected.add(name)
                raw=z.read(name)
                h.need(0<len(raw)<=256*1024 and len(raw)==row["bytes"] and whole.sha(raw)==row["sha256"]
                       and index["members"][name]=={"bytes":len(raw),"sha256":whole.sha(raw)},"candidate exact source/runtime notice identity")
        h.need({n for n in z.namelist() if n.startswith("licenses/third-party/")}==expected,"candidate extra public notice material")
    verify_public_scope(scope,index,notices,run)
    return True
