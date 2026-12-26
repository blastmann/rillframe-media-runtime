"""Whole-producer post-build exact material identity review; never a release gate pass."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

import archive_evidence
import link_evidence

MAX_TOTAL=16*1024**3
MAX_FILE=archive_evidence.MAX_ARCHIVE
SHA=re.compile(r"[0-9a-f]{64}\Z")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def observed_file(path, expected_size, expected_sha):
    need(type(expected_size) is int and 0<=expected_size<=MAX_FILE and
         isinstance(expected_sha,str) and SHA.fullmatch(expected_sha), "invalid input identity")
    before=path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_size==expected_size, "input file changed")
    identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_BINARY",0))
    with os.fdopen(fd,"rb") as f:
        need(identity(os.fstat(f.fileno()))==identity(before), "input file alias or change")
        h=hashlib.sha256()
        remaining=expected_size
        while remaining:
            chunk=f.read(min(remaining,1024**2))
            need(bool(chunk),"truncated input")
            h.update(chunk);remaining-=len(chunk)
        need(f.read(1)==b"" and identity(os.fstat(f.fileno()))==identity(before), "input file grew or changed")
    need(identity(path.lstat())==identity(before) and h.hexdigest()==expected_sha,"input bytes changed after link observation")


def inventory(mapped,supplement,roots,reader=observed_file):
    archive_evidence.verify_supplement(supplement,mapped)
    groups={}; unresolved=[]; classifications={}
    for kind,rows in (("selected_member",mapped["gnu_map_selected_archive_members"]),("load",mapped["gnu_map_load_records"])):
        for row in rows:
            if "resolved_path" not in row:
                unresolved.append({"kind":kind,"path":row["path"],**({"member":row["member"]} if kind=="selected_member" else {})})
                continue
            path=Path(row["resolved_path"]);need(path.is_absolute() and path.resolve(strict=True)==path,"resolved input path changed")
            domain=[label for label,root in roots.items() if path.is_relative_to(root) and path!=root]
            need(len(domain)==1,"input outside exact material domains")
            key=str(path)
            group=groups.setdefault(key,{"domain":domain[0],"path":key,"bytes":row["bytes"],"sha256":row["sha256"],
                                        "load_records":0,"selected_member_records":0})
            need((group["bytes"],group["sha256"])==(row["bytes"],row["sha256"]),"one input path has conflicting digest")
            group["load_records" if kind=="load" else "selected_member_records"]+=1
    total=sum(g["bytes"] for g in groups.values())
    need(len(groups)<=link_evidence.MAX_INPUTS and 0<total<=MAX_TOTAL,"material inventory cap")
    for entry in supplement["archive_member_candidates"]:
        candidates=entry["candidates"]
        if not candidates:
            status="unresolved_no_candidate"
        elif len(candidates)==1:
            status="single_name_candidate_unproven"
        elif len({(c["bytes"],c["sha256"]) for c in candidates})==1:
            status="ambiguous_occurrence_identical_payload_digest"
        else:
            status="ambiguous_occurrence_distinct_payload_digest"
        classifications[entry["path"],entry["member"]]={
            "path":entry["path"],"member":entry["member"],"candidate_count":len(candidates),
            "distinct_payload_digest_count":len({(c["bytes"],c["sha256"]) for c in candidates}),
            "status":status,"chosen_occurrence_proven":False}
    need(len(classifications)==len(supplement["archive_member_candidates"]),"duplicate member selection")
    for key,group in sorted(groups.items()):
        reader(Path(key),group["bytes"],group["sha256"])
    counts={}
    for row in classifications.values():
        counts[row["status"]]=counts.get(row["status"],0)+1
    domain_counts={}
    for group in groups.values():
        item=domain_counts.setdefault(group["domain"],{"files":0,"bytes":0})
        item["files"]+=1;item["bytes"]+=group["bytes"]
    # Physical name resolution, post-test bytes, and payload digest equivalence
    # are not evidence of selected occurrence or complete corresponding source.
    return {"materials":[groups[k] for k in sorted(groups)],"material_domain_counts":domain_counts,
            "selected_member_class_counts":counts,
            "ambiguous_or_absent_members":[v for _,v in sorted(classifications.items()) if v["candidate_count"]!=1],
            "unresolved_paths":unresolved,"material_count":len(groups),"material_bytes":total,
            "post_test_resolved_input_bytes_match_link_observation":True,
            "raw_materials_retained":False,"exact_selected_occurrences_verified":False,
            "actual_link_closure_verified":False,"complete_corresponding_source_verified":False,
            "component_source_notice_mapping_complete":False,"relink_verified":False,"release_authorized":False}


def main(out,evidence,build,prefix):
    need(os.name=="posix" and os.environ.get("GITHUB_ACTIONS")=="true" and
         os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-media-runtime" and
         os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and
         os.environ.get("GITHUB_RUN_ATTEMPT")=="1" and os.environ.get("RILLFRAME_CANDIDATE_VERSION"),
         "hosted fresh candidate required")
    # Existing verify-pointer has already revalidated raw map, response, linked
    # and packaged binary and all exact producer receipt materials after tests.
    pointer_path=out/"build/link-evidence-identity.json"
    intake_path=evidence/"producer-link-intake.json"
    ptr=link_evidence.read_json(pointer_path,64*1024)
    receipt=link_evidence.read_json(intake_path,1024*1024)
    need(ptr["release_authorized"] is False and ptr["producer_link_intake_sha256"]==link_evidence.digest(intake_path)
         and receipt["actual_link_closure_verified"] is False and receipt["release_authorized"] is False
         and ptr["recipe_revision"]==os.environ["GITHUB_SHA"] and ptr["run_id"]==int(os.environ["GITHUB_RUN_ID"])
         and ptr["run_attempt"]==1,"incorrect current producer receipt identity")
    mapped=link_evidence.read_json(evidence/"link-input-intake.json",link_evidence.MAX_TEXT)
    supplement=link_evidence.read_json(evidence/"archive-member-intake.json",link_evidence.MAX_TEXT)
    rows={x["path"]:x["sha256"] for x in receipt["materials"]}
    for name in ("link-input-intake.json","archive-member-intake.json"):
        need(rows[name]==link_evidence.digest(evidence/name),"link intake input digest differs")
    roots={"direct_build":build.resolve(strict=True),"opaque_ffbuild_prefix":prefix.resolve(strict=True),
           "cross_toolchain":Path("/opt/ct-ng").resolve(strict=True)}
    need(roots["opaque_ffbuild_prefix"]==Path("/opt/ffbuild") and roots["cross_toolchain"]==Path("/opt/ct-ng"),
         "unexpected pinned OCI material roots")
    result=inventory(mapped,supplement,roots)
    result.update(schema="windows-media-link-material-preservation-v1",
                  recipe_revision=ptr["recipe_revision"],run_id=ptr["run_id"],run_attempt=1,
                  producer_link_intake_sha256=ptr["producer_link_intake_sha256"],
                  runtime_binary_sha256=ptr["runtime_binary_sha256"],
                  linked_binary_sha256=ptr["linked_binary_sha256"],
                  candidate_archive_intake_sha256=rows["archive-member-intake.json"],
                  link_input_intake_sha256=rows["link-input-intake.json"],
                  release_blockers=["retain_required_exact_materials_under_reviewed_policy",
                                    "prove_source_notice_mapping_including_opaque_oci_inputs",
                                    "record_toolchain_and_relink_materials","review_distribution_rights"])
    raw=(json.dumps(result,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
    need(len(raw)<=8*1024**2,"material receipt cap")
    with (out/"build/link-material-preservation.json").open("xb") as f:
        f.write(raw)


if __name__=="__main__":
    main(*map(Path,sys.argv[1:]))
