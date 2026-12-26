"""Bind one fresh CI candidate to its verified producer link intake, not release approval."""
import json
import os
from pathlib import Path
import re
import sys

from link_evidence import digest, exact_object, is_sha, read_json, POINTER_FIELDS, INTAKE_FIELDS

VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}\Z")
REVISION = re.compile(r"[0-9a-f]{40}\Z")
RUN = re.compile(r"[1-9][0-9]{0,17}\Z")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def manifest(out, evidence, env):
    version = env.get("RILLFRAME_CANDIDATE_VERSION", "")
    revision = env.get("GITHUB_SHA", "")
    run = env.get("GITHUB_RUN_ID", "")
    require(env.get("GITHUB_ACTIONS") == "true"
            and env.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("GITHUB_RUN_ATTEMPT") == "1", "Expected fresh independent hosted dispatch")
    require(VERSION.fullmatch(version) and REVISION.fullmatch(revision) and RUN.fullmatch(run),
            "Invalid candidate identity")
    recipe = out / "build/recipe.txt"
    pointer_path = out / "build/link-evidence-identity.json"
    intake_path = evidence / "producer-link-intake.json"
    binary = out / "runtime/libmpv-2.dll"
    for target in (recipe, pointer_path, intake_path, binary):
        require(target.is_file() and not target.is_symlink(), "Missing/aliased candidate material")
    require(recipe.stat().st_size == 41 and recipe.read_bytes() == (revision+"\n").encode("ascii"),
            "Wrong candidate recipe")
    pointer = read_json(pointer_path, 64 * 1024)
    intake = read_json(intake_path, 1024 * 1024)
    require(exact_object(pointer, POINTER_FIELDS) and exact_object(intake, INTAKE_FIELDS),
            "Wrong producer intake shape")
    expected = {"recipe_revision": revision, "run_id": int(run), "run_attempt": 1}
    for obj in (pointer, intake):
        require(all(type(obj[k]) is type(v) and obj[k] == v for k, v in expected.items())
                and obj["release_authorized"] is False, "Wrong producer run or review state")
    link_name = f"rillframe-media-windows-link-evidence-{revision}"
    require(pointer["schema"] == "rillframe-windows-media-link-intake-pointer-v1"
            and intake["schema"] == "rillframe-windows-media-link-evidence-intake-v1"
            and pointer["review_artifact_name"] == link_name
            and pointer["producer_link_intake_sha256"] == digest(intake_path)
            and pointer["runtime_binary_sha256"] == intake["packaged_binary_sha256"] == digest(binary)
            and is_sha(pointer["linked_binary_sha256"])
            and pointer["linked_binary_sha256"] == intake["linked_binary_sha256"]
            and intake["strip_reproduction_matches"] is True
            and intake["actual_link_closure_verified"] is False
            and intake["producer_receipt_shape_complete"] is False,
            "Candidate must bind exact non-release producer evidence")
    return {
        "schema": "rillframe-windows-media-fresh-candidate-v1",
        "candidate_version": version,
        **expected,
        "runtime_artifact_name": f"rillframe-media-windows-x64-candidate-{version}-{revision}",
        "link_evidence_artifact_name": link_name,
        "runtime_binary_sha256": pointer["runtime_binary_sha256"],
        "linked_binary_sha256": pointer["linked_binary_sha256"],
        "producer_link_intake_sha256": pointer["producer_link_intake_sha256"],
        "link_pointer_sha256": digest(pointer_path),
        "status": "BUILD_CANDIDATE_ONLY",
        "same_run_link_evidence_bound": True,
        "full_corresponding_source_verified": False,
        "notice_completeness_verified": False,
        "actual_link_closure_verified": False,
        "source_assembly_verified": False,
        "relink_verified": False,
        "historical_binary_correspondence_verified": False,
        "release_authorized": False,
    }


def main():
    out, evidence = map(Path, sys.argv[1:])
    result = manifest(out, evidence, os.environ)
    # No artifact ID or ZIP SHA can exist before upload. The next hosted verification
    # binds those actual metadata values to these manifest names and inner digests.
    with (out / "build/fresh-candidate.json").open("x", encoding="ascii", newline="\n") as output:
        output.write(json.dumps(result, sort_keys=True, separators=(",", ":"))+"\n")


if __name__ == "__main__":
    main()
