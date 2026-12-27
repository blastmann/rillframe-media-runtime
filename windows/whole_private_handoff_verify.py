"""Offline re-verification of an already-authorized private whole-runtime handoff.

This entry point has no collector, transfer, archive extraction, network, CI,
release, or lock-update capability. The metadata digest MUST come independently
from the authenticated original CI artifact (not from the retained directory).
"""
import argparse
import json
import sys
from pathlib import Path

import fresh_whole_prefix as whole
import whole_candidate_handoff as handoff
from whole_source_notice_index import MAX_METADATA

NEGATIVE_METADATA = (
    "source_archive_bytes_uploaded", "prefix_bytes_uploaded", "runtime_bytes_uploaded",
    "relink_material_uploaded", "complete_corresponding_source_verified",
    "actual_link_closure_verified", "notice_completeness_verified",
    "distribution_rights_reviewed", "relink_verified", "release_authorized",
    "runtime_direct_source_acquisition_network_isolated", "base_toolchain_full_source_verified",
)
RUNTIME_DIGESTS = (
    "producer_output_checksums_sha256", "candidate_manifest_sha256",
    "link_material_receipt_sha256", "producer_link_intake_sha256",
)


def verify(package, metadata_path, expected_metadata_sha256):
    """Validate exact retained bytes against original metadata; never write to them."""
    need = handoff.need
    need(type(expected_metadata_sha256) is str and whole.SHA.fullmatch(expected_metadata_sha256),
         "independently obtained metadata SHA-256 required")
    handoff.ordinary(package, True)
    need({p.name for p in package.iterdir()} == {"local-handoff", "source-notice-index.json"},
         "private intake package membership")
    metadata_identity = handoff.file_identity(handoff.ordinary(metadata_path), whole.MAX_META)
    need(metadata_identity["sha256"] == expected_metadata_sha256, "original CI metadata digest mismatch")
    raw = whole.read(metadata_path)
    need(whole.sha(raw) == expected_metadata_sha256, "original CI metadata changed")
    meta = json.loads(raw, object_pairs_hook=whole.unique_json_object)
    need(type(meta) is dict and whole.canonical(meta) == raw
         and meta.get("schema") == "rillframe-windows-whole-fresh-prefix-review-v1"
         and meta.get("status") == "ACTUAL_WHOLE_PREFIX_AND_RUNTIME_QUARANTINE_METADATA_ONLY"
         and meta.get("runtime_build_network_none") is True
         and meta.get("variant_build_run_network_none") is True
         and all(meta.get(key) is False for key in NEGATIVE_METADATA)
         and type(meta.get("run_id")) is int and type(meta.get("run_attempt")) is int
         and meta["run_attempt"] == 1,
         "original CI observed offline metadata required")
    # Normalize the expected historical identity for the same-run verifier.
    # This is NOT runtime GitHub authentication; the independently obtained
    # original metadata digest binds these historical identity fields.
    env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": whole.REPO,
           "GITHUB_WORKFLOW_REF": whole.WORKFLOW, "GITHUB_REF": "refs/heads/main",
           "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
           "GITHUB_RUN_ID": str(meta["run_id"]), "GITHUB_SHA": meta["recipe_revision"],
           "RILLFRAME_CANDIDATE_VERSION": meta["candidate_version"]}
    run = handoff.same_run(env, meta["fresh_local_image_id"])
    recorded = meta["local_stage_inventory_review"]
    stage = meta["local_observed_byte_stage"]
    source = recorded["source_notice_index_review"]
    need(all(type(doc.get(k)) is type(v) and doc[k] == v
             for doc in (recorded, stage, source, meta["stage_ownership_observation"])
             for k, v in run.items())
         and recorded.get("status") == "OBSERVED_LOCAL_MEMBER_INVENTORIES_REVERIFIED"
         and source.get("status") == "LOCAL_SOURCE_NOTICE_LOCATORS_INDEXED_NOT_CORRESPONDENCE"
         and source.get("stage_observation_summary_sha256")
             == recorded.get("stage_observation_summary_sha256")
             == whole.sha(whole.canonical(meta["stage_ownership_observation"]))
         and recorded.get("local_handoff_sha256") == whole.sha(whole.canonical(stage)),
         "original CI review cross-identity mismatch")
    root = package / "local-handoff"
    index_path = handoff.ordinary(package / "source-notice-index.json")
    index_identity = handoff.file_identity(index_path, cap=MAX_METADATA)
    need(index_identity == {"bytes": source["source_notice_index_bytes"],
                            "sha256": source["source_notice_index_sha256"]},
         "original CI raw index identity mismatch")
    reviewed = handoff.review_direct_stage(root, stage, env=env, verify_existing_index=True)
    # The historical producer summary must be reproduced exactly. Its flags
    # refer to the original runner, not the subsequent private storage.
    need(whole.canonical(reviewed) == whole.canonical(recorded),
         "independent raw review differs from original CI")
    runtime_path = root / "runtime" / handoff.RUNTIME_RECEIPT
    expected_receipt = recorded["parts"]["runtime"]["sha256"]
    runtime = handoff.read_json(runtime_path)
    need(handoff.file_identity(runtime_path)["sha256"] == expected_receipt
         and whole.sha(whole.canonical(runtime)) == expected_receipt
         and all(whole.SHA.fullmatch(meta.get(k, "")) and meta[k] == runtime.get(k)
                 for k in RUNTIME_DIGESTS)
         and meta["actual_runtime_binary"] == runtime["members"]["out/runtime/libmpv-2.dll"]
         and handoff.file_identity(root / "runtime" / "out" / "runtime" / "libmpv-2.dll")
             == meta["actual_runtime_binary"],
         "original CI runtime evidence mismatch")
    need(handoff.file_identity(index_path, cap=MAX_METADATA) == index_identity
         and handoff.file_identity(metadata_path, whole.MAX_META) == metadata_identity
         and {p.name for p in package.iterdir()} == {"local-handoff", "source-notice-index.json"},
         "private intake identities changed")
    return {"schema": "windows-whole-private-handoff-reverification-v1",
            "status": "ORIGINAL_RETAINED_BYTES_AND_LOCATORS_REVERIFIED_ONLY",
            **run, **handoff.NEGATIVE,
            "original_metadata_sha256": expected_metadata_sha256,
            "local_handoff_sha256": reviewed["local_handoff_sha256"],
            "source_notice_index_sha256": index_identity["sha256"],
            "member_bytes": reviewed["member_bytes"],
            "runtime_binary_sha256": reviewed["runtime_binary_sha256"],
            "transfer_performed": False, "storage_authorization_verified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True, help="Already-retained private directory")
    parser.add_argument("--metadata", type=Path, required=True, help="Original CI JSON, kept separately")
    parser.add_argument("--metadata-sha256", required=True, help="Independently verified original JSON SHA-256")
    args = parser.parse_args()
    result = verify(args.package.absolute(), args.metadata.absolute(), args.metadata_sha256)
    sys.stdout.buffer.write(whole.canonical(result))


if __name__ == "__main__":
    main()
