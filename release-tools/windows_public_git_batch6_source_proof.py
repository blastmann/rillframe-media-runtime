"""Six exact public Git export projections, no build/installation/release."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import time

import exceptional_source_proof as common

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-batch6"
# All tree IDs were independently observed at exact public GitHub commit endpoints.
BATCH = (
    ('lilv', 'https://github.com/lv2/lilv.git', '4b8f30055fa5cb4134a2eb45fc1555bc04289314', 'b0aabb1691b1ff17f6882b56be62255a7774d408'),
    ('serd', 'https://github.com/drobilla/serd.git', '3c7e7b1c1376083c4236e95f13e4f495dfb2e5cc', '932976ed5d7469772b190b79381ea9fa4454319e'),
    ('sord', 'https://github.com/drobilla/sord.git', '4b5232bb91e7f2f1b84df384494d073fabbcd312', '1982312618c051d95785ef68299a2fca533ca7c5'),
    ('zix', 'https://github.com/drobilla/zix.git', '3a026cd65b26eba0c8c60c7f8fdaa9acd97ba4b6', '20446bff2a4b23945d2ebfdbccd303003e280e54'),
    ('chromaprint', 'https://github.com/acoustid/chromaprint.git', '3b38c100022bdfb49be7797c4828a476f1621d55', '52ca025c174074674e6908a31dbf6c94939fa663'),
    ('libzmq', 'https://github.com/zeromq/libzmq.git', '46493370217ac135246617fa2f6ac819d8b61bfc', '2a00f8103e6247b7eecd55a51bc8e3ddddb24091'),
)


def main():
    common.require(os.environ.get("GITHUB_ACTIONS") == "true"
                   and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push"
                   and os.environ.get("GITHUB_REF") == BRANCH,
                   "only exact hosted public Git batch6 proof branch")
    common.require(shutil.which("git") is not None, "required stock hosted tool missing: git")
    output = Path.cwd() / "windows-public-git-batch6-source-proof-out"
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="public-git-batch6-source-") as scratch:
            r = common.Runner(Path(scratch), output)
            records = []
            for row in BATCH:
                name, url, commit, tree = row
                print(f"Acquiring exact public Git source: {name}", flush=True)
                raw = r.scratch / "source.tar"
                ref = common.git_acquire(r, row, raw)
                common.require(ref["kind"] == "git_export_projection" and ref["url"] == url
                               and ref["commit"] == commit and ref["tree"] == tree,
                               "unexpected export reference")
                inv = common.inspect_tar(raw, lambda: common.require(
                    time.monotonic() < r.deadline, "source proof total time limit"))
                target = output / (name + ".tar.gz")
                common.gzip_bounded(raw, target, r.check)
                records.append({"name": name, "reference": ref, "archive": target.name,
                                "sha256": common.sha_file(target), "bytes": target.stat().st_size,
                                "raw_tar_sha256": common.sha_file(raw), "inventory": inv})
                raw.unlink()
                shutil.rmtree(r.scratch / name)
                r.check()
                common.require(common.scratch_size(output) <= common.ARTIFACT_CAP, "total artifact size cap")
            common.require([row["name"] for row in records] == [row[0] for row in BATCH]
                           and len(records) == 6, "incomplete exact batch")
            receipt = {
                "schema": "windows-public-git-batch6-source-proof-v1",
                "scope": "six_exact_git_repositories_only",
                "batch_repository_target_count": 6,
                "acquired_source_projection_count": 6,
                "all_batch_source_projections_acquired": True,
                "all_required_source_projections_acquired": False,
                "records": records,
                "historical_binary_correspondence_verified": False,
                "transitive_source_completeness_verified": False,
                "notice_completeness_verified": False,
                "relink_verified": False,
                "release_authorized": False,
                "build_performed": False,
                "upstream_source_executed": False,
                "proof_not_full_source_distribution": True,
                "scratch_aggregate_limit": "sampled; per-file RLIMIT_FSIZE",
            }
            (output / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf8")
            common.require(common.scratch_size(output) <= common.ARTIFACT_CAP, "total artifact size cap")
            r.check()
    except BaseException:
        shutil.rmtree(output)
        raise


if __name__ == "__main__":
    main()
