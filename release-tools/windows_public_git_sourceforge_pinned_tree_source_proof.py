"""Two exact public Git export projections, no build/installation/release."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import time

import exceptional_source_proof as common

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-sourceforge-pinned-tree"
# All tree IDs were independently observed at exact public the separate actual original SourceForge first-observation artifact proof.
BATCH = (
    ('soxr', 'https://git.code.sf.net/p/soxr/code', '945b592b70470e29f917f4de89b4281fbbd540c0', '985943d6bf2fcc6a18375dee7140488e1659eef9'),
    ('opencore-amr', 'https://git.code.sf.net/p/opencore-amr/code', '7dba8c32238418ce0b316a852b2224df586ca896', 'ae89f99153d41d895dfe5ca1a324b2d45d38b7db'),
)


def main():
    common.require(os.environ.get("GITHUB_ACTIONS") == "true"
                   and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push"
                   and os.environ.get("GITHUB_REF") == BRANCH,
                   "only exact hosted public Git sourceforge-pinned-tree proof branch")
    common.require(shutil.which("git") is not None, "required stock hosted tool missing: git")
    output = Path.cwd() / "windows-public-git-sourceforge-pinned-tree-source-proof-out"
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="public-git-sourceforge-pinned-tree-source-") as scratch:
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
                           and len(records) == 2, "incomplete exact batch")
            receipt = {
                "schema": "windows-public-git-sourceforge-pinned-tree-source-proof-v1",
                "scope": "two_exact_git_repositories_only",
                "batch_repository_target_count": 2,
                "acquired_source_projection_count": 2,
                "all_batch_source_projections_acquired": True,
                "all_required_source_projections_acquired": False,
                "records": records,
                "prior_tree_observation_run_id": 51908599176,
                "tree_independently_pre_pinned_from_prior_reviewed_original_proof": True,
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
