"""Eight exact public Git export projections, no build/installation/release."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import time

import exceptional_source_proof as common

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-batch1"
# All tree IDs were independently observed at exact public GitHub commit endpoints.
BATCH = (
    ("gmplib", "https://github.com/BtbN/gmplib.git", "f9095918ead819c0a2340232891b5acac24b8085", "9487f9bc0086cf7d05de22c322c74431b2a63ff5"),
    ("aribb24", "https://github.com/nkoriyama/aribb24.git", "5e9be272f96e00f15a2f3c5f8ba7e124862aec38", "587c7be763f2b645c75703e2a117de7bc97a3573"),
    ("twolame", "https://github.com/njh/twolame.git", "8715b3b365ea2294d0c86b341c6e03960e35ede1", "b65c7aca9d76480e1eb46e0345bbf851381ab2db"),
    ("fribidi", "https://github.com/fribidi/fribidi.git", "15393e4937aa95bcf865d92143735746aeb654fa", "adeb99f1d2cca22790e151451aaa844db4214e5c"),
    ("xz", "https://github.com/tukaani-project/xz.git", "59fe283691c0d18793e3aad43cdf45ea700a3972", "da12aa5e66365d669f31b9b545895733a6ee626d"),
    ("zlib", "https://github.com/madler/zlib.git", "3a4e51569cbdf19726935cd308e69d395d051935", "ae63bca03b80a7bcaad0afb79200836811328fc6"),
    ("ogg", "https://github.com/xiph/ogg.git", "06a5e0262cdc28aa4ae6797627a783b5010440f0", "64942becdcbd17cf063a72027b89f71f94accbb8"),
    ("vorbis", "https://github.com/xiph/vorbis.git", "1b75110b5a2754ba1931d82dd83cb822b266a21d", "163b2816d1146dca8513c13cab6faa8dfdfe7df6"),
)


def main():
    common.require(os.environ.get("GITHUB_ACTIONS") == "true"
                   and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push"
                   and os.environ.get("GITHUB_REF") == BRANCH,
                   "only exact hosted public Git batch1 proof branch")
    common.require(shutil.which("git") is not None, "required stock hosted tool missing: git")
    output = Path.cwd() / "windows-public-git-batch1-source-proof-out"
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="public-git-batch1-source-") as scratch:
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
                           and len(records) == 8, "incomplete exact batch")
            receipt = {
                "schema": "windows-public-git-batch1-source-proof-v1",
                "scope": "eight_exact_git_repositories_only",
                "batch_repository_target_count": 8,
                "acquired_source_projection_count": 8,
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
