"""Exact 3/3/4 partitions of failed Batch5; no cap or source guard changes."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import tempfile
import time

import exceptional_source_proof as common
from windows_public_git_batch5_source_proof import BATCH

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-batch5-v2"
PARTITIONS = {
    "a": BATCH[:3],
    "b": BATCH[3:6],
    "c": BATCH[6:],
}


def main(partition):
    common.require(os.environ.get("GITHUB_ACTIONS") == "true"
                   and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push"
                   and os.environ.get("GITHUB_REF") == BRANCH,
                   "only exact hosted public Git batch5-v2 proof branch")
    common.require(partition in PARTITIONS, "unknown fixed proof partition")
    common.require(tuple(len(rows) for rows in PARTITIONS.values()) == (3, 3, 4)
                   and tuple(row for rows in PARTITIONS.values() for row in rows) == BATCH
                   and len({row[0] for row in BATCH}) == 10,
                   "invalid exact partition scope")
    common.require(shutil.which("git") is not None, "required stock hosted tool missing: git")
    selected = PARTITIONS[partition]
    output = Path.cwd() / f"windows-public-git-batch5-v2-{partition}-source-proof-out"
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix=f"public-git-batch5-v2-{partition}-source-") as scratch:
            r = common.Runner(Path(scratch), output)
            records = []
            for row in selected:
                name, url, commit, tree = row
                print(f"Partition {partition}: acquiring exact public Git source: {name}", flush=True)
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
                common.require(common.scratch_size(output) <= common.ARTIFACT_CAP,
                               "total artifact size cap")
                print(f"Partition {partition}: {name} verified within cumulative output bound", flush=True)
            common.require([row["name"] for row in records] == [row[0] for row in selected],
                           "incomplete exact partition")
            receipt = {
                "schema": "windows-public-git-batch5-v2-partition-source-proof-v1",
                "scope": "one_exact_partition_only",
                "partition": partition,
                "batch_repository_target_count": 10,
                "partition_repository_target_count": len(selected),
                "acquired_source_projection_count": len(records),
                "all_partition_source_projections_acquired": True,
                "all_batch_source_projections_acquired": False,
                "all_required_source_projections_acquired": False,
                "not_run_in_this_partition": [
                    {"name": row[0], "partition": key, "status": "NOT_RUN",
                     "reason": "outside_this_partition"}
                    for key, rows in PARTITIONS.items() if key != partition for row in rows
                ],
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
    parser = argparse.ArgumentParser()
    parser.add_argument("partition", choices=tuple(PARTITIONS))
    main(parser.parse_args().partition)
