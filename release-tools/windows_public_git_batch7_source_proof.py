"""Eight exact Git projections in isolated 3/2/2/1 partitions; no cap or source guard changes."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import tempfile
import time

import exceptional_source_proof as common

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-batch7"
BATCH = (
    ('libbluray', 'https://code.videolan.org/videolan/libbluray.git', 'c0aaaab2150192aa329dd11c5531db545e5d902b', '4e12ff28860ca1dfd434988efcf80561685e85ae'),
    ('dav1d', 'https://code.videolan.org/videolan/dav1d.git', '5d6387559f488f5f5216b8d057a917979c768e2b', 'e2f7bb5fa360c32ed83ec9d293121413667c1be2'),
    ('libplacebo', 'https://code.videolan.org/videolan/libplacebo.git', 'aaafef9d3f42daadb89511a04a83f6355443abae', '0a9306978dbf04a696c49f00a3f9982c6565a8e8'),
    ('fontconfig', 'https://gitlab.freedesktop.org/fontconfig/fontconfig.git', '170b98cfabfb988b9e83b5e2b79f57b1b0e24f7a', 'c96ecc5b31a86869655d2dc8c8107402951c64d2'),
    ('freetype', 'https://gitlab.freedesktop.org/freetype/freetype.git', '84255ea20269cfc0f92fd15cdfcd8afa1e7e9c8c', 'd80131f287aec07c74ef02ffa284fde58625c8cd'),
    ('gme', 'https://github.com/libgme/game-music-emu.git', '579fc3b64ae20fe3c1adbd4561c44c9f222136b9', '107734e7a7db255ac686afaa8bf77d68e611147d'),
    ('uavs3d', 'https://github.com/uavs3/uavs3d.git', '0e20d2c291853f196c68922a264bcd8471d75b68', 'aa6cee1e57df51de8efaa22cd101021736429b36'),
    ('openmpt', 'https://github.com/OpenMPT/openmpt.git', '816a028e2c5c26ad49819b49ee4c04c2c324e35f', '3eb314a1b896206602b3cb9c12cc42f267338738'),
)
PARTITIONS = {
    "a": BATCH[:3],
    "b": BATCH[3:5],
    "c": BATCH[5:7],
    "d": BATCH[7:],
}


def main(partition):
    common.require(os.environ.get("GITHUB_ACTIONS") == "true"
                   and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push"
                   and os.environ.get("GITHUB_REF") == BRANCH,
                   "only exact hosted public Git batch7 proof branch")
    common.require(partition in PARTITIONS, "unknown fixed proof partition")
    common.require(tuple(len(rows) for rows in PARTITIONS.values()) == (3, 2, 2, 1)
                   and tuple(row for rows in PARTITIONS.values() for row in rows) == BATCH
                   and len({row[0] for row in BATCH}) == 8,
                   "invalid exact partition scope")
    common.require(shutil.which("git") is not None, "required stock hosted tool missing: git")
    selected = PARTITIONS[partition]
    output = Path.cwd() / f"windows-public-git-batch7-{partition}-source-proof-out"
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix=f"public-git-batch7-{partition}-source-") as scratch:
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
                "schema": "windows-public-git-batch7-partition-source-proof-v1",
                "scope": "one_exact_partition_only",
                "partition": partition,
                "batch_repository_target_count": 8,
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
