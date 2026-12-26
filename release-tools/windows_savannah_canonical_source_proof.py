"""Two exact canonical Savannah source projections pinned by independent commit metadata."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import tempfile
import time

import exceptional_source_proof as common
from savannah_commit_metadata_proof import http

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-savannah-canonical"
LIBICONV_ONLY_BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-savannah-libiconv-only"
BATCH = (
    ("libiconv", "https://https.git.savannah.gnu.org/git/libiconv.git", "71d2eed23e94264abb1fff81a2caedff0a6ce170", "74970974c10efbc151f418a920baac6603e05db3"),
    ("gnulib", "https://https.git.savannah.gnu.org/git/gnulib.git", "8682727b796eb810e023bcdbe9a92f3ae6089952", "a1939b311e2c67b58ec9259248ad777c3fc05ef1"),
)
PARTITIONS = {"libiconv": BATCH[:1], "gnulib": BATCH[1:]}


def verify_official_canonical_endpoint(name, canonical):
    original = "https://git.savannah.gnu.org/git/" + name + ".git"
    common.require(canonical == "https://https.git.savannah.gnu.org/git/" + name + ".git",
                   "unexpected canonical endpoint")
    suffix = "/info/refs?service=git-upload-pack"
    status, headers, _ = http("HEAD", original + suffix)
    common.require(status == 302 and headers.get("Location") == canonical + suffix,
                   "original official relocation metadata mismatch")
    status, headers, _ = http("HEAD", canonical + suffix)
    common.require(status == 200 and headers.get("Content-Type") == "application/x-git-upload-pack-advertisement",
                   "canonical official repository HEAD mismatch")
    return {"original_repo": original, "canonical_repo": canonical,
            "original_info_refs_head_status": 302, "original_info_refs_location": canonical + suffix,
            "canonical_info_refs_head_status": 200, "redirects_followed": False}


def main(partition):
    common.require(os.environ.get("GITHUB_ACTIONS") == "true"
                   and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push"
                   and (os.environ.get("GITHUB_REF") == BRANCH
                        or (os.environ.get("GITHUB_REF") == LIBICONV_ONLY_BRANCH and partition == "libiconv")),
                   "only exact hosted public Git savannah-canonical proof branch")
    common.require(partition in PARTITIONS, "unknown fixed proof partition")
    common.require(tuple(len(rows) for rows in PARTITIONS.values()) == (1, 1)
                   and tuple(row for rows in PARTITIONS.values() for row in rows) == BATCH
                   and len({row[0] for row in BATCH}) == 2,
                   "invalid exact partition scope")
    common.require(shutil.which("git") is not None, "required stock hosted tool missing: git")
    selected = PARTITIONS[partition]
    output = Path.cwd() / f"windows-public-git-savannah-canonical-{partition}-source-proof-out"
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix=f"public-git-savannah-canonical-{partition}-source-") as scratch:
            r = common.Runner(Path(scratch), output)
            records = []
            for row in selected:
                name, url, commit, tree = row
                print(f"Partition {partition}: acquiring exact public Git source: {name}", flush=True)
                relocation = verify_official_canonical_endpoint(name, url)
                raw = r.scratch / "source.tar"
                ref = common.git_acquire(r, row, raw)
                common.require(ref["kind"] == "git_export_projection" and ref["url"] == url
                               and ref["commit"] == commit and ref["tree"] == tree,
                               "unexpected export reference")
                inv = common.inspect_tar(raw, lambda: common.require(
                    time.monotonic() < r.deadline, "source proof total time limit"))
                target = output / (name + ".tar.gz")
                common.gzip_bounded(raw, target, r.check)
                records.append({"name": name, "reference": ref, "official_endpoint_identity": relocation, "archive": target.name,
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
                "schema": "windows-public-git-savannah-canonical-partition-source-proof-v1",
                "scope": "one_exact_partition_only",
                "partition": partition,
                "batch_repository_target_count": 2,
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
                "source_assembly_verified": False,
                "independent_tree_pin_kind": "github_exact_commit_metadata_only_no_source",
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
