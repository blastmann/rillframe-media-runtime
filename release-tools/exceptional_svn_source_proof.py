"""LAME-only proof using the already-pinned public FFBuild image; no install."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import time

import exceptional_source_proof as common

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-svn-only"
MANIFEST = "dab52ef55a953011d2b476462d16ca5948f982fad4f9c4cca2662b441ee6bedf"
CONFIG = "8618bd6ba164ac73f566c1dd08914802943498e20ad1f5cdb33f489891e41f42"


def main():
    common.require(os.environ.get("GITHUB_ACTIONS") == "true"
                   and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push"
                   and os.environ.get("GITHUB_REF") == BRANCH,
                   "only exact hosted SVN-only proof branch")
    for tool in ("svn", "tar"):
        common.require(shutil.which(tool) is not None, f"required preinstalled image tool missing: {tool}")
    output = Path.cwd() / "exceptional-svn-only-source-proof-out"
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="exceptional-svn-source-") as scratch:
            r = common.Runner(Path(scratch), output)
            svn = r.run(["svn", "--version", "--quiet"]).decode("ascii").strip()
            common.require(bool(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+~][0-9A-Za-z.+~:-]+)?", svn))
                           and len(svn) <= 80, "unexpected SVN tool version")
            print(f"SVN version {svn}; acquiring exact public LAME SVN revision 7175", flush=True)
            raw = r.scratch / "source.tar"
            ref = common.svn_acquire(r, raw)
            common.require(ref["kind"] == "svn_export_projection"
                           and ref["url"] == common.SVN and ref["revision"] == int(common.REV)
                           and ref["repository_uuid"] == common.SVN_UUID
                           and ref["externals_not_acquired"] is True, "unexpected source projection")
            inv = common.inspect_tar(raw, lambda: common.require(
                time.monotonic() < r.deadline, "source proof total time limit"))
            archive = output / "lame.tar.gz"
            common.gzip_bounded(raw, archive, r.check)
            record = {
                "name": "lame", "reference": ref, "archive": archive.name,
                "sha256": common.sha_file(archive), "bytes": archive.stat().st_size,
                "raw_tar_sha256": common.sha_file(raw), "inventory": inv,
                "fixed_operative_revision": int(common.REV),
                "fixed_peg_revision": int(common.REV),
                "repository_relative_path": "^/trunk/lame",
            }
            raw.unlink()
            for name in ("lame", "lame-export"):
                shutil.rmtree(r.scratch / name)
            r.check()
            receipt = {
                "schema": "exceptional-public-svn-only-source-proof-v1",
                "scope": "one_svn_repository_only",
                "configured_public_oci_manifest_sha256": MANIFEST,
                "public_oci_config_metadata_sha256": CONFIG,
                "observed_svn_version": svn,
                "records": [record],
                "exceptional_repository_target_count": 4,
                "acquired_source_projection_count": 1,
                "exceptional_repository_not_run_count": 3,
                "all_exceptional_source_projections_acquired": False,
                "not_run": [{"name": row[0], "status": "NOT_RUN",
                             "reason": "outside_this_svn_only_proof"} for row in common.GIT],
                "historical_binary_correspondence_verified": False,
                "transitive_source_completeness_verified": False,
                "notice_completeness_verified": False,
                "relink_verified": False, "release_authorized": False,
                "build_performed": False, "upstream_source_executed": False,
                "proof_not_full_source_distribution": True,
                "scratch_aggregate_limit": "sampled; per-file RLIMIT_FSIZE",
            }
            (output / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf8")
            common.require(common.scratch_size(output) <= common.ARTIFACT_CAP,
                           "total artifact size cap")
            r.check()
    except BaseException:
        shutil.rmtree(output)
        raise


if __name__ == "__main__":
    main()
