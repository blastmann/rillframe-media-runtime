"""Two exact public Git export projections, no build/installation/release."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import time

import exceptional_source_proof as common

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-canonical-relocations"
# All tree IDs were independently observed at exact public GitHub commit endpoints.
BATCH = (
    ('pkcs11-provider', 'https://github.com/openssl-projects/pkcs11-provider.git', '64fc325ac0f91d03d76b3546df2998d3a38c525b', '4bbacbb537e5a956531900c42a55caf51dc2b22d'),
    ('wycheproof', 'https://github.com/C2SP/wycheproof.git', 'aca47066256c167f0ce04d611d718cc85654341e', '18c0aa510b2ffdd9c1c385a6d5626742d04f265d'),
)


# Explicit prior metadata observations; never follow a Git redirect.
RELOCATIONS = [{'name': 'pkcs11-provider',
  'original_api': 'https://api.github.com/repos/latchset/pkcs11-provider',
  'observed_no_follow_http_status': 301,
  'observed_location': 'https://api.github.com/repositories/516051880',
  'stable_repository_id': 516051880,
  'canonical_full_name': 'openssl-projects/pkcs11-provider',
  'canonical_url': 'https://github.com/openssl-projects/pkcs11-provider.git',
  'canonical_metadata_http_status': 200,
  'observed_public': True},
 {'name': 'wycheproof',
  'original_api': 'https://api.github.com/repos/google/wycheproof',
  'observed_no_follow_http_status': 301,
  'observed_location': 'https://api.github.com/repositories/73226302',
  'stable_repository_id': 73226302,
  'canonical_full_name': 'C2SP/wycheproof',
  'canonical_url': 'https://github.com/C2SP/wycheproof.git',
  'canonical_metadata_http_status': 200,
  'observed_public': True}]

def main():
    common.require(os.environ.get("GITHUB_ACTIONS") == "true"
                   and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push"
                   and os.environ.get("GITHUB_REF") == BRANCH,
                   "only exact hosted public Git canonical-relocations proof branch")
    common.require(shutil.which("git") is not None, "required stock hosted tool missing: git")
    common.require([(row[0], row[1]) for row in BATCH] == [(r["name"], r["canonical_url"]) for r in RELOCATIONS], "canonical repository scope mismatch")
    output = Path.cwd() / "windows-public-git-canonical-relocations-source-proof-out"
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="public-git-canonical-relocations-source-") as scratch:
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
                "schema": "windows-public-git-canonical-relocations-source-proof-v1",
                "scope": "two_exact_git_repositories_only",
                "batch_repository_target_count": 2,
                "acquired_source_projection_count": 2,
                "all_batch_source_projections_acquired": True,
                "all_required_source_projections_acquired": False,
                "records": records,
                "canonical_relocations_prior_metadata_observations": RELOCATIONS,
                "repository_relocation_reverified_by_this_hosted_run": False,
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
