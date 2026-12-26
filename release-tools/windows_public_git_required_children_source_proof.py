"""Ten exact public Git export projections, no build/installation/release."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import time

import exceptional_source_proof as common

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-required-children"
# All tree IDs were independently observed at exact public GitHub commit endpoints.
BATCH = (
    ('cloudflare-quiche', 'https://github.com/cloudflare/quiche', '7ab6a55cfe471267d61e4d28ba43d41defcd87e0', 'fc70d09b2f1c4574fc393b65cf60e4acd30314c6'),
    ('fuzz-corpora', 'https://github.com/openssl/fuzz-corpora', 'ce771805c094d098c25a218bc8e9f7344eccbc5a', '6acc9c5e5af6a3cd9797c1b918d17f56cbbbf3af'),
    ('gost-engine', 'https://github.com/gost-engine/engine', '74b1f4fddbc2d6de969815b1992ddc1ae7c643fe', '715206237c91c5224178cbc79e4becdd291bac53'),
    ('krb5', 'https://github.com/krb5/krb5', '784c38f50e70a739400cdd3f2620bac2e2788e6c', '5be941a2900287670536e8508a9efc5259e21eab'),
    ('oqs-provider', 'https://github.com/open-quantum-safe/oqs-provider.git', '7bc597c04b534ddea9b6654481deb31ded8e1bbc', '7571e3e199b2e75ca0a46e03960f7f5bc999f269'),
    ('pyca-cryptography', 'https://github.com/pyca/cryptography.git', '0e855f952693c8b730abb2fc5a84dfc69562f210', 'f55a7671895cd5d37af0e4fd2a79185d665fccc3'),
    ('python-ecdsa', 'https://github.com/tlsfuzzer/python-ecdsa', '4096fa01715929e08b97e73f3173aee9d57f2a3f', '9eb000521f189bec9540f607b9f3f20e7a221824'),
    ('tlsfuzzer', 'https://github.com/tlsfuzzer/tlsfuzzer', '61f45d9701294fd87ef92d2a7e3dfb076653a562', '2ba2ae9afbab542ca2fb0220a6414594266b0f7c'),
    ('tlslite-ng', 'https://github.com/tlsfuzzer/tlslite-ng', '77ef321dde1a9e6bcf94d73c80f8789a770d8031', 'b907dd63b7d5e7ae4d5778d9ef0647176c6ecb6e'),
    ('sfparse', 'https://github.com/ngtcp2/sfparse', '4b313cfd2e1b389ae632b36dcd50402307289af2', 'b901dfbf896a540c73d6b7f79d41373a4f653703'),
)


def main():
    common.require(os.environ.get("GITHUB_ACTIONS") == "true"
                   and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push"
                   and os.environ.get("GITHUB_REF") == BRANCH,
                   "only exact hosted public Git required-children proof branch")
    common.require(shutil.which("git") is not None, "required stock hosted tool missing: git")
    output = Path.cwd() / "windows-public-git-required-children-source-proof-out"
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="public-git-required-children-source-") as scratch:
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
                           and len(records) == 10, "incomplete exact batch")
            receipt = {
                "schema": "windows-public-git-required-children-source-proof-v1",
                "scope": "ten_exact_git_repositories_only",
                "batch_repository_target_count": 10,
                "acquired_source_projection_count": 10,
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
