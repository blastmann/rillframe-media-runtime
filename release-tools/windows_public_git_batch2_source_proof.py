"""Ten exact public Git export projections, no build/installation/release."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import time

import exceptional_source_proof as common

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-batch2"
# All tree IDs were independently observed at exact public GitHub commit endpoints.
BATCH = (
    ('brotli', 'https://github.com/google/brotli.git', 'eb91887887564007363be8e098a1809bae3967b0', 'b2d36507c2af5c52da038d01fe0f57033a5dd05b'),
    ('zstd', 'https://github.com/facebook/zstd.git', '9943ea1f2693dc150750b9b90ab728544431091d', 'fb73124be58775f9a9e5a5070b8fdde99fc5170b'),
    ('libass', 'https://github.com/libass/libass.git', 'cd8fce77b7d7886cee431d8a8b168779df518596', '4b07c24df6bf647dbc0193a8521b4fa361333ea2'),
    ('libunibreak', 'https://github.com/adah1972/libunibreak.git', '9266fa15190eb2017476e6315b5176143a8f80b3', 'e08db17a199760e3ef5469e4335a3d5447a7f428'),
    ('libsamplerate', 'https://github.com/libsndfile/libsamplerate.git', '0844c208f683527c08ea8a80acc13b398aa9c8bf', 'aaeafa8675eca452a6b38dfa1918290e0e495137'),
    ('opus', 'https://github.com/xiph/opus.git', '02ba31e11009478dfde4a0604f2e56a8cefd7548', '4a594a36d31d7bccd14f0d34b474af5edd223b64'),
    ('nghttp2', 'https://github.com/nghttp2/nghttp2.git', '9abd276f53fe5d92642bd9cdd1209340b9abf300', '8496a68239d6d5fdc01875890235a2abcc220861'),
    ('nghttp3', 'https://github.com/ngtcp2/nghttp3.git', '9f2c6106d253655de74b3ac5283e5be36100c90a', '1ad41e53848027f9607c6a6d46fe8b727fa0c3ce'),
    ('ngtcp2', 'https://github.com/ngtcp2/ngtcp2.git', '560ed2ec1ecc30c853a46da203276734f86e136a', 'f15f100254435a1afd90d6a6b0ded7c504d9260c'),
    ('curl', 'https://github.com/curl/curl.git', '94d770a2381180ae43a2e9a747a513a36face97d', 'fc196dd1e44b02d15aa210066347a10474439ccc'),
)


def main():
    common.require(os.environ.get("GITHUB_ACTIONS") == "true"
                   and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push"
                   and os.environ.get("GITHUB_REF") == BRANCH,
                   "only exact hosted public Git batch2 proof branch")
    common.require(shutil.which("git") is not None, "required stock hosted tool missing: git")
    output = Path.cwd() / "windows-public-git-batch2-source-proof-out"
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="public-git-batch2-source-") as scratch:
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
                "schema": "windows-public-git-batch2-source-proof-v1",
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
