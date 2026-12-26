"""Ten exact public Git export projections, no build/installation/release."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import time

import exceptional_source_proof as common

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-batch5"
# All tree IDs were independently observed at exact public GitHub commit endpoints.
BATCH = (
    ('sdl', 'https://github.com/libsdl-org/SDL.git', 'e6b2d02cab7a6e0948a607deeb9bcca795cc43f1', '15aeefb611b26305d624d30a6e7dfa6f43fe270c'),
    ('svt-av1', 'https://github.com/AOMediaCodec/SVT-AV1.git', '997cac9ccb55ca91e763019df61d89e5981a490e', '52275389e573d96fda3cccc384fdde1ee117e927'),
    ('harfbuzz', 'https://github.com/harfbuzz/harfbuzz.git', '8b91135df759d0a43ae1774ca9a9f4d2e07eb7fd', '7250c730590a40fa8d90927426e652d0b65f498e'),
    ('kvazaar', 'https://github.com/ultravideo/kvazaar.git', 'e5f407fb94639e54ad9be62013d692dd0445fbbf', 'd883e4dece3f50ef940a65cf551e292173bc7802'),
    ('openapv', 'https://github.com/AcademySoftwareFoundation/openapv.git', 'c1d5c27c43b38345d9caa4fab23fb77384ec5179', '027b121fca6f7ec06d6947ceb0975e2662972598'),
    ('srt', 'https://github.com/Haivision/srt.git', '562958a9947b6fb08cdd5cf4a5b6698dcd7afa36', 'edef602cda94b29f8d880aca8a51d44a01dfc817'),
    ('theora', 'https://github.com/xiph/theora.git', '28fd5ec77f0ad0e07a371cef1047828116f6bd8a', '44c39d6c2b6cc482e51066360104077eed8a8975'),
    ('vmaf', 'https://github.com/Netflix/vmaf.git', '159f2da61118d3b9f20f0ae39cf6bfa7a6057a82', 'b11a1bb2db79c44c95df3f23d977cd439a37a29d'),
    ('vvenc', 'https://github.com/fraunhoferhhi/vvenc.git', '529cef5f31baf6cf3cdd602c701e6314548164e7', 'c32e82a7b131b1fe107302d63b10c960a626c1d2'),
    ('zimg', 'https://github.com/sekrit-twc/zimg.git', '61d7ab240bcb28a8f3161d36a7d27fb1a0576167', '5ca7cd9096b0a44f1ab2e0095d7cdfd28585c29b'),
)


def main():
    common.require(os.environ.get("GITHUB_ACTIONS") == "true"
                   and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push"
                   and os.environ.get("GITHUB_REF") == BRANCH,
                   "only exact hosted public Git batch5 proof branch")
    common.require(shutil.which("git") is not None, "required stock hosted tool missing: git")
    output = Path.cwd() / "windows-public-git-batch5-source-proof-out"
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="public-git-batch5-source-") as scratch:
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
                "schema": "windows-public-git-batch5-source-proof-v1",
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
