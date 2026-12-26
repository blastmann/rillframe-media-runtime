"""Ten exact public Git export projections, no build/installation/release."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import time

import exceptional_source_proof as common

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-batch4"
# All tree IDs were independently observed at exact public GitHub and Gitiles commit endpoints.
BATCH = (
    ('libwebp', 'https://chromium.googlesource.com/webm/libwebp', '7dbad401961690e1803006f638add386ac38e6c4', '45da2930b2b7b24c3e9799dd012737d23d5d4d74'),
    ('libvpx', 'https://chromium.googlesource.com/webm/libvpx', '58d53b38c782b67b774b31a4701cfb0890aa6c40', 'e99974dacf9fcef85dd0c222c3207191b2581772'),
    ('aom', 'https://aomedia.googlesource.com/aom', 'e0998479b3383b3e7f1cc62b5d8d44594e99287e', '24174614ec7a1f883c97ef7976b48fbd1b661521'),
    ('libpng', 'https://github.com/glennrp/libpng.git', 'cd08bc1a156bbea2a981977936c7405d985a06f6', '3137b85cd39507443a082b17cec1f0fa7ee13e13'),
    ('little-cms', 'https://github.com/mm2/Little-CMS.git', '98220431139b5d71a9543fa8505e94846dc8fcdf', '18034b97cbaf5179779daff2bb85e427fbcc3056'),
    ('shaderc', 'https://github.com/google/shaderc.git', '3a6c74a0bd91523d55f9b7a134a5e87a353743c1', '707bb5fcbefd825addc6f85db39b5e6abeddaa13'),
    ('openh264', 'https://github.com/cisco/openh264.git', 'd6f1960cdd746f6dc2702d90a4162d483b932782', '15b07b0e7cf5f927b72e57a69a7b02420d222de1'),
    ('libxml2', 'https://github.com/GNOME/libxml2.git', '83ef3a465137a5cbddd9a41a3f426ffb105d6510', 'be449448cad73bc1abb609c1224bc0695efbc2f7'),
    ('openjpeg', 'https://github.com/uclouvain/openjpeg.git', '8314119b067c0fc77834731168daaebd379fdb12', '1902b3d74678ff099ebf649b8070f4260fb76bef'),
    ('snappy', 'https://github.com/google/snappy.git', '946606459314e55d029c85f9a8c46f8809467f0f', '4a9a6002f0c97aff25f94cbd899e6d1449f22620'),
)


def main():
    common.require(os.environ.get("GITHUB_ACTIONS") == "true"
                   and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push"
                   and os.environ.get("GITHUB_REF") == BRANCH,
                   "only exact hosted public Git batch4 proof branch")
    common.require(shutil.which("git") is not None, "required stock hosted tool missing: git")
    output = Path.cwd() / "windows-public-git-batch4-source-proof-out"
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="public-git-batch4-source-") as scratch:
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
                "schema": "windows-public-git-batch4-source-proof-v1",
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
