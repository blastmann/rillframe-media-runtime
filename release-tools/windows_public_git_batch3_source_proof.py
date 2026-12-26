"""Ten exact public Git export projections, no build/installation/release."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import time

import exceptional_source_proof as common

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-batch3"
# All tree IDs were independently observed at exact public GitHub commit endpoints.
BATCH = (
    ('spirv-cross', 'https://github.com/KhronosGroup/SPIRV-Cross.git', '41c2648c7d1d45b9c97922af2f6ad75e26802c29', 'bf523e1228db22dd2c385413d206022032f03c71'),
    ('lcevcdec', 'https://github.com/v-novaltd/LCEVCdec.git', '86aa4348d8418b04e25dba622bb74d57639a7dfb', '6b1e88e15449de14fa0b6c96cd4a7b4a5373fd90'),
    ('libjxl', 'https://github.com/libjxl/libjxl.git', '191cf7e134add38459a460624ddb5fe7a16a176c', 'f45746f3f24b5b133c87b64eb4cca4754c2b203a'),
    ('libva', 'https://github.com/intel/libva.git', 'ef55beca983c7a6b0fa43ca6ae45a5a8e27a5a42', 'acbc76a16b43743f130fd0f59437bba1c93353c4'),
    ('libpsl', 'https://github.com/rockdaboot/libpsl.git', '06ea770deae17bb2bd4551d3390fe2ef53826a22', '45f6f3a5386aebc2a38b4ea2a4bcb2cd9b603339'),
    ('list', 'https://github.com/publicsuffix/list.git', 'fb7b2f6c14cfb03225337305b59adbc9a0fadc1e', '3add7c0d0d3fcb35d4883685e3dde0f8f396675e'),
    ('opencl-headers', 'https://github.com/KhronosGroup/OpenCL-Headers.git', '7bb4d0f409b4f8087e1a978f67f508d6fe9f2e7f', 'c3f3ed57f69e4fd7c0da1a5629e310ba2501837d'),
    ('opencl-icd-loader', 'https://github.com/KhronosGroup/OpenCL-ICD-Loader.git', '0681b9e7c4dca4ce378cf09dbf299de28ff545ac', '993a48fd3f46c4e6f4cd3c6a95e46e22b83dc7f1'),
    ('libvpl', 'https://github.com/intel/libvpl.git', 'ec718e8ede859f16d29c3cdeba3a3025031bc83d', '13247e546ac95ee4882df7f2ebdc24cfad83ffd8'),
    ('libaribcaption', 'https://github.com/xqq/libaribcaption.git', 'f1fb3be467dab1418a114439e2e74924d93bfbb0', '18055e22f6f4ee1600e727bc9bbf91cb11bed810'),
)


def main():
    common.require(os.environ.get("GITHUB_ACTIONS") == "true"
                   and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push"
                   and os.environ.get("GITHUB_REF") == BRANCH,
                   "only exact hosted public Git batch3 proof branch")
    common.require(shutil.which("git") is not None, "required stock hosted tool missing: git")
    output = Path.cwd() / "windows-public-git-batch3-source-proof-out"
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="public-git-batch3-source-") as scratch:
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
                "schema": "windows-public-git-batch3-source-proof-v1",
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
