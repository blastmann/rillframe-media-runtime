"""First-observation only: exact public SourceForge commit, no prior tree pin."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import time

import exceptional_source_proof as common

BRANCH = "refs/heads/proof/windows-media-source-acquisition-20261226-sourceforge-first-observation"
REFS = {
    "soxr": ("https://git.code.sf.net/p/soxr/code", "945b592b70470e29f917f4de89b4281fbbd540c0"),
    "opencore-amr": ("https://git.code.sf.net/p/opencore-amr/code", "7dba8c32238418ce0b316a852b2224df586ca896"),
}


def acquire_first_observed(r, name, raw):
    """Separate implementation; do not weaken common pre-pinned tree exporter."""
    url, commit = REFS[name]
    checkout = r.scratch / name
    checkout.mkdir()
    git = ["git", "-c", "credential.helper=", "-c", "core.hooksPath=/dev/null",
           "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
           "-c", "http.followRedirects=false", "-c", "fetch.fsckObjects=true",
           "-c", "transfer.fsckObjects=true", "-c", "fetch.unpackLimit=1"]
    r.run(git + ["init", "--bare", "."], cwd=checkout)
    r.run(git + ["fetch", "--no-tags", "--no-recurse-submodules", "--depth=1", url, commit], cwd=checkout)
    common.require(r.run(git + ["rev-parse", "FETCH_HEAD^{commit}"], cwd=checkout).decode("ascii").strip() == commit,
                   "first-observed exact commit mismatch")
    tree = r.run(git + ["rev-parse", commit + "^{tree}"], cwd=checkout).decode("ascii").strip()
    common.require(re.fullmatch(r"[0-9a-f]{40}", tree) and tree != "0"*40, "invalid observed tree identity")
    r.run(git + ["fsck", "--strict", "--no-reflogs", commit], cwd=checkout)
    # The fixed commit cryptographically binds its tree; no prior independently
    # observed tree pin exists. The subsequent separate pinned-tree proof is required.
    rows = r.run(git + ["ls-tree", "-r", "-z", commit], cwd=checkout, stdout_cap=common.TREE_LIST_CAP)
    gitlinks, paths = [], set()
    for entry in rows.split(b"\0"):
        if not entry:
            continue
        header, path = entry.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split()
        common.require(re.fullmatch(r"[0-9a-f]{40}", oid) and
                       (mode, kind) in {("100644", "blob"), ("100755", "blob"), ("120000", "blob"), ("160000", "commit")},
                       "invalid tree row")
        path = str(common.safe_path(path.decode("utf8")))
        common.require(path not in paths, "duplicate tree path")
        paths.add(path)
        if mode == "160000":
            gitlinks.append({"path": path, "commit": oid})
    common.require(bool(paths), "empty tree")
    # No checkout of working-tree code and no execution.
    r.run(git + ["archive", "--format=tar", commit], cwd=checkout, target=raw)
    return {"kind": "git_export_projection_first_tree_observation", "url": url, "commit": commit,
            "tree": tree, "tree_independently_pre_pinned": False, "separate_pinned_tree_proof_required": True,
            "missing_gitlinks": gitlinks, "export_attributes_may_omit_or_transform_files": True}


def main(name):
    common.require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_OS") == "Linux"
                   and os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
                   and os.environ.get("GITHUB_EVENT_NAME") == "push" and os.environ.get("GITHUB_REF") == BRANCH,
                   "only exact hosted SourceForge first-observation proof branch")
    common.require(name in REFS, "unknown exact repository")
    common.require(shutil.which("git") is not None, "required stock hosted tool missing: git")
    output = Path.cwd() / ("windows-sourceforge-first-observation-" + name + "-out")
    common.require(not output.exists(), "proof output already exists")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="sourceforge-first-observation-" + name + "-") as scratch:
            r = common.Runner(Path(scratch), output)
            raw = r.scratch / "source.tar"
            ref = acquire_first_observed(r, name, raw)
            url, commit = REFS[name]
            common.require(ref["url"] == url and ref["commit"] == commit
                           and ref["tree_independently_pre_pinned"] is False
                           and ref["separate_pinned_tree_proof_required"] is True, "unexpected first observation ref")
            inv = common.inspect_tar(raw, lambda: common.require(
                time.monotonic() < r.deadline, "source proof total time limit"))
            target = output / (name + ".tar.gz")
            common.gzip_bounded(raw, target, r.check)
            record = {"name": name, "reference": ref, "archive": target.name, "sha256": common.sha_file(target),
                      "bytes": target.stat().st_size, "raw_tar_sha256": common.sha_file(raw), "inventory": inv}
            raw.unlink()
            shutil.rmtree(r.scratch / name)
            r.check()
            receipt = {"schema": "windows-public-sourceforge-first-tree-observation-v1",
                       "scope": "one_fixed_original_repository_only", "selected_repository": name,
                       "records": [record], "acquired_source_projection_count": 1,
                       "other_repository_not_run": next(n for n in REFS if n != name),
                       "independently_pre_pinned_tree_verified": False, "separate_pinned_tree_proof_required": True,
                       "all_required_source_projections_acquired": False,
                       "historical_binary_correspondence_verified": False,
                       "transitive_source_completeness_verified": False, "notice_completeness_verified": False,
                       "relink_verified": False, "release_authorized": False, "build_performed": False,
                       "upstream_source_executed": False, "proof_not_full_source_distribution": True,
                       "scratch_aggregate_limit": "sampled; per-file RLIMIT_FSIZE"}
            (output / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf8")
            common.require(common.scratch_size(output) <= common.ARTIFACT_CAP, "total artifact size cap")
            r.check()
    except BaseException:
        shutil.rmtree(output)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("repository", choices=tuple(REFS))
    main(parser.parse_args().repository)
