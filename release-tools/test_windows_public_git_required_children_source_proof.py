import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

import windows_public_git_required_children_source_proof as p

CONTEXT = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Linux",
           "GITHUB_REPOSITORY": "blastmann/rillframe-media-runtime",
           "GITHUB_EVENT_NAME": "push", "GITHUB_REF": p.BRANCH}


class RequiredChildrenProofTests(unittest.TestCase):
    def test_wrong_branch_before_io(self):
        for branch in ("refs/heads/main", p.BRANCH + "-other"):
            with mock.patch.dict(os.environ, {**CONTEXT, "GITHUB_REF": branch}, clear=True), \
                    mock.patch.object(Path, "cwd") as cwd:
                with self.assertRaises(RuntimeError):
                    p.main()
                cwd.assert_not_called()

    def test_missing_git_before_io(self):
        with mock.patch.dict(os.environ, CONTEXT, clear=True), \
                mock.patch.object(p.shutil, "which", return_value=None), \
                mock.patch.object(Path, "cwd") as cwd:
            with self.assertRaisesRegex(RuntimeError, "missing: git"):
                p.main()
            cwd.assert_not_called()

    @staticmethod
    def fixture(runner, row, raw):
        name, url, commit, tree = row
        (runner.scratch / name).mkdir()
        with tarfile.open(raw, "w") as t:
            info = tarfile.TarInfo("COPYING")
            info.size = 3
            t.addfile(info, io.BytesIO(b"abc"))
        return {"kind": "git_export_projection", "url": url, "commit": commit, "tree": tree,
                "missing_gitlinks": [], "export_attributes_may_omit_or_transform_files": True}

    def test_ten_exact_projections_only(self):
        self.assertEqual([x[0] for x in p.BATCH],
                         ['cloudflare-quiche', 'fuzz-corpora', 'gost-engine', 'krb5', 'oqs-provider', 'pyca-cryptography', 'python-ecdsa', 'tlsfuzzer', 'tlslite-ng', 'sfparse'])
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with mock.patch.dict(os.environ, CONTEXT, clear=True), \
                    mock.patch.object(Path, "cwd", return_value=root), \
                    mock.patch.object(p.shutil, "which", return_value="synthetic-git") as tools, \
                    mock.patch.object(p.common, "git_acquire", side_effect=self.fixture) as git, \
                    mock.patch.object(p.common, "svn_acquire") as svn:
                p.main()
                tools.assert_called_once_with("git")
                self.assertEqual([c.args[1] for c in git.call_args_list], list(p.BATCH))
                svn.assert_not_called()
            output = root / "windows-public-git-required-children-source-proof-out"
            receipt = json.loads((output / "receipt.json").read_text())
            self.assertEqual(receipt["acquired_source_projection_count"], 10)
            self.assertEqual(receipt["batch_repository_target_count"], 10)
            self.assertTrue(receipt["all_batch_source_projections_acquired"])
            self.assertFalse(receipt["all_required_source_projections_acquired"])
            self.assertFalse(receipt["historical_binary_correspondence_verified"])
            self.assertFalse(receipt["release_authorized"])
            self.assertEqual(sorted(x.name for x in output.iterdir()),
                             sorted([x[0] + ".tar.gz" for x in p.BATCH] + ["receipt.json"]))

    def test_failure_after_partial_batch_removes_owned_output(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            def partial(runner, row, raw):
                if row == p.BATCH[2]:
                    raise RuntimeError("synthetic failure")
                return self.fixture(runner, row, raw)
            with mock.patch.dict(os.environ, CONTEXT, clear=True), \
                    mock.patch.object(Path, "cwd", return_value=root), \
                    mock.patch.object(p.shutil, "which", return_value="synthetic-git"), \
                    mock.patch.object(p.common, "git_acquire", side_effect=partial):
                with self.assertRaisesRegex(RuntimeError, "synthetic failure"):
                    p.main()
            self.assertFalse((root / "windows-public-git-required-children-source-proof-out").exists())


if __name__ == "__main__":
    unittest.main()
