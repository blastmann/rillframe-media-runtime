import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

import exceptional_svn_source_proof as p

CONTEXT = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Linux",
           "GITHUB_REPOSITORY": "blastmann/rillframe-media-runtime",
           "GITHUB_EVENT_NAME": "push", "GITHUB_REF": p.BRANCH}


class SvnOnlyProofTests(unittest.TestCase):
    def test_wrong_branch_before_io(self):
        for branch in ("refs/heads/main", p.BRANCH + "-other"):
            with mock.patch.dict(os.environ, {**CONTEXT, "GITHUB_REF": branch}, clear=True), \
                    mock.patch.object(Path, "cwd") as cwd:
                with self.assertRaises(RuntimeError):
                    p.main()
                cwd.assert_not_called()

    def test_missing_svn_before_io(self):
        with mock.patch.dict(os.environ, CONTEXT, clear=True), \
                mock.patch.object(p.shutil, "which", return_value=None), \
                mock.patch.object(Path, "cwd") as cwd:
            with self.assertRaisesRegex(RuntimeError, "missing: svn"):
                p.main()
            cwd.assert_not_called()

    def test_one_svn_projection_no_git(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            def fixture(runner, raw):
                for name in ("lame", "lame-export"):
                    (runner.scratch / name).mkdir()
                with tarfile.open(raw, "w") as t:
                    info = tarfile.TarInfo("COPYING")
                    info.size = 3
                    t.addfile(info, io.BytesIO(b"abc"))
                return {"kind": "svn_export_projection", "url": p.common.SVN,
                        "revision": 7175, "repository_uuid": p.common.SVN_UUID,
                        "externals_not_acquired": True}
            with mock.patch.dict(os.environ, CONTEXT, clear=True), \
                    mock.patch.object(Path, "cwd", return_value=root), \
                    mock.patch.object(p.shutil, "which", return_value="synthetic-tool") as tools, \
                    mock.patch.object(p.common.Runner, "run", return_value=b"1.14.5\n") as run, \
                    mock.patch.object(p.common, "svn_acquire", side_effect=fixture) as svn, \
                    mock.patch.object(p.common, "git_acquire") as git:
                p.main()
                self.assertEqual(tools.call_args_list, [mock.call("svn"), mock.call("tar")])
                run.assert_called_once_with(["svn", "--version", "--quiet"])
                svn.assert_called_once()
                git.assert_not_called()
            output = root / "exceptional-svn-only-source-proof-out"
            receipt = json.loads((output / "receipt.json").read_text())
            self.assertEqual(receipt["exceptional_repository_target_count"], 4)
            self.assertEqual(receipt["acquired_source_projection_count"], 1)
            self.assertEqual(receipt["exceptional_repository_not_run_count"], 3)
            self.assertFalse(receipt["all_exceptional_source_projections_acquired"])
            self.assertFalse(receipt["historical_binary_correspondence_verified"])
            self.assertFalse(receipt["release_authorized"])
            self.assertEqual(receipt["records"][0]["reference"]["revision"], 7175)
            self.assertEqual(sorted(x.name for x in output.iterdir()), ["lame.tar.gz", "receipt.json"])

    def test_failure_not_uploaded(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with mock.patch.dict(os.environ, CONTEXT, clear=True), \
                    mock.patch.object(Path, "cwd", return_value=root), \
                    mock.patch.object(p.shutil, "which", return_value="synthetic-tool"), \
                    mock.patch.object(p.common.Runner, "run", return_value=b"1.14.5\n"), \
                    mock.patch.object(p.common, "svn_acquire", side_effect=RuntimeError("synthetic failure")):
                with self.assertRaisesRegex(RuntimeError, "synthetic failure"):
                    p.main()
            self.assertFalse((root / "exceptional-svn-only-source-proof-out").exists())


if __name__ == "__main__":
    unittest.main()
