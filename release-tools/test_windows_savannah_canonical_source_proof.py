import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

import windows_savannah_canonical_source_proof as p

CONTEXT = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Linux",
           "GITHUB_REPOSITORY": "blastmann/rillframe-media-runtime",
           "GITHUB_EVENT_NAME": "push", "GITHUB_REF": p.BRANCH}


class SplitProofTests(unittest.TestCase):
    def test_exact_disjoint_partitions(self):
        self.assertEqual([len(v) for v in p.PARTITIONS.values()], [1, 1])
        self.assertEqual(tuple(row for rows in p.PARTITIONS.values() for row in rows), p.BATCH)
        self.assertEqual([[r[0] for r in p.PARTITIONS[k]] for k in ("libiconv", "gnulib")],
                         [["libiconv"], ["gnulib"]])

    def test_wrong_branch_or_partition_before_io(self):
        for branch, part in (("refs/heads/main", "libiconv"), (p.BRANCH, "all"), (p.BRANCH, "../a")):
            with mock.patch.dict(os.environ, {**CONTEXT, "GITHUB_REF": branch}, clear=True), \
                    mock.patch.object(Path, "cwd") as cwd:
                with self.assertRaises(RuntimeError):
                    p.main(part)
                cwd.assert_not_called()

    def test_official_endpoint_identity_fail_closed_no_redirect_or_mirror(self):
        name, canonical, _, _ = p.BATCH[0]
        suffix = "/info/refs?service=git-upload-pack"
        good = [(302, {"Location": canonical + suffix}, b""),
                (200, {"Content-Type": "application/x-git-upload-pack-advertisement"}, b"")]
        with mock.patch.object(p, "http", side_effect=good) as request:
            row = p.verify_official_canonical_endpoint(name, canonical)
            self.assertFalse(row["redirects_followed"])
            self.assertEqual(request.call_args_list, [
                mock.call("HEAD", "https://git.savannah.gnu.org/git/" + name + ".git" + suffix),
                mock.call("HEAD", canonical + suffix)])
        for failure in ([good[0], (503, {}, b"")], [(302, {"Location": "https://other.invalid/"}, b"")]):
            with mock.patch.object(p, "http", side_effect=failure):
                with self.assertRaises(RuntimeError):
                    p.verify_official_canonical_endpoint(name, canonical)
        with mock.patch.object(p, "http") as request:
            with self.assertRaises(RuntimeError):
                p.verify_official_canonical_endpoint(name, "https://github.com/arthenica/libiconv.git")
            request.assert_not_called()

    def test_libiconv_only_branch_accepts_exact_libiconv_and_refuses_other_partition(self):
        with mock.patch.dict(os.environ,{**CONTEXT,"GITHUB_REF":p.LIBICONV_ONLY_BRANCH},clear=True), \
                mock.patch.object(Path,"cwd") as cwd:
            with self.assertRaises(RuntimeError):
                p.main("gnulib")
            cwd.assert_not_called()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with mock.patch.dict(os.environ,{**CONTEXT,"GITHUB_REF":p.LIBICONV_ONLY_BRANCH},clear=True), \
                    mock.patch.object(Path,"cwd",return_value=root), \
                    mock.patch.object(p.shutil,"which",return_value="synthetic-git"), \
                    mock.patch.object(p,"verify_official_canonical_endpoint",return_value={"redirects_followed":False}) as check, \
                    mock.patch.object(p.common,"git_acquire",side_effect=self.fixture) as fetch:
                p.main("libiconv")
                check.assert_called_once_with(p.BATCH[0][0],p.BATCH[0][1])
                self.assertEqual([c.args[1] for c in fetch.call_args_list],list(p.PARTITIONS["libiconv"]))
            receipt=json.loads((root/"windows-public-git-savannah-canonical-libiconv-source-proof-out"/"receipt.json").read_text())
            self.assertFalse(receipt["all_batch_source_projections_acquired"])
            self.assertEqual(receipt["not_run_in_this_partition"],[{"name":"gnulib","partition":"gnulib","status":"NOT_RUN","reason":"outside_this_partition"}])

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

    def test_receipts_and_output_isolation_for_each_partition(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for part in p.PARTITIONS:
                with mock.patch.dict(os.environ, CONTEXT, clear=True), \
                        mock.patch.object(Path, "cwd", return_value=root), \
                        mock.patch.object(p, "verify_official_canonical_endpoint", return_value={"redirects_followed": False}), \
                        mock.patch.object(p.shutil, "which", return_value="synthetic-git"), \
                        mock.patch.object(p.common, "git_acquire", side_effect=self.fixture) as git, \
                        mock.patch.object(p.common, "svn_acquire") as svn:
                    p.main(part)
                    self.assertEqual([c.args[1] for c in git.call_args_list], list(p.PARTITIONS[part]))
                    svn.assert_not_called()
                output = root / f"windows-public-git-savannah-canonical-{part}-source-proof-out"
                receipt = json.loads((output / "receipt.json").read_text())
                self.assertEqual(receipt["partition"], part)
                self.assertEqual(receipt["acquired_source_projection_count"], len(p.PARTITIONS[part]))
                self.assertTrue(receipt["all_partition_source_projections_acquired"])
                self.assertFalse(receipt["all_batch_source_projections_acquired"])
                self.assertFalse(receipt["all_required_source_projections_acquired"])
                self.assertFalse(receipt["historical_binary_correspondence_verified"])
                self.assertFalse(receipt["release_authorized"])
                self.assertEqual(len(receipt["not_run_in_this_partition"]), 2-len(p.PARTITIONS[part]))
                self.assertEqual(sorted(x.name for x in output.iterdir()),
                                 sorted([x[0]+".tar.gz" for x in p.PARTITIONS[part]] + ["receipt.json"]))
            self.assertEqual(len(list(root.iterdir())), 2)

    def test_failure_keeps_other_partition_output(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            a = root / "windows-public-git-savannah-canonical-libiconv-source-proof-out"
            a.mkdir()
            (a / "existing").write_text("untouched")
            with mock.patch.dict(os.environ, CONTEXT, clear=True), \
                    mock.patch.object(Path, "cwd", return_value=root), \
                    mock.patch.object(p, "verify_official_canonical_endpoint", return_value={"redirects_followed": False}), \
                        mock.patch.object(p.shutil, "which", return_value="synthetic-git"), \
                    mock.patch.object(p.common, "git_acquire", side_effect=RuntimeError("fixture failure")):
                with self.assertRaisesRegex(RuntimeError, "fixture failure"):
                    p.main("gnulib")
            self.assertFalse((root / "windows-public-git-savannah-canonical-gnulib-source-proof-out").exists())
            self.assertEqual((a / "existing").read_text(), "untouched")


if __name__ == "__main__":
    unittest.main()
