import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

import sourceforge_first_tree_observation as p

CONTEXT = {"GITHUB_ACTIONS":"true","RUNNER_OS":"Linux","GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime",
           "GITHUB_EVENT_NAME":"push","GITHUB_REF":p.BRANCH}


class FakeRunner:
    def __init__(self, root, *, wrong_commit=False, wrong_tree=False):
        self.scratch = root
        self.commands = []
        self.wrong_commit, self.wrong_tree = wrong_commit, wrong_tree

    def run(self, argv, **kwargs):
        self.commands.append(argv)
        if "FETCH_HEAD^{commit}" in argv:
            return ("0"*40 if self.wrong_commit else p.REFS["soxr"][1]).encode()
        if "rev-parse" in argv:
            return ("invalid" if self.wrong_tree else "a"*40).encode()
        if "ls-tree" in argv:
            return b"100644 blob "+b"b"*40+b"\tCOPYING\0"
        return b""


class FirstObservationTests(unittest.TestCase):
    def test_exact_fetch_tree_fsck_then_archive(self):
        with tempfile.TemporaryDirectory() as d:
            r = FakeRunner(Path(d))
            row = p.acquire_first_observed(r, "soxr", r.scratch/"source.tar")
            self.assertEqual(row["commit"], p.REFS["soxr"][1])
            self.assertEqual(row["tree"], "a"*40)
            self.assertFalse(row["tree_independently_pre_pinned"])
            self.assertTrue(row["separate_pinned_tree_proof_required"])
            self.assertIn("http.followRedirects=false", r.commands[1])
            self.assertEqual(r.commands[1][-2:], list(p.REFS["soxr"]))
            self.assertIn("fsck", r.commands[4])
            self.assertIn("archive", r.commands[-1])

    def test_commit_or_tree_failure_never_archives(self):
        for flags in ({"wrong_commit":True}, {"wrong_tree":True}):
            with tempfile.TemporaryDirectory() as d:
                r = FakeRunner(Path(d), **flags)
                with self.assertRaises(RuntimeError):
                    p.acquire_first_observed(r, "soxr", r.scratch/"source.tar")
                self.assertFalse(any("archive" in c for c in r.commands))

    def test_wrong_branch_or_repository_before_io(self):
        for env, name in (({**CONTEXT,"GITHUB_REF":p.BRANCH+"-wrong"},"soxr"),(CONTEXT,"other")):
            with mock.patch.dict(os.environ,env,clear=True), mock.patch.object(Path,"cwd") as cwd:
                with self.assertRaises(RuntimeError):
                    p.main(name)
                cwd.assert_not_called()

    @staticmethod
    def fixture(r, name, raw):
        (r.scratch/name).mkdir()
        with tarfile.open(raw,"w") as t:
            item=tarfile.TarInfo("COPYING");item.size=3;t.addfile(item,io.BytesIO(b"abc"))
        url,commit=p.REFS[name]
        return {"url":url,"commit":commit,"tree":"a"*40,"kind":"git_export_projection_first_tree_observation",
                "tree_independently_pre_pinned":False,"separate_pinned_tree_proof_required":True,
                "missing_gitlinks":[]}

    def test_partition_scope_first_observation_and_failure_isolation(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with mock.patch.dict(os.environ,CONTEXT,clear=True), mock.patch.object(Path,"cwd",return_value=root), \
                    mock.patch.object(p.shutil,"which",return_value="synthetic-git"), \
                    mock.patch.object(p,"acquire_first_observed",side_effect=self.fixture):
                p.main("soxr")
            a=root/"windows-sourceforge-first-observation-soxr-out"
            receipt=json.loads((a/"receipt.json").read_text())
            self.assertEqual(receipt["other_repository_not_run"],"opencore-amr")
            self.assertFalse(receipt["independently_pre_pinned_tree_verified"])
            self.assertTrue(receipt["separate_pinned_tree_proof_required"])
            self.assertFalse(receipt["release_authorized"])
            self.assertEqual(sorted(x.name for x in a.iterdir()),["receipt.json","soxr.tar.gz"])
            with mock.patch.dict(os.environ,CONTEXT,clear=True), mock.patch.object(Path,"cwd",return_value=root), \
                    mock.patch.object(p.shutil,"which",return_value="synthetic-git"), \
                    mock.patch.object(p,"acquire_first_observed",side_effect=RuntimeError("blocked")):
                with self.assertRaisesRegex(RuntimeError,"blocked"):
                    p.main("opencore-amr")
            self.assertTrue(a.exists())
            self.assertFalse((root/"windows-sourceforge-first-observation-opencore-amr-out").exists())


if __name__ == "__main__":
    unittest.main()
