import gzip
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

import exceptional_source_proof as p


class SourceProofTests(unittest.TestCase):
    def test_fixed_refs(self):
        self.assertEqual(len(p.GIT), 3)
        for name, url, commit, tree in p.GIT:
            self.assertTrue(url.startswith("https://github.com/"))
            self.assertRegex(commit, r"^[a-f0-9]{40}$")
            self.assertRegex(tree, r"^[a-f0-9]{40}$")
        self.assertEqual(p.REV, "7175")

    def test_wrong_context_rejected_before_io(self):
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(Path, "cwd") as cwd:
            with self.assertRaises(RuntimeError):
                p.main()
            cwd.assert_not_called()

    def test_svn_identity(self):
        data = f"""<info><entry kind="dir" revision="7175"><url>{p.SVN}</url>
        <relative-url>^/trunk/lame</relative-url><repository><root>{p.SVN_ROOT}</root>
        <uuid>{p.SVN_UUID}</uuid></repository></entry></info>""".encode()
        p.check_svn_info(data)
        for fragment, wrong in ((b'7175', b'7176'), (b'kind="dir"', b'kind="file"'),
                                (p.SVN_UUID.encode(), b'unknown'), (b'^/trunk/lame', b'^/trunk/other')):
            with self.assertRaises(RuntimeError):
                p.check_svn_info(data.replace(fragment, wrong, 1))
        with self.assertRaises(RuntimeError):
            p.check_svn_info(b"<!DOCTYPE info>" + data)

    def fixture(self, root, entries):
        raw = root / "source.tar"
        with tarfile.open(raw, "w") as out:
            for name, content, kind in entries:
                info = tarfile.TarInfo(name)
                if kind == "file":
                    info.size = len(content)
                    out.addfile(info, io.BytesIO(content))
                else:
                    info.type = tarfile.SYMTYPE if kind == "symlink" else tarfile.LNKTYPE
                    info.linkname = content
                    out.addfile(info)
        return raw

    def test_notice_inventory_and_determinism(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            raw = self.fixture(root, [("LICENSE", b"synthetic license", "file"),
                                      ("dir/file", b"sample", "file"),
                                      ("dir/link", "../LICENSE", "symlink")])
            inv = p.inspect_tar(raw)
            self.assertEqual(inv["member_count"], 3)
            self.assertEqual(inv["symlinks"], ["dir/link"])
            self.assertEqual(inv["notice_candidates"][0]["path"], "LICENSE")
            a, b = root / "a.tar.gz", root / "b.tar.gz"
            p.gzip_bounded(raw, a)
            p.gzip_bounded(raw, b)
            self.assertEqual(a.read_bytes(), b.read_bytes())
            self.assertEqual(gzip.decompress(a.read_bytes()), raw.read_bytes())

    def test_invalid_and_duplicate_paths(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for path in ("/absolute", "../escape", "a/../escape", "./name", "a//b", "a\\b", "LICENSE"):
                raw = self.fixture(root, [("LICENSE", b"ok", "file"), (path, b"no", "file")])
                with self.assertRaises(RuntimeError):
                    p.inspect_tar(raw)

    def test_invalid_links_and_missing_notice(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for target, kind in (("../escape", "symlink"), ("/absolute", "symlink"), ("LICENSE", "hardlink")):
                raw = self.fixture(root, [("LICENSE", b"ok", "file"), ("link", target, kind)])
                with self.assertRaises(RuntimeError):
                    p.inspect_tar(raw)
            raw = self.fixture(root, [("README.md", b"no", "file")])
            with self.assertRaises(RuntimeError):
                p.inspect_tar(raw)

    def test_caps(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            raw = self.fixture(root, [("LICENSE", b"ok", "file"), ("a", b"file", "file")])
            with mock.patch.object(p, "MEMBER_CAP", 1), self.assertRaises(RuntimeError):
                p.inspect_tar(raw)
            with mock.patch.object(p, "EXPANDED_CAP", 1), self.assertRaises(RuntimeError):
                p.inspect_tar(raw)
            with mock.patch.object(p, "NOTICE_BYTES", 1), self.assertRaises(RuntimeError):
                p.inspect_tar(raw)
            with mock.patch.object(p, "ARTIFACT_CAP", 1), self.assertRaises(RuntimeError):
                p.gzip_bounded(raw, root / "fail.tar.gz")

    def test_git_wrong_tree_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            r = mock.Mock()
            r.scratch = Path(d)
            r.run.side_effect = [b"", b"", p.GIT[0][2].encode(), b"wrong"]
            with self.assertRaises(RuntimeError):
                p.git_acquire(r, p.GIT[0], Path(d) / "source.tar")
            self.assertEqual(r.run.call_count, 4)

    def test_git_wrong_commit_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            r = mock.Mock()
            r.scratch = Path(d)
            r.run.side_effect = [b"", b"", b"wrong"]
            with self.assertRaises(RuntimeError):
                p.git_acquire(r, p.GIT[0], Path(d) / "source.tar")
            self.assertEqual(r.run.call_count, 3)


if __name__ == "__main__":
    unittest.main()
