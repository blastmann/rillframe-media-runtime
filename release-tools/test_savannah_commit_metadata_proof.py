import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zlib

import savannah_commit_metadata_proof as p


def commit_fixture(body):
    raw = b"commit " + str(len(body)).encode() + b"\0" + body
    return zlib.compress(raw), hashlib.sha1(raw).hexdigest()


class MetadataTests(unittest.TestCase):
    def test_exact_commit(self):
        blob, sha = commit_fixture(b"tree " + b"a"*40 + b"\n\nmsg\n")
        self.assertEqual(p.decode_commit(blob, sha)[0], "a"*40)
        with self.assertRaisesRegex(RuntimeError, "SHA1"):
            p.decode_commit(blob, "b"*40)

    def test_wrong_type_malformed_and_bounds(self):
        raw = b"blob 3\0abc"
        with self.assertRaisesRegex(RuntimeError, "commit object"):
            p.decode_commit(zlib.compress(raw), hashlib.sha1(raw).hexdigest())
        for body in (b"tree b\n\nmsg", b"tree "+b"a"*40+b"\ntree "+b"b"*40+b"\n\nmsg"):
            blob, sha = commit_fixture(body)
            with self.assertRaisesRegex(RuntimeError, "tree header"):
                p.decode_commit(blob, sha)
        blob, sha = commit_fixture(b"tree " + b"a"*40 + b"\n\n" + b"x"*p.CAP)
        with self.assertRaisesRegex(RuntimeError, "oversized"):
            p.decode_commit(blob, sha)
        blob, sha = commit_fixture(b"tree " + b"a"*40 + b"\n\nmsg")
        with self.assertRaisesRegex(RuntimeError, "invalid"):
            p.decode_commit(blob+b"x", sha)

    def test_wrong_relocation_stops_before_get(self):
        with mock.patch.object(p, "http", return_value=(302, {"Location":"https://wrong.invalid"}, b"")) as request:
            with self.assertRaisesRegex(RuntimeError, "relocation"):
                p.acquire(*p.REFS[0])
            self.assertEqual(request.call_count, 1)

    def test_503_no_retry(self):
        name, commit = p.REFS[0]
        canonical = "https://https.git.savannah.gnu.org/git/" + name + ".git/info/refs?service=git-upload-pack"
        with mock.patch.object(p, "http", side_effect=[(302,{"Location":canonical},b""),
                 (200,{"Content-Type":"application/x-git-upload-pack-advertisement"},b""),
                 (503,{},b"")]) as request:
            with self.assertRaisesRegex(RuntimeError, "HTTP 503"):
                p.acquire(name, commit)
            self.assertEqual(request.call_count, 3)
            self.assertEqual(request.call_args.args[0], "GET")

    def test_branch_and_partial_cleanup(self):
        context = {"GITHUB_ACTIONS":"true","RUNNER_OS":"Linux","GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime",
                   "GITHUB_EVENT_NAME":"push","GITHUB_REF":p.BRANCH}
        with mock.patch.dict(os.environ,{**context,"GITHUB_REF":p.BRANCH+"-wrong"},clear=True), mock.patch.object(Path,"cwd") as cwd:
            with self.assertRaises(RuntimeError):
                p.main()
            cwd.assert_not_called()
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ,context,clear=True), \
                mock.patch.object(Path,"cwd",return_value=Path(d)), \
                mock.patch.object(p,"acquire",side_effect=[({"archive":"libiconv.commit.zlib"},b"fake"),RuntimeError("blocked")]):
            with self.assertRaisesRegex(RuntimeError,"blocked"):
                p.main()
            self.assertFalse((Path(d)/"windows-savannah-commit-metadata-proof-out").exists())


if __name__ == "__main__":
    unittest.main()
