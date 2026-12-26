import hashlib
from pathlib import Path
import os
import unittest
from unittest import mock
import libiconv_commit_metadata as p

class CommitMetadataTests(unittest.TestCase):
    def test_raw_commit_exact_object_not_json(self):
        tree="1"*40;parent="2"*40
        body=("tree "+tree+"\nparent "+parent+"\nauthor X <x@example.invalid> 1 +0000\ncommitter X <x@example.invalid> 1 +0000\n\nmessage\n").encode()
        h=hashlib.sha1(b"commit "+str(len(body)).encode()+b"\0"+body).hexdigest()
        info=p.commit_object(body,h,tree)
        self.assertEqual(info["parents"],[parent])
        self.assertEqual(info["body_sha256"],hashlib.sha256(body).hexdigest())
        for raw,commit,tr in ((body+b"x",h,tree),(body,"0"*40,tree),(body,h,"3"*40)):
            with self.assertRaises(ValueError):p.commit_object(raw,commit,tr)
        with self.assertRaises(ValueError):p.commit_object(b"x"*(p.COMMIT_CAP+1),h,tree)
    def test_shallow_refuse_missing_wrong_or_inferred(self):
        commit="a"*40;parents=["b"*40];raw=commit.encode()+b"\n"
        info=p.shallow_identity(raw,commit,parents,True)
        self.assertEqual(info["boundary_commit"],commit)
        for b,ps,v in ((b"",parents,True),(raw,parents,False),(raw,[],True),(raw+b"c"*40+b"\n",parents,True)):
            with self.assertRaises(ValueError):p.shallow_identity(b,commit,ps,v)
    def test_unpinned_stage_metadata_not_accepted(self):
        with self.assertRaises(ValueError):p.stage_metadata_preflight(b"{}",b"{}")
        with self.assertRaises(ValueError):p.stage_metadata_preflight(b"",b"")
    def test_wrong_branch_no_io(self):
        with mock.patch.dict(os.environ,{"GITHUB_REF":"refs/heads/main"},clear=True),mock.patch.object(Path,"cwd") as cwd:
            with self.assertRaises(ValueError):p.main()
            cwd.assert_not_called()
    def test_commit_duplicate_tree_fails(self):
        tree="1"*40;body=("tree "+tree+"\ntree "+tree+"\n\nx").encode()
        h=hashlib.sha1(b"commit "+str(len(body)).encode()+b"\0"+body).hexdigest()
        with self.assertRaises(ValueError):p.commit_object(body,h,tree)
if __name__=="__main__":unittest.main()
