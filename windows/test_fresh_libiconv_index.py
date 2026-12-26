"""Synthetic metadata/object/index tests; no public source fetch or source execution."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
import fresh_ffbuild_source_stage as stage
import fresh_libiconv_index as idx

def fixture():
    data=b"synthetic po.m4 baseline\n"
    blob=hashlib.sha1(idx.raw_object("blob",data)).hexdigest()
    rows=[("srcm4/po.m4","100644",blob)]
    tree=stage.tree_hash(rows)
    body=(b"tree "+tree.encode()+b"\nparent "+b"1"*40+
          b"\nauthor Fixture <fixture@example.invalid> 0 +0000\ncommitter Fixture <fixture@example.invalid> 0 +0000\n\nsynthetic only\n")
    commit=hashlib.sha1(idx.raw_object("commit",body)).hexdigest()
    shallow=commit.encode()+b"\n"
    files=[{"path":"srcm4/po.m4","git_mode":"100644","git_blob":blob,"bytes":len(data),"sha256":idx.sha(data)}]
    return data,blob,rows,tree,body,commit,shallow,files

class Metadata(unittest.TestCase):
    def test_exact_raw_commit_and_shallow(self):
        _,_,_,tree,body,commit,shallow,_=fixture()
        m=idx.metadata(body,shallow,commit,tree)
        self.assertEqual(m["commit_object"]["parents"],["1"*40])
        self.assertEqual(m["commit_object"]["body_sha256"],idx.sha(body))
        self.assertEqual(m["shallow_boundary"]["boundary_commit"],commit)
        self.assertFalse(m["original_commit_body_reconstructed"])
        self.assertFalse(m["index_reconstructed"])
        for body2,shallow2,commit2,tree2 in ((body+b"x",shallow,commit,tree),(body,shallow+b"x",commit,tree),
                  (body,shallow,"2"*40,tree),(body,shallow,commit,"2"*40)):
            with self.assertRaises(ValueError):idx.metadata(body2,shallow2,commit2,tree2)
        with self.assertRaises(ValueError):idx.shallow_identity(shallow,commit,[],True)
        with self.assertRaises(ValueError):idx.shallow_identity(shallow,commit,["1"*40],False)
    def test_capture_same_owned_bare_marker_not_invented(self):
        _,_,_,tree,body,commit,shallow,_=fixture()
        calls=[]
        class Runner:
            def run(self,argv,repo,**kwargs):
                calls.append(argv)
                if argv[-3:]==["cat-file","commit",commit]:return body
                if argv[-2:]==["rev-parse","--is-shallow-repository"]:return b"true\n"
                raise AssertionError("Unexpected Git command")
        with tempfile.TemporaryDirectory() as d:
            repo=Path(d);(repo/"shallow").write_bytes(shallow)
            b,m,meta=idx.capture_metadata(Runner(),repo,commit,tree)
            self.assertEqual((b,m),(body,shallow));self.assertTrue(meta["metadata_from_same_fetch"])
            self.assertTrue(all(x[:len(idx.LOCAL_GIT)]==idx.LOCAL_GIT for x in calls))
            (repo/"shallow").write_bytes(b"forged")
            with self.assertRaises(ValueError):idx.capture_metadata(Runner(),repo,commit,tree)
    def test_exact_object_tree_and_index_parser(self):
        data,blob,rows,tree,body,commit,shallow,files=fixture()
        with tempfile.TemporaryDirectory() as d:
            objects=Path(d)
            self.assertEqual(idx.object_writer(objects,"blob",data,blob),blob)
            self.assertEqual(idx.write_trees(objects,rows),tree)
            self.assertEqual(idx.object_writer(objects,"commit",body,commit),commit)
            self.assertEqual(idx.object_writer(objects,"blob",data,blob),blob)
            with self.assertRaises(ValueError):idx.object_writer(objects,"blob",b"x",blob)
        raw=("100644 "+blob+" 0\tsrcm4/po.m4\0").encode()
        self.assertEqual(idx.parse_index(raw),{"srcm4/po.m4":("100644",blob)})
        for bad in (raw+raw,raw.replace(b"srcm4/po.m4",b"gnulib/a"),raw.replace(b" 0\t",b" 1\t")):
            with self.assertRaises(ValueError):idx.parse_index(bad)
        for setting in ("protocol.allow=never","protocol.https.allow=never","protocol.file.allow=never","core.hooksPath=/dev/null","core.fsmonitor=false"):
            self.assertIn(setting,idx.LOCAL_GIT)
    @unittest.skipUnless(os.name=="posix","Actual local-only Git with POSIX mode witness on hosted Linux")
    def test_actual_local_index_synthetic_no_source_execution(self):
        data,blob,rows,tree,body,commit,shallow,files=fixture()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);scratch=root/"scratch";out=root/"out";work=root/"work"
            scratch.mkdir();out.mkdir();work.mkdir();(work/"srcm4").mkdir();(work/"gnulib").mkdir()
            (work/"srcm4/po.m4").write_bytes(data);(work/"srcm4/po.m4").chmod(0o644)
            runner=stage.Runner(scratch,out)
            proof=idx.reconstruct(runner,work,files,body,shallow,commit,tree)
            self.assertTrue(proof["git_fsck_pass"]);self.assertTrue(proof["tracked_worktree_diff_quiet"])
            self.assertEqual(proof["actual_index_entries"],1);self.assertEqual(proof["po_m4_index_blob"],blob)
            self.assertFalse(proof["network_isolation_verified"])
            self.assertFalse(proof["bootstrap_performed"]);self.assertFalse(proof["compiler_or_linker_executed"])
            self.assertFalse((work/"gnulib/.git").exists())
if __name__=="__main__":unittest.main()
