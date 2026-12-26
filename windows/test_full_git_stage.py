import hashlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import full_git_stage as p

def oid(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def row(name,b,mode="100644"):return (name,mode,oid(b))
def stream(rows, data):
    return io.BytesIO(b"".join((f"{h} blob {len(data[name])}\n".encode()+data[name]+b"\n") for name,mode,h in rows))

class FullStageTests(unittest.TestCase):
    def test_canonical_nested_tree(self):
        a=b"A";b=b"B";rows=[row("x/a",a),row("x.c",b)]
        inner=b"100644 a\0"+bytes.fromhex(oid(a))
        sub=hashlib.sha1(b"tree "+str(len(inner)).encode()+b"\0"+inner).digest()
        outer=b"100644 x.c\0"+bytes.fromhex(oid(b))+b"40000 x\0"+sub
        self.assertEqual(p.tree_hash(rows),hashlib.sha1(b"tree "+str(len(outer)).encode()+b"\0"+outer).hexdigest())
    def test_tree_paths_and_modes(self):
        h=oid(b"a").encode();good=b"100755 blob "+h+b"\ta\0"
        self.assertEqual(p.parse_tree(good,"sources/iconv"),[("a","100755",h.decode())])
        for bad in (good+good,b"160000 commit "+h+b"\tsub\0",b"100644 blob "+h+b"\t../a\0",
                    b"100644 blob "+h+b"\t.git/config\0",good+b"100644 blob "+h+b"\ta/b\0",
                    b"100644 blob "+h+b"\t/a\0",good[:-1]):
            with self.assertRaises(ValueError):p.parse_tree(bad,"sources/iconv")
    def test_nested_mount_collision(self):
        p.nested_preflight([row("a",b"a"),row("gnulib-copy/file",b"x")],"gnulib")
        for name in ("gnulib","gnulib/a"):
            with self.assertRaises(ValueError):p.nested_preflight([row(name,b"x")],"gnulib")
    def test_sizes_fail_closed(self):
        h=oid(b"a")
        self.assertEqual(p.parse_sizes((h+" blob 1\n").encode(),[h]),{h:1})
        for v in (h+" tree 1\n",h+" blob 9999999999\n",h+" blob -1\n",h+" blob 01\n",h+" missing\n",h+" blob 1\n"+h+" blob 1\n"):
            with self.assertRaises(ValueError):p.parse_sizes(v.encode(),[h])
    def test_materialize_regular_exact_bytes_duplicate_oid(self):
        data={"a":b"\x00abc","b/c":b"\x00abc"};rows=[row(n,v,"100755" if n=="a" else "100644") for n,v in data.items()]
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/"stage"
            receipt=p.materialize_stream(stream(rows,data),rows,{oid(v):len(v) for v in data.values()},dest)
            self.assertEqual(len(receipt),2)
            for name,b in data.items():self.assertEqual((dest/name).read_bytes(),b)
            self.assertEqual(receipt[0]["git_blob"],oid(data["a"]))
    def test_payload_cap_and_tamper(self):
        rows=[row("a",b"abcd")];h=rows[0][2]
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/"stage"
            with self.assertRaises(ValueError):p.materialize_stream(stream(rows,{"a":b"abcd"}),rows,{h:4},target,cap=3)
            self.assertFalse(target.exists())
            with self.assertRaises(ValueError):p.materialize_stream(stream(rows,{"a":b"dcba"}),rows,{h:4},target)
        with tempfile.TemporaryDirectory() as d:
            st=stream(rows,{"a":b"abcd"}).getvalue()+b"x"
            with self.assertRaises(ValueError):p.materialize_stream(io.BytesIO(st),rows,{h:4},Path(d)/"stage")
    def test_link_graph_internal_and_rejected(self):
        rows=[row("a",b"a"),row("d/l",b"../a","120000"),row("link",b"d/l","120000")]
        p.validate_repo_links(rows,{"d/l":"../a","link":"d/l"})
        for target in ("../outside","/etc","a/no"):
            with self.assertRaises(ValueError):
                p.relative_link("link",target)
                p.validate_repo_links(rows,{"d/l":"../a","link":target})
        with self.assertRaises(ValueError):p.validate_repo_links(rows,{"link":"d/l","d/l":"../link"})
        with self.assertRaises(ValueError):p.validate_repo_links(rows,{"link":"missing","d/l":"../a"})
    @unittest.skipUnless(os.name=="posix","actual symlinks on hosted Linux")
    def test_blob_symlink_and_unsafe_destination_ancestor(self):
        data={"a":b"a","d/l":b"../a"};rows=[row(n,b,"120000" if n=="d/l" else "100644") for n,b in data.items()]
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            dest=root/"stage"
            p.materialize_stream(stream(rows,data),rows,{oid(v):len(v) for v in data.values()},dest)
            self.assertTrue((dest/"d/l").is_symlink());self.assertEqual(os.readlink(dest/"d/l"),"../a")
            (root/"alias").symlink_to(dest,target_is_directory=True)
            with self.assertRaises(ValueError):p.materialize_stream(stream(rows,data),rows,{oid(v):len(v) for v in data.values()},root/"alias"/"nested")
            self.assertFalse((dest/"nested").exists())
    def test_exact_branch_and_canonical_identity(self):
        with mock.patch.dict(os.environ,{"GITHUB_REF":"refs/heads/main"},clear=True),mock.patch.object(Path,"cwd") as cwd:
            with self.assertRaises(ValueError):p.main()
            cwd.assert_not_called()
        name,original,canonical,*_=p.PROFILE[0];suffix="/info/refs?service=git-upload-pack"
        with mock.patch.object(p,"head",side_effect=[(302,{"Location":canonical+suffix}),(200,{"Content-Type":"application/x-git-upload-pack-advertisement"})]) as h:
            self.assertFalse(p.canonical_identity(original,canonical)["redirects_followed"])
            self.assertEqual(h.call_args_list,[mock.call(original+suffix),mock.call(canonical+suffix)])
        with mock.patch.object(p,"head",return_value=(302,{"Location":"https://mirror.invalid"})):
            with self.assertRaises(ValueError):p.canonical_identity(original,canonical)
if __name__=="__main__":unittest.main()
