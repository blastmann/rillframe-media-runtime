import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

import glib_wrap_policy as wrap


def fixture(root, extra=False, duplicate=False, link=False):
    source=b"[wrap-file]\nfixture\n"
    archive=io.BytesIO()
    with tarfile.open(fileobj=archive,mode="w:gz") as t:
        root_row=tarfile.TarInfo(wrap.ARCHIVE_ROOT)
        root_row.type=tarfile.DIRTYPE;t.addfile(root_row)
        for name in sorted(wrap.FILES)+(["unknown.txt"] if extra else [])+(["COPYING"] if duplicate else []):
            data=("public source "+name+"\n").encode()
            row=tarfile.TarInfo(wrap.ARCHIVE_ROOT+"/"+name);row.size=len(data)
            if link and name=="COPYING":
                row.type=tarfile.SYMTYPE;row.linkname="../../outside";row.size=0;t.addfile(row)
            else:
                t.addfile(row,io.BytesIO(data))
            dest=root/wrap.PREFIX/name;dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(data)
    cache=root/wrap.CACHE;cache.parent.mkdir(parents=True,exist_ok=True);cache.write_bytes(archive.getvalue())
    (root/wrap.WRAP).write_bytes(source)
    return {"wrap_git_blob":hashlib.sha1(b"blob "+str(len(source)).encode()+b"\0"+source).hexdigest(),
            "wrap_source_sha256":hashlib.sha256(archive.getvalue()).hexdigest(),
            "wrap_source_url":"https://example.invalid/source.tar.gz"}


class WrapChecks(unittest.TestCase):
    def test_exact_extracted_members(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=fixture(root);proof=wrap.verify(root,pin)
            self.assertEqual({x["path"] for x in proof["selected"]},{wrap.PREFIX+"/"+x for x in wrap.FILES})
            self.assertEqual(proof["excluded"],[{"path":wrap.CACHE,"reason":"verified_wrap_archive_members_selected"}])
            self.assertEqual(proof["wrap_archive_sha256"],pin["wrap_source_sha256"])
            base={"stage":wrap.STAGE,"status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION","complete_corresponding_source_verified":False,
                  "source_rights_reviewed":False,"tracked_selection_complete":True,"selected":[],"excluded":[]}
            combined=wrap.combine(base,proof)
            self.assertTrue(combined["tracked_selection_complete"])
            self.assertFalse(combined["source_rights_reviewed"])
            self.assertEqual(len(combined["selected"]),5)
            with self.assertRaises(ValueError):
                wrap.combine(combined,proof)

    def test_bad_archive_membership(self):
        for kwargs in ({"extra":True},{"duplicate":True},{"link":True}):
            with self.subTest(kwargs=kwargs),tempfile.TemporaryDirectory() as d:
                root=Path(d);pin=fixture(root,**kwargs)
                with self.assertRaises(ValueError):
                    wrap.verify(root,pin)

    def test_changed_archive_or_wrap_or_extracted(self):
        for path in (wrap.CACHE,wrap.WRAP,wrap.PREFIX+"/libintl.c"):
            with self.subTest(path=path),tempfile.TemporaryDirectory() as d:
                root=Path(d);pin=fixture(root)
                (root/path).write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    wrap.verify(root,pin)

    def test_unknown_extracted_file_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=fixture(root);(root/wrap.PREFIX/".env").write_bytes(b"unknown")
            with self.assertRaises(ValueError):
                wrap.verify(root,pin)


if __name__=="__main__":
    unittest.main()
