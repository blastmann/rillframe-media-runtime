import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

import glib_wrap_policy as wrap
import consumer_package as package
import whole_candidate_handoff as handoff
import public_source_policy as policy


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

    def test_consumer_source_cache_binds_members_but_never_raw_nested_archive(self):
        with tempfile.TemporaryDirectory() as d:
            top=Path(d);root=top/"acq";root.mkdir();pin=fixture(root)
            marker=root/wrap.PREFIX/wrap.MESON_MARKER
            marker.write_bytes((hashlib.sha256((root/wrap.WRAP).read_bytes()).hexdigest()+"\n").encode())
            proof=wrap.verify(root,pin)
            digest=hashlib.sha256((root/wrap.WRAP).read_bytes()).hexdigest()
            record,reason=policy.generated_record(root,wrap.WRAP,digest)
            self.assertIsNone(reason)
            base={"schema":policy.SCHEMA,"stage":wrap.STAGE,"status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION",
                  "complete_corresponding_source_verified":False,"source_rights_reviewed":False,
                  "tracked_selection_complete":True,"selected":[record],"excluded":[]}
            witness=wrap.combine(base,proof)
            source=top/"raw-acquisition.tar.xz"
            with tarfile.open(source,"w:xz") as t:
                for path in sorted(root.rglob("*")):
                    if path.is_file():t.add(path,arcname=path.relative_to(root).as_posix(),recursive=False)
            dest=top/"source.tar.xz"
            result=package.source_without_git(source,handoff.file_identity(source),dest,witness)
            self.assertEqual(result["unknown_payload_member_count"],0)
            self.assertNotIn("regenerated_autotools_omission",result)
            self.assertEqual(result["generated_meson_wrap_marker_omission"],{
                "wrap_git_blob":pin["wrap_git_blob"],"wrap_archive_sha256":pin["wrap_source_sha256"],
                "members":witness["verified_meson_wrap_markers"]})
            with self.assertRaisesRegex(ValueError,"unexpected generated Meson wrap marker role"):
                package.generated_omission_projection({**witness,"stage":"50-libmp3lame"})
            with self.assertRaisesRegex(ValueError,"unexpected regenerated Autotools witness role"):
                package.generated_omission_projection({**witness,"verified_regenerated_omissions":witness["verified_meson_wrap_markers"]})
            with tarfile.open(dest,"r:xz") as t:
                self.assertEqual(set(t.getnames()),{wrap.WRAP}|{wrap.PREFIX+"/"+x for x in wrap.FILES})
                self.assertNotIn(wrap.CACHE,t.getnames())
                self.assertNotIn(wrap.PREFIX+"/"+wrap.MESON_MARKER,t.getnames())
            marker.write_bytes(b"tamper")
            changed=top/"changed-marker.tar.xz"
            with tarfile.open(changed,"w:xz") as t:
                for path in sorted(root.rglob("*")):
                    if path.is_file():t.add(path,arcname=path.relative_to(root).as_posix(),recursive=False)
            with self.assertRaisesRegex(ValueError,"omitted verified acquisition bytes differ"):
                package.source_without_git(changed,handoff.file_identity(changed),top/"changed-marker-clean.tar.xz",witness)
            marker.write_bytes((hashlib.sha256((root/wrap.WRAP).read_bytes()).hexdigest()+"\n").encode())
            (root/wrap.PREFIX/"libintl.c").write_bytes(b"tamper")
            second=top/"changed.tar.xz"
            with tarfile.open(second,"w:xz") as t:
                for path in sorted(root.rglob("*")):
                    if path.is_file():t.add(path,arcname=path.relative_to(root).as_posix(),recursive=False)
            with self.assertRaises(ValueError):
                package.source_without_git(second,handoff.file_identity(second),top/"changed-clean.tar.xz",witness)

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

    def test_meson_wrap_marker_is_exact_acquisition_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=fixture(root)
            marker=root/wrap.PREFIX/wrap.MESON_MARKER
            marker.write_bytes((hashlib.sha256((root/wrap.WRAP).read_bytes()).hexdigest()+"\n").encode())
            proof=wrap.verify(root,pin)
            self.assertEqual(len(proof["selected"]),5)
            self.assertEqual(proof["excluded"][1],{"path":wrap.PREFIX+"/"+wrap.MESON_MARKER,
                "reason":"verified_meson_wrap_hash_marker","content_sha256":hashlib.sha256(marker.read_bytes()).hexdigest()})
            marker.write_bytes(b"a"*64+b"\n")
            with self.assertRaisesRegex(ValueError,"marker checksum drift"):
                wrap.verify(root,pin)
            marker.write_bytes(b"a"*66)
            with self.assertRaisesRegex(ValueError,"exceeds cap"):
                wrap.verify(root,pin)

    def test_zero_meson_directory_lock_is_verified_not_source(self):
        with tempfile.TemporaryDirectory() as d:
            top=Path(d);root=top/"acq";root.mkdir();pin=fixture(root)
            lock=root/"subprojects/.wraplock"
            lock.write_bytes(b"")
            proof=wrap.verify(root,pin)
            self.assertEqual(proof["verified_meson_wrap_lock"][0]["path"],"subprojects/.wraplock")
            self.assertEqual(proof["verified_meson_wrap_lock"][0]["bytes"],0)
            base={"schema":policy.SCHEMA,"stage":wrap.STAGE,"status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION",
                  "complete_corresponding_source_verified":False,"source_rights_reviewed":False,"selected":[],"excluded":[]}
            witness=wrap.combine(base,proof)
            def stage_archive(name):
                out=top/name
                with tarfile.open(out,"w:xz") as t:
                    for path in sorted(root.rglob("*")):
                        if path.is_file():t.add(path,arcname=path.relative_to(root).as_posix(),recursive=False)
                return out
            wrap_row,reason=policy.generated_record(root,wrap.WRAP,hashlib.sha256((root/wrap.WRAP).read_bytes()).hexdigest())
            self.assertIsNone(reason);witness["selected"].append(wrap_row)
            raw=stage_archive("raw.tar.xz")
            result=package.source_without_git(raw,handoff.file_identity(raw),top/"filtered.tar.xz",witness)
            self.assertEqual(result["unknown_payload_member_count"],0)
            self.assertEqual(result["generated_meson_wrap_lock_omission"]["members"],witness["verified_meson_wrap_lock"])
            with tarfile.open(top/"filtered.tar.xz","r:xz") as t:self.assertNotIn("subprojects/.wraplock",t.getnames())
            lock.write_bytes(b"not a lock")
            with self.assertRaises(ValueError):wrap.verify(root,pin)
            changed=stage_archive("changed.tar.xz")
            with self.assertRaisesRegex(ValueError,"omitted verified acquisition bytes differ"):
                package.source_without_git(changed,handoff.file_identity(changed),top/"changed-filtered.tar.xz",witness)

    def test_unknown_extracted_file_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=fixture(root);(root/wrap.PREFIX/".env").write_bytes(b"unknown")
            with self.assertRaises(ValueError):
                wrap.verify(root,pin)


if __name__=="__main__":
    unittest.main()
