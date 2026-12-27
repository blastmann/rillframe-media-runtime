import hashlib
import unittest
import io
import pathlib
import tempfile
import tarfile
import lzma
import public_source_notices as n
import source_archive_member_manifest as archive

class NoticeTest(unittest.TestCase):
    def fixture(self,path,raw):
        return {"path":path,"type":"file","mode":0o644,"bytes":len(raw),"content_sha256":hashlib.sha256(raw).hexdigest(),"link_target":None}
    def test_exact_public_root_remap_and_capture(self):
        raw=b"LGPL example notice\n"
        witness={"public_origin":"https://example.invalid/parent.git","special_origins":[
            {"public_origin":"https://example.invalid/parent.git","repository":{"relative_repository":"iconv","commit":"a"*40}},
            {"public_origin":"https://example.invalid/gnulib.git","repository":{"relative_repository":"iconv/gnulib","commit":"b"*40}}],
            "archive_root_relative":"iconv","selected":[self.fixture("COPYING",raw),self.fixture("gnulib/LICENSE",raw),self.fixture("src/file.c",b"code")]}
        selected,roots=n.selected_notices(witness)
        self.assertEqual(set(roots),{".","gnulib"})
        self.assertEqual(selected["gnulib/LICENSE"]["source"]["revision"],"b"*40)
        self.assertEqual(n.notice_bytes(raw,selected["COPYING"]),raw)
        with self.assertRaises(ValueError):n.notice_bytes(b"tampered",selected["COPYING"])
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)/"source.tar.xz"
            with tarfile.open(path,"w:xz",format=tarfile.PAX_FORMAT) as tar:
                for name in selected:
                    item=tarfile.TarInfo(name);item.size=len(raw);tar.addfile(item,io.BytesIO(raw))
            output=io.BytesIO();captured={}
            archive.checked_manifest(path,hashlib.sha256(path.read_bytes()).hexdigest(),filtered_tar=output,
                allowed_paths=set(selected),capture_paths=set(selected),captured=captured)
            self.assertEqual(captured,{name:raw for name in selected})
            with self.assertRaises(ValueError):archive.checked_manifest(path,hashlib.sha256(path.read_bytes()).hexdigest(),
                filtered_tar=io.BytesIO(),allowed_paths={"unselected"},capture_paths={"COPYING"},captured={})
    def test_no_unknown_or_binary_notice(self):
        self.assertFalse(n.selected_notices({"selected":[self.fixture("LICENSE",b"test")]})[0])
        row=self.fixture("LICENSE",b"\x00bad")
        with self.assertRaises(ValueError):n.notice_bytes(b"\x00bad",{"row":row})

if __name__=="__main__":unittest.main()
