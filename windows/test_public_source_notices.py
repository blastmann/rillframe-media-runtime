import hashlib
import unittest
import io
import pathlib
import tempfile
import tarfile
import lzma
import json
from unittest.mock import patch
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
    def exact_vendor_fixture(self,stage,count,raw=b"example license\n"):
        origin,commit,tree,download,lock,packages=n.VENDOR_NOTICE_PROFILES[stage]
        rows=[self.fixture(f"vendor/crate-{i//2:04d}/LICENSE-{'MIT' if i%2 else 'APACHE'}",raw)
              for i in range(count)]
        return {"schema":"windows-public-ordinary-git-source-witness-v1","status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION",
                "stage":stage,"public_origin":origin,"download_command_sha256":download,
                "git_repository":{"relative_repository":".","commit":commit,"tree":tree},
                "locked_vendor_members_verified":True,
                "selected":rows+[{**self.fixture("Cargo.lock",b"fixture"),"content_sha256":lock}]}

    def test_only_exact_pinned_vendor_counts_can_exceed_ordinary_path_bound(self):
        pins=json.loads(pathlib.Path(__file__).with_name("public-source-origin-pins.json").read_bytes())
        for stage,pin in (("50-rav1e",pins["explicit_origin_candidates"]["50-rav1e"]),
                          ("99-librsvg",pins["recursive_git"]["99-librsvg"])):
            repo=pin.get("git_repository") or pin["git_repositories"][0];vendor=pin["vendor_receipt"]
            self.assertEqual(n.VENDOR_NOTICE_PROFILES[stage],(pin["public_origin"],repo["commit"],repo["tree"],
                pin["download_command_sha256"],vendor["effective_lock_sha256"],vendor["vendor"]["registry_packages"]))
            limit=n.MAX_STAGE_NOTICES+2*vendor["vendor"]["registry_packages"]
            witness=self.exact_vendor_fixture(stage,518)
            self.assertEqual(n.stage_notice_limit(witness),limit)
            selected,_=n.selected_notices(witness)
            self.assertEqual(len(selected),518)
            self.assertEqual(set(selected),{r["path"] for r in witness["selected"] if r["path"]!="Cargo.lock"})
            with self.assertRaisesRegex(ValueError,"count=518/512"):
                n.selected_notices({**witness,"locked_vendor_members_verified":False})
            with self.assertRaisesRegex(ValueError,"count=518/512"):
                n.selected_notices({**witness,"stage":"50-ordinary"})
            for change in ({"download_command_sha256":"0"*64},{"public_origin":"https://other.invalid/repo.git"},
                           {"git_repository":{**witness["git_repository"],"tree":"0"*40}},
                           {"selected":witness["selected"][:-1]+[{**witness["selected"][-1],"content_sha256":"0"*64}]}):
                with self.assertRaisesRegex(ValueError,"pinned vendor notice count identity"):
                    n.selected_notices({**witness,**change})
            with self.assertRaisesRegex(ValueError,f"count={limit+1}/{limit}"):
                n.selected_notices(self.exact_vendor_fixture(stage,limit+1))
        witness=self.exact_vendor_fixture("99-librsvg",518)
        for row in witness["selected"][:-1]:row["bytes"]=n.MAX_NOTICE
        with self.assertRaisesRegex(ValueError,"bytes=135790592/25165824"):
            n.selected_notices(witness)

    def test_aligned_archive_bound_keeps_every_notice_and_default_stays_512(self):
        raw=b"example license\n"
        witness=self.exact_vendor_fixture("99-librsvg",518,raw)
        selected,_=n.selected_notices(witness)
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)/"source.tar.xz"
            with tarfile.open(path,"w:xz",format=tarfile.PAX_FORMAT) as tar:
                for name in selected:
                    item=tarfile.TarInfo(name);item.size=len(raw);tar.addfile(item,io.BytesIO(raw))
            sha=hashlib.sha256(path.read_bytes()).hexdigest()
            for invalid in (n.MAX_STAGE_NOTICES,513,n.MAX_CAPTURE_PATHS+1):
                with self.assertRaises(ValueError):
                    archive.checked_manifest(path,sha,filtered_tar=io.BytesIO(),allowed_paths=set(selected),
                                             capture_paths=set(selected),captured={},capture_limit=invalid)
            output=io.BytesIO();captured={}
            archive.checked_manifest(path,sha,filtered_tar=output,allowed_paths=set(selected),
                                     capture_paths=set(selected),captured=captured,capture_limit=n.stage_notice_limit(witness))
            self.assertEqual(captured,{name:raw for name in selected})
            self.assertTrue(all(n.notice_bytes(value,selected[name])==raw for name,value in captured.items()))

    def test_exact_embedded_profiles_match_actual_source_pins(self):
        pins=json.loads(pathlib.Path(__file__).with_name("public-source-origin-pins.json").read_bytes())
        download,roots=n.EMBEDDED_NOTICE_PROFILES["50-ffnvcodec"]
        pinned=pins["custom_git"]["50-ffnvcodec"]
        self.assertEqual(download,pinned["download_command_sha256"])
        self.assertEqual({root:(origin,revision) for root,(origin,revision,_) in roots.items()},
                         {root:(v["public_origin"],v["actual_commit"]) for root,v in pinned["root_origins"].items()})
        self.assertEqual([len(paths) for _,_,paths in roots.values()],[6,5,5])
        download,roots=n.EMBEDDED_NOTICE_PROFILES["50-kvazaar"]
        pinned=pins["recursive_git"]["50-kvazaar"]
        self.assertEqual(download,pinned["download_command_sha256"])
        self.assertEqual(roots["greatest"][1],next(x["commit"] for x in pinned["git_repositories"] if x["relative_repository"]=="greatest"))

    def test_pinned_greatest_embedded_notice_witness(self):
        witness={"schema":"windows-public-ordinary-git-source-witness-v1","status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION","stage":"50-kvazaar","download_command_sha256":"dcd1d439a70f698b6bf8e8489f21c917c750147c4b5815dd45383ea36a2accaf",
                 "public_origin":"https://github.com/ultravideo/kvazaar.git","git_repository":{"relative_repository":".","commit":"e5f407fb94639e54ad9be62013d692dd0445fbbf"},
                 "acquired_gitlinks":[{"path":"greatest","public_origin":"https://github.com/ultravideo/greatest.git","commit":"60e25ce7658ced49f03b52ac14c553cf6ea33de4"}],
                 "selected":[{"path":"greatest/greatest.h","type":"file","mode":420,"bytes":42375,"content_sha256":"ff7cb575671f6b1766b3d85ef43585fc6a8de627cb379c7bad49b1a3ce8ec3a0","link_target":None}]}
        selected,_=n.selected_notices(witness)
        self.assertEqual(set(selected),{"greatest/greatest.h"})
        self.assertEqual(n.notice_size(selected["greatest/greatest.h"]),797)
        for change in ({"download_command_sha256":"0"*64},{"acquired_gitlinks":[]},
                       {"selected":[{**witness["selected"][0],"content_sha256":"0"*64}]},
                       {"selected":[]}):
            with self.assertRaises(ValueError):n.selected_notices({**witness,**change})

    def test_no_unknown_or_binary_notice(self):
        self.assertFalse(n.selected_notices({"selected":[self.fixture("LICENSE",b"test")]})[0])
        row=self.fixture("LICENSE",b"\x00bad")
        with self.assertRaises(ValueError):n.notice_bytes(b"\x00bad",{"row":row})

if __name__=="__main__":unittest.main()
