"""Synthetic XZ/TAR fixtures: no real source, extraction, network or native build."""
from __future__ import annotations

import io
import json
import lzma
import shutil
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import fresh_whole_prefix as whole
import source_archive_member_manifest as m


def regular(name, data, mode=0o644, *, mtime=0, uid=0, pax=None):
    item = tarfile.TarInfo(name)
    item.size = len(data);item.mode=mode;item.mtime=mtime;item.uid=uid
    item.pax_headers = {} if pax is None else pax
    return item,data


def link(name,target,typ=tarfile.SYMTYPE):
    item=tarfile.TarInfo(name);item.type=typ;item.linkname=target;item.mode=0o777
    return item,b""


def directory(name):
    item=tarfile.TarInfo(name);item.type=tarfile.DIRTYPE;item.mode=0o755
    return item,b""


def tar(rows,fmt=tarfile.GNU_FORMAT,*,pax=None):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w",format=fmt,pax_headers=pax) as archive:
        for item,data in rows:
            archive.addfile(item,io.BytesIO(data) if item.isreg() else None)
    return out.getvalue()


class ManifestTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve();self.count=0

    def put(self,raw,*,preset=0,tail=b""):
        self.count+=1
        path=self.root/f"archive-{self.count}.tar.xz"
        path.write_bytes(lzma.compress(raw,preset=preset)+tail)
        return path,whole.sha(path.read_bytes())

    def scan(self,rows,fmt=tarfile.GNU_FORMAT,**kwargs):
        return m.checked_manifest(*self.put(tar(rows,fmt,**kwargs)))

    def test_compressed_and_header_drift_but_observed_members_equal(self):
        left=self.scan([directory("./"),regular("./src/a.c",b"int a;",mtime=1),regular("README",b"x")])
        right=m.checked_manifest(*self.put(tar([regular("README",b"x",uid=1000),
            regular("src/a.c",b"int a;",mtime=200),directory(".")]),preset=6))
        diff=m.compare(left,right)
        self.assertNotEqual(left["archive"],right["archive"])
        self.assertEqual(left["member_manifest_sha256"],right["member_manifest_sha256"])
        self.assertFalse(diff["ordered_raw_header_and_padding_match"])
        self.assertEqual(diff["classification"],"recorded_member_fields_match_container_or_header_differs")
        self.assertTrue(all(diff[key] is False for key in m.NEGATIVE))

    def test_compression_only_and_exact_archive_classification(self):
        data=tar([regular("a.txt",b"hello world " * 500)])
        left=m.checked_manifest(*self.put(data,preset=0))
        right=m.checked_manifest(*self.put(data,preset=6))
        self.assertEqual(m.compare(left,left)["classification"],"exact_archive_bytes_match")
        diff=m.compare(left,right)
        self.assertNotEqual(left["archive"],right["archive"])
        self.assertTrue(diff["ordered_raw_header_and_padding_match"])
        self.assertTrue(diff["recorded_member_fields_match"])

    def test_distinguish_git_admin_metadata_drift_from_non_git_members(self):
        left=self.scan([regular("src/a",b"same"),regular(".git/index",b"old")])
        right=self.scan([regular("src/a",b"same"),regular(".git/index",b"new")])
        self.assertEqual(left["non_git_admin_member_manifest_sha256"],right["non_git_admin_member_manifest_sha256"])
        self.assertNotEqual(left["git_admin_member_manifest_sha256"],right["git_admin_member_manifest_sha256"])
        self.assertEqual(m.compare(left,right)["classification"],"recorded_non_git_admin_member_fields_match_git_admin_differs")
        third=self.scan([regular("src/a",b"changed"),regular(".git/index",b"new")])
        self.assertEqual(m.compare(left,third)["classification"],"recorded_non_git_admin_member_fields_differ")

    def test_members_include_content_mode_link_and_presence(self):
        left=self.scan([regular("a",b"same"),regular("b",b"old"),link("c","../../external"),regular("d",b"removed")])
        right=self.scan([regular("a",b"same",0o755),regular("b",b"new"),
                         link("c","elsewhere",tarfile.LNKTYPE),directory("e")])
        diff=m.compare(left,right)
        self.assertEqual(diff["changed_member_paths_sample"],["a","b","c","d","e"])
        self.assertEqual(diff["added_member_count"],1)
        self.assertEqual(diff["removed_member_count"],1)
        self.assertEqual(left["members"][2]["link_target"],"../../external")
        self.assertIsNone(left["members"][2]["content_sha256"])
        self.assertFalse(diff["link_targets_resolved"])
        forged={**left,"members":left["members"]+left["members"][:1]}
        with self.assertRaisesRegex(ValueError,"invalid observed member manifest"):
            m.compare(forged,right)

    def test_supported_pax_and_gnu_long_names(self):
        name="src/"+("x"*110)
        target="relative/"+("y"*110)
        rows=[regular(name,b"content",pax={"mtime":"1.1234"}),link("sym",target)]
        pax=self.scan(rows,tarfile.PAX_FORMAT,pax={"mtime":"123.45"})
        gnu=self.scan(rows,tarfile.GNU_FORMAT)
        self.assertEqual(pax["member_manifest_sha256"],gnu["member_manifest_sha256"])
        self.assertNotEqual(pax["ordered_raw_header_and_padding_sha256"],gnu["ordered_raw_header_and_padding_sha256"])
        self.assertEqual(gnu["members"][1]["link_target"],target)

    def test_reject_unknown_sparse_and_xattr_pax(self):
        for key,value in [("GNU.sparse.size","1"),("SCHILY.xattr.user.test","value"),("vendor.unknown","x")]:
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,"unsupported or duplicate PAX"):
                self.scan([regular("a",b"x",pax={key:value})],tarfile.PAX_FORMAT)
        with self.assertRaisesRegex(ValueError,"unsupported or duplicate PAX"):
            self.scan([regular("a",b"x")],tarfile.PAX_FORMAT,pax={"path":"other"})

    def test_reject_duplicate_and_unsafe_paths(self):
        for name in ("a//b","../x","/absolute","dir/../x","foo\\bar","././x"):
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,"TAR member path"):
                self.scan([regular(name,b"x")])
        with self.assertRaisesRegex(ValueError,"TAR member path"):
            self.scan([regular("a",b"x",pax={"path":"../unsafe"})],tarfile.PAX_FORMAT)
        with self.assertRaisesRegex(ValueError,"duplicate TAR path"):
            self.scan([regular("./a",b"x"),regular("a",b"y")])

    def test_raw_directory_aliases_rejected_before_stdlib_normalization(self):
        for name in ("dir///","./dir///","././","./.","C:/name","./C:/name"):
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,"TAR member path"):
                self.scan([directory(name)])
        # The exact effective GNU/PAX name controls logical path; raw fallback
        # fields must not hide a malformed effective override.
        long_name="long/"+"a"*110+"///"
        with self.assertRaisesRegex(ValueError,"TAR member path"):
            self.scan([directory(long_name)])
        item,data=directory("safe")
        item.pax_headers={"path":"bad///"}
        with self.assertRaisesRegex(ValueError,"TAR member path"):
            self.scan([(item,data)],tarfile.PAX_FORMAT)

    def test_ustar_prefix_and_explicit_areg_type(self):
        name="prefix/" + "a"*100
        result=self.scan([regular(name,b"data")],tarfile.USTAR_FORMAT)
        self.assertEqual(result["members"][0]["path"],name)
        item,data=regular("legacy",b"content")
        item.type=tarfile.AREGTYPE
        self.assertEqual(self.scan([(item,data)],tarfile.USTAR_FORMAT)["members"][0]["type"],"file")
        item,data=regular("legacy/",b"")
        item.type=tarfile.AREGTYPE
        with self.assertRaisesRegex(ValueError,"implicit TAR type"):
            self.scan([(item,data)],tarfile.USTAR_FORMAT)

    @staticmethod
    def retag(first, edits):
        block=bytearray(first[:512])
        for start,raw in edits:
            block[start:start+len(raw)]=raw
        block[148:156]=b" "*8
        block[148:156]=("%06o" % sum(block)).encode("ascii")+b"\x00 "
        return bytes(block)+first[512:]

    def test_gnu_raw_timestamps_are_not_ustar_name_prefix(self):
        original=tar([regular("a.txt",b"x")])
        atime=b"00000000123\0";ctime=b"00000000456\0"
        changed=self.retag(original,[(345,atime),(357,ctime)])
        left=m.checked_manifest(*self.put(original))
        right=m.checked_manifest(*self.put(changed))
        self.assertEqual(right["members"][0]["path"],"a.txt")
        self.assertEqual(left["member_manifest_sha256"],right["member_manifest_sha256"])
        self.assertNotEqual(left["ordered_raw_header_and_padding_sha256"],right["ordered_raw_header_and_padding_sha256"])
        for edit in [(369,b"00000000001\0"),(386,b"x"),(482,b"1")]:
            with self.subTest(edit=edit),self.assertRaisesRegex(ValueError,"unsupported GNU continuation"):
                m.checked_manifest(*self.put(self.retag(original,[edit])))
        # USTAR, unlike old GNU, does join the raw prefix and raw name. It
        # must reject aliases introduced at that exact join.
        ustar=tar([regular("a.txt",b"x")],tarfile.USTAR_FORMAT)
        with self.assertRaisesRegex(ValueError,"TAR member path"):
            m.checked_manifest(*self.put(self.retag(ustar,[(345,b"prefix/\0")])))

    def test_reference_gnu_tar_list_agrees_with_logical_manifest(self):
        git=shutil.which("git")
        candidates=[shutil.which("gtar"),shutil.which("tar")]
        if git:
            candidates.append(str(Path(git).resolve().parents[1]/"usr"/"bin"/"tar.exe"))
        gnu=None
        for candidate in candidates:
            if candidate and Path(candidate).is_file():
                version=subprocess.run([candidate,"--version"],capture_output=True)
                if version.returncode==0 and b"GNU tar" in version.stdout:
                    gnu=candidate;break
        if not gnu:
            self.skipTest("reference GNU tar unavailable")
        (self.root/"a.txt").write_bytes(b"x")
        subprocess.run([gnu,"--format=gnu","-cf","reference.tar","a.txt"],cwd=self.root,check=True,capture_output=True)
        original=(self.root/"reference.tar").read_bytes()
        changed=self.retag(original,[(345,b"00000000123\0"),(357,b"00000000456\0")])
        (self.root/"timestamp.tar").write_bytes(changed)
        for data,name in ((original,"reference.tar"),(changed,"timestamp.tar")):
            listing=subprocess.run([gnu,"-tf",name],cwd=self.root,check=True,capture_output=True)
            actual=listing.stdout.decode("utf-8").splitlines()
            result=m.checked_manifest(*self.put(data))
            self.assertEqual(actual,[r["path"] for r in result["members"]])
            self.assertEqual(actual,["a.txt"])

    def test_reject_unsupported_member_type(self):
        fifo=tarfile.TarInfo("fifo");fifo.type=tarfile.FIFOTYPE
        with self.assertRaisesRegex(ValueError,"unsupported TAR member type"):
            self.scan([(fifo,b"")])

    def test_tar_framing_and_header_checksum(self):
        data=tar([regular("a",b"foo")])
        malformed=bytearray(data);malformed[0]^=1
        with self.assertRaises(tarfile.HeaderError):
            m.checked_manifest(*self.put(bytes(malformed)))
        for changed,reason in [(data[:1024],"truncated TAR stream"),
                               (data[:1536]+b"x"*512,"invalid TAR end marker"),
                               (data+b"x"*512,"nonzero TAR trailing data"),
                               (data+b"\0","invalid TAR trailing padding")]:
            with self.subTest(reason=reason),self.assertRaisesRegex(ValueError,reason):
                m.checked_manifest(*self.put(changed))

    def test_xz_framing_digest_and_limits(self):
        data=tar([regular("a",b"foo")])
        path,digest=self.put(data,tail=b"\0"*4)
        self.assertEqual(m.checked_manifest(path,digest)["member_count"],1)
        with self.assertRaisesRegex(ValueError,"source archive digest mismatch"):
            m.checked_manifest(path,"0"*64)
        for tail,reason in [(b"\0","invalid XZ stream padding"),
                            (b"junk","unexpected data after XZ stream"),
                            (lzma.compress(data),"unexpected data after XZ stream")]:
            with self.subTest(tail=tail[:4]),self.assertRaisesRegex(ValueError,reason):
                m.checked_manifest(*self.put(data,tail=tail))
        with patch.object(m,"MAX_EXPANDED",100),self.assertRaisesRegex(ValueError,"expansion bound"):
            m.checked_manifest(path,digest)
        with patch.object(m,"MAX_ENTRIES",1),self.assertRaisesRegex(ValueError,"member count bound"):
            self.scan([regular("a",b"x"),regular("b",b"y")])
        with patch.object(m,"MAX_METADATA",10),self.assertRaisesRegex(ValueError,"manifest memory bound"):
            m.checked_manifest(path,digest)

    def test_cli_read_only_and_machine_canonical_output(self):
        path,digest=self.put(tar([regular("a",b"content")]))
        before={p.name:(p.stat().st_mtime_ns,p.read_bytes()) for p in self.root.iterdir()}
        cli=subprocess.run([sys.executable,"-B",str(Path(m.__file__).resolve()),"manifest",str(path),digest],
                           capture_output=True)
        self.assertEqual(cli.returncode,0,cli.stderr.decode(errors="replace"))
        manifest=json.loads(cli.stdout)
        self.assertEqual(cli.stdout,whole.canonical(manifest))
        self.assertEqual(manifest["members"][0]["content_sha256"],whole.sha(b"content"))
        cli=subprocess.run([sys.executable,"-B",str(Path(m.__file__).resolve()),"compare",str(path),digest,str(path),digest],capture_output=True)
        self.assertEqual(cli.returncode,0,cli.stderr.decode(errors="replace"))
        self.assertEqual(json.loads(cli.stdout)["classification"],"exact_archive_bytes_match")
        self.assertEqual(before,{p.name:(p.stat().st_mtime_ns,p.read_bytes()) for p in self.root.iterdir()})


if __name__=="__main__":
    unittest.main()
