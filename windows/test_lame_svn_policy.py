import hashlib
from pathlib import Path
import tarfile
import tempfile
import unittest

import consumer_package as package
import lame_svn_policy as lame
import public_source_policy as policy
import special_source_policy as special
import whole_candidate_handoff as handoff


INFO=(f'<info><entry kind="dir" path="." revision="{lame.REVISION}">'
      f'<url>{lame.ORIGIN}</url><relative-url>^/trunk/lame</relative-url>'
      f'<repository><root>{lame.SVN_ROOT}</root><uuid>{lame.UUID}</uuid></repository>'
      '</entry></info>').encode()
CLEAN=b'<status><target path="."/></status>'
PINS={"explicit_origin_candidates":{lame.STAGE:{"origin":lame.ORIGIN,"svn_revision":lame.REVISION,
       "download_command_sha256":lame.DOWNLOAD_SHA}}}


def svn(root,*args):
    return INFO if args[0]=="info" else CLEAN


def fixture(root):
    root.mkdir()
    data={"configure":b"old generated configure\n","src/core.c":b"int main(void){}\n","COPYING":b"fixture license\n"}
    rows=[]
    for name,blob in data.items():
        path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(blob)
        rows.append({"path":name,"bytes":len(blob),"sha256":hashlib.sha256(blob).hexdigest(),"executable":False})
    (root/".svn").mkdir();(root/".svn"/"wc.db").write_bytes(b"private administrative fixture")
    return {"selected_pristine_files":rows}


def raw_tar(root,out):
    with tarfile.open(out,"w:xz") as t:
        for path in sorted(root.rglob("*")):
            if path.is_file():t.add(path,arcname=path.relative_to(root).as_posix(),recursive=False)


class LameSourceTests(unittest.TestCase):
    def test_historical_exact_pinned_manifest(self):
        manifest=lame.pristine_manifest(Path(__file__).with_name("lame-svn-source-pins.json"))
        self.assertEqual(len(manifest["selected_pristine_files"]),493)
        self.assertEqual(sum(x["bytes"] for x in manifest["selected_pristine_files"]),12576805)
        self.assertEqual(manifest["svn_export_archive_sha256"],"20b17c9c546fe69c03f7c33dc5c4f2e07caf871542f452204c231c874455128a")
        with tempfile.TemporaryDirectory() as d:
            altered=Path(d)/"manifest.json";altered.write_bytes(policy.canonical({**manifest,"revision":7176}))
            with self.assertRaises(ValueError):lame.pristine_manifest(altered)

    def test_exact_orig_command_instrumented_after_checkout_before_autoreconf(self):
        original='retry-tool sh -c "rm -rf lame && svn checkout \'https://svn.code.sf.net/p/lame/svn/trunk/lame@7175\' lame" && cd lame\nautoreconf -i'
        self.assertEqual(hashlib.sha256((original+"\n").encode()).hexdigest(),lame.DOWNLOAD_SHA)
        actual=special.instrument_command(lame.STAGE,lame.DOWNLOAD_SHA,original,pins=PINS)
        call="python3 -B /lame_svn_policy.py snapshot "+lame.DOWNLOAD_SHA+"\n"
        self.assertIn("cd lame\n"+call+"autoreconf -i",actual)
        self.assertEqual(actual.replace(call,""),original)
        with self.assertRaises(ValueError):special.instrument_command(lame.STAGE,lame.DOWNLOAD_SHA,original+"\nunknown",pins=PINS)

    def test_pristine_checkout_xml_no_svn_install(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"lame";manifest=fixture(root)
            proof=lame.snapshot(root,lame.DOWNLOAD_SHA,manifest,svn=svn)
            self.assertEqual(proof["pristine_files_verified"],3)
            with self.assertRaises(ValueError):
                lame.snapshot(root,lame.DOWNLOAD_SHA,manifest,svn=lambda root,*args:INFO.replace(lame.UUID.encode(),b"wrong") if args[0]=="info" else CLEAN)
            with self.assertRaises(ValueError):
                lame.snapshot(root,lame.DOWNLOAD_SHA,manifest,svn=lambda root,*args:INFO if args[0]=="info" else b'<status><target><entry path="src/core.c"/></target></status>')
            (root/"src/core.c").write_bytes(b"tampered")
            with self.assertRaises(ValueError):lame.snapshot(root,lame.DOWNLOAD_SHA,manifest,svn=svn)
            (root/"src/core.c").write_bytes(b"int main(void){}\n")
            (root/"untracked.tmp").write_bytes(b"unknown")
            with self.assertRaises(ValueError):lame.snapshot(root,lame.DOWNLOAD_SHA,manifest,svn=svn)

    def test_strict_utf8_and_singleton_svn_info_identity(self):
        # Legitimate Subversion machine XML also contains wc-info and commit.
        normal=INFO.replace(b"</entry>",b'<wc-info><wcroot-abspath>/tmp/lame</wcroot-abspath><schedule>normal</schedule><depth>infinity</depth></wc-info><commit revision="7000"><author>fixture</author></commit></entry>')
        lame.check_info(b'<?xml version="1.0" encoding="UTF-8"?>\n'+normal)
        entity=('<!DOCTYPE info [<!ENTITY origin "'+lame.ORIGIN+'">]>'+INFO.decode().replace(lame.ORIGIN+"</url>","&origin;</url>"))
        malformed=[
            entity.encode("utf-8"), entity.encode("utf-16"), entity.encode("utf-16-le"),
            INFO+b"\0", b"\xff"+INFO, b'<?xml version="1.0" encoding="UTF-16"?>'+INFO,
            INFO.replace(b'path="."',b'path="/wrong"'),
            INFO.replace(b"</url>",b"</url><url>https://example.invalid/wrong</url>"),
            INFO.replace(b"</relative-url>",b"</relative-url><relative-url>^/wrong</relative-url>"),
            INFO.replace(b"</root>",b"</root><root>https://example.invalid/wrong</root>"),
            INFO.replace(b"</uuid>",b"</uuid><uuid>wrong</uuid>"),
            INFO.replace(b"</repository>",b"</repository><repository><uuid>wrong</uuid></repository>"),
            INFO.replace(b"</url>",b'</url><x:url xmlns:x="urn:unexpected">wrong</x:url>'),
        ]
        for raw in malformed:
            with self.subTest(raw=raw[:80]),self.assertRaises(ValueError):
                lame.check_info(raw)

    def test_strict_clean_status_target_and_no_dirty_children(self):
        lame.check_status(b'<?xml version="1.0" encoding="UTF-8"?>\n<status>\n<target path=".">\n</target>\n</status>')
        for raw in (
            b'<status><target path="/wrong"/></status>',
            b'<status><target path="."><entry path="src/core.c"><wc-status item="modified"/></entry></target></status>',
            b'<status><target path="."><x:entry xmlns:x="urn:unexpected" path="src/core.c"/></target></status>',
            b'<status><target path="."/><entry path="src/core.c"/></status>',
            b'<status><target path="."><unexpected/></target></status>',
            b'<status><target path="."/>dirty</status>',
            b'<status><target path="." extra="dirty"/></status>',
            b'<status><target path="."/><target path="/wrong"/></status>',
        ):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                lame.check_status(raw)

    def test_svn_witness_requires_all_explicit_negative_flags(self):
        proof={"schema":lame.SCHEMA,"status":lame.STATUS,"stage":lame.STAGE,
               "download_command_sha256":lame.DOWNLOAD_SHA,"public_origin":lame.ORIGIN,
               "svn_repository_uuid":lame.UUID,"svn_revision":lame.REVISION,
               "pristine_manifest_sha256":lame.MANIFEST_SHA,"archive_root_relative":"lame",
               "source_rights_reviewed":False,"complete_corresponding_source_verified":False,
               "public_origin_scope_reviewed":False,"generated_autotools_output_terms_reviewed":False,
               "tracked_selection_complete":False}
        self.assertTrue(lame.valid_svn_witness(proof))
        for flag in ("source_rights_reviewed","complete_corresponding_source_verified",
                     "public_origin_scope_reviewed","generated_autotools_output_terms_reviewed",
                     "tracked_selection_complete"):
            for value in (True,None,0):
                with self.subTest(flag=flag,value=value):
                    self.assertFalse(lame.valid_svn_witness({**proof,flag:value}))
            self.assertFalse(lame.valid_svn_witness({k:v for k,v in proof.items() if k!=flag}))

    def test_actual_tar_cwd_generated_members_admin_and_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            work=Path(d);root=work/"lame";manifest=fixture(root)
            pre=lame.snapshot(root,lame.DOWNLOAD_SHA,manifest,svn=svn)
            (root/"configure").write_bytes(b"actual regenerated configure\n")
            (root/"aclocal.m4").write_bytes(b"new pinned generated macro\n")
            (root/"autom4te.cache").mkdir();(root/"autom4te.cache"/"output.0").write_bytes(b"temp")
            (root/"autom4te.cache"/"unreviewed").write_bytes(b"unknown")
            (root/"arbitrary-generated").write_bytes(b"unknown")
            result=lame.witness(work,lame.STAGE,lame.DOWNLOAD_SHA,[],PINS,pre,manifest,archive_cwd=root,svn=svn)
            self.assertFalse(result["source_rights_reviewed"])
            self.assertFalse(result["tracked_selection_complete"])
            self.assertTrue(lame.valid_svn_witness(result))
            self.assertEqual(result["archive_root_relative"],"lame")
            self.assertEqual({x["path"] for x in result["selected"]},{"configure","src/core.c","COPYING","aclocal.m4"})
            self.assertEqual({x["path"] for x in result["generated_autotools_members"]},{"configure","aclocal.m4"})
            self.assertEqual(result["excluded"],[{"path":"autom4te.cache/output.0","reason":"known_autoreconf_temporary_cache"}])
            source=work/"source.tar.xz";raw_tar(root,source)
            dest=work/"filtered.tar.xz";receipt=package.source_without_git(source,handoff.file_identity(source),dest,result)
            self.assertEqual(receipt["unknown_payload_member_count"],2)
            self.assertEqual(receipt["excluded_svn_admin_members"],1)
            with tarfile.open(dest,"r:xz") as t:
                self.assertEqual(set(t.getnames()),{"configure","src/core.c","COPYING","aclocal.m4"})
                self.assertEqual(t.extractfile("configure").read(),b"actual regenerated configure\n")
            for flag in ("public_origin_scope_reviewed","generated_autotools_output_terms_reviewed","tracked_selection_complete"):
                altered={k:v for k,v in result.items() if k!=flag}
                with self.assertRaisesRegex(ValueError,"no pinned public Git/SVN source selection"):
                    package.source_without_git(source,handoff.file_identity(source),work/(flag+".tar.xz"),altered)
            generated=[r for r in result["selected"] if r["path"] in {"configure","aclocal.m4"}]
            omitted={**result,"selected":[r for r in result["selected"] if r not in generated],
                "excluded":result["excluded"]+[{"path":r["path"],"reason":"verified_recipe_regenerates_autotools"} for r in generated],
                "verified_regenerated_omissions":generated}
            clean=work/"regenerated-omitted.tar.xz"
            projected=package.source_without_git(source,handoff.file_identity(source),clean,omitted)
            self.assertEqual(projected["regenerated_autotools_omission"],{"recipe":"autoreconf -i",
                "svn_origin":lame.ORIGIN,"svn_revision":lame.REVISION,"members":generated})
            self.assertNotIn("generated_meson_wrap_marker_omission",projected)
            with tarfile.open(clean,"r:xz") as t:
                self.assertEqual(set(t.getnames()),{"src/core.c","COPYING"})
            # Forged incomplete SVN witness must not hide unknown metadata.
            forged={**result,"svn_repository_uuid":"wrong"}
            with self.assertRaisesRegex(ValueError,"no pinned public Git/SVN source selection"):
                package.source_without_git(source,handoff.file_identity(source),work/"invalid-svn.tar.xz",forged)
            forged={**forged,"schema":policy.SCHEMA,"status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION"}
            r=package.source_without_git(source,handoff.file_identity(source),work/"forged.tar.xz",forged)
            self.assertEqual(r["unknown_payload_member_count"],3)
            self.assertNotIn("excluded_svn_admin_members",r)
            with self.assertRaises(ValueError):
                lame.witness(work,lame.STAGE,lame.DOWNLOAD_SHA,[],PINS,pre,manifest,archive_cwd=work,svn=svn)
            (root/"src/core.c").write_bytes(b"ordinary source changed")
            with self.assertRaisesRegex(ValueError,"non-generated source changed"):
                lame.witness(work,lame.STAGE,lame.DOWNLOAD_SHA,[],PINS,pre,manifest,archive_cwd=root,svn=svn)

    def test_regenerated_binary_or_unknown_snapshot_refused(self):
        with tempfile.TemporaryDirectory() as d:
            work=Path(d);root=work/"lame";manifest=fixture(root);pre=lame.snapshot(root,lame.DOWNLOAD_SHA,manifest,svn=svn)
            (root/"configure").write_bytes(b"PK\x03\x04unknown payload")
            with self.assertRaisesRegex(ValueError,"unsafe LAME regenerated"):
                lame.witness(work,lame.STAGE,lame.DOWNLOAD_SHA,[],PINS,pre,manifest,archive_cwd=root,svn=svn)
            (root/"configure").write_bytes(b"actual generated")
            with self.assertRaises(ValueError):
                lame.witness(work,lame.STAGE,lame.DOWNLOAD_SHA,[],PINS,{**pre,"pristine_files_verified":0},manifest,archive_cwd=root,svn=svn)


if __name__=="__main__":
    unittest.main()
