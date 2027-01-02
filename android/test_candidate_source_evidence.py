import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

import source_evidence as e


def tar_fixture(path, entries):
    with tarfile.open(path,"w:gz") as t:
        for name,kind,data in entries:
            i=tarfile.TarInfo(name);i.mode=0o644
            if kind=="file":i.size=len(data);t.addfile(i,io.BytesIO(data))
            elif kind=="dir":i.type=tarfile.DIRTYPE;i.mode=0o755;t.addfile(i)
            elif kind=="symlink":i.type=tarfile.SYMTYPE;i.linkname=data;t.addfile(i)
            elif kind=="hardlink":i.type=tarfile.LNKTYPE;i.linkname=data;t.addfile(i)
            else:i.type=tarfile.FIFOTYPE;t.addfile(i)


class SourceEvidenceTests(unittest.TestCase):
    def test_release_archive_extracted_inventory_and_notice(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);source=p/"source";source.mkdir();(source/"src").mkdir();(source/"src/file.c").write_bytes(b"code");(source/"LICENCE").write_bytes(b"notice fixture")
            tar=p/"lib.tar.gz";tar_fixture(tar,[("pkg","dir",None),("pkg/src/file.c","file",b"code"),("pkg/LICENCE","file",b"notice fixture")]);rows=e.tar_inventory(tar,True)
            self.assertEqual(rows,e.directory_inventory(source))
            result=e.notice_candidates(source,rows,"libunibreak",p/"notices");self.assertEqual(result[0]["sourcePath"],"LICENCE")
            (source/"src/file.c").write_bytes(b"tampered");self.assertNotEqual(rows,e.directory_inventory(source))

    def test_explicit_embedded_notice_and_recursive_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);source=p/"source";source.mkdir();(source/"doc").mkdir();(source/"doc/readme.html").write_bytes(b"license fixture");(source/"doc/LICENSE.extra").write_bytes(b"nested notice")
            result=e.notice_candidates(source,e.directory_inventory(source),"lua",p/"notices")
            self.assertEqual({r["sourcePath"] for r in result},{"doc/readme.html","doc/LICENSE.extra"})
            self.assertEqual({r["kind"] for r in result},{"embedded_candidate","named_notice_candidate"})
            self.assertTrue(all("/" not in r["outputName"] for r in result))
            (source/"doc/readme.html").unlink()
            with self.assertRaises(ValueError):e.notice_candidates(source,e.directory_inventory(source),"lua",p/"second")

    def test_archive_refuses_escape_duplicate_special_and_link_parent(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"source.tar.gz"
            for entries in ([("/root/file","file",b"x")],[("root/../escape","file",b"x")],[("root/file","file",b"x"),("root/file","file",b"y")],[("root/a","fifo",None)],[("root/link","symlink","../../outside")],[("root/link","symlink","inside"),("root/link/child","file",b"x")],[("root/a","hardlink","root/missing")],[("root/a","file",b"x"),("different/b","file",b"y")]):
                tar_fixture(p,entries)
                with self.assertRaises(ValueError):e.tar_inventory(p,True)
            tar_fixture(p,[("root/a","file",b"x"),("root/b","hardlink","root/a")]);rows=e.tar_inventory(p,True);self.assertEqual(rows["a"],rows["b"])

    def test_source_discovered_path_and_depth_bound_before_append(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"source.tar.gz"
            tar_fixture(p,[("root/a/b/c/d/e.txt","file",b"x")])
            with mock.patch.object(e,"MAX_ENTRIES",4):
                with self.assertRaisesRegex(ValueError,"discovered path cap"):e.tar_inventory(p,True)
        with self.assertRaisesRegex(ValueError,"depth"):
            e.path_name("/".join(["a"]*129))

    def test_actual_componentwise_symlink_graph(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"source.tar.gz"
            common=[("root/a","dir",None),("root/a/b","symlink",".."),("root/a/file","file",b"x")]
            tar_fixture(p,common+[("root/link","symlink","a/b/../outside")])
            with self.assertRaisesRegex(ValueError,"escapes root"):e.tar_inventory(p,True)
            tar_fixture(p,common+[("root/link","symlink","a/b/a/file")])
            self.assertEqual(e.tar_inventory(p,True)["link"]["target"],"a/b/a/file")
            for entries in ([("root/a","symlink","b"),("root/b","symlink","a")],[("root/a","symlink","missing")],[("root/a","symlink",".git/../file"),("root/file","file",b"x")],[("root/a","file",b"x"),("root/link","symlink","a/..")]):
                tar_fixture(p,entries)
                with self.assertRaises(ValueError):e.tar_inventory(p,True)
    def test_actual_filesystem_symlink_graph(self):
        # The filesystem scanner reuses the same completed graph resolver.
        with tempfile.TemporaryDirectory() as tmp:
            fs=Path(tmp)/"fs";fs.mkdir();(fs/"a").mkdir();(fs/"a/file").write_bytes(b"x")
            try:
                os.symlink("..",fs/"a/b",target_is_directory=True)
                os.symlink("a/b/../outside",fs/"link")
            except OSError:
                self.skipTest("No local symlink privilege; TAR graph fixture independently ran")
            with self.assertRaisesRegex(ValueError,"escapes root"):e.directory_inventory(fs)

    def test_exact_pinned_generated_jni_link_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"mpv-android.tar.gz"
            entries=[("app/src/main/jniLibs","symlink","libs/"),("app/src/main/AndroidManifest.xml","file",b"fixture")]
            tar_fixture(p,entries)
            with self.assertRaisesRegex(ValueError,"dangling"):e.tar_inventory(p,False)
            rows=e.tar_inventory(p,False,True)
            self.assertEqual(rows[e.JNI_LINK],{"kind":"symlink","target":"libs/"})
            self.assertNotIn(e.JNI_GENERATED,rows)
            self.assertEqual(e.git_oid("blob",b"libs/"),e.JNI_LINK_BLOB)
            self.assertIsNotNone(e.deferred_jni_policy("mpv-android",e.MPV_ANDROID_PIN,e.MPV_ANDROID_URL))
            for name,pin,url in (("other",e.MPV_ANDROID_PIN,e.MPV_ANDROID_URL),("mpv-android","0"*40,e.MPV_ANDROID_URL),("mpv-android",e.MPV_ANDROID_PIN,"https://example.invalid/repo.git")):
                self.assertIsNone(e.deferred_jni_policy(name,pin,url))
            for extra in (("alias","symlink","app/src/main/jniLibs"),("alias","symlink","app/src/main/jniLibs/../outside"),("app/src/main/libs","dir",None),("other","symlink","missing")):
                tar_fixture(p,entries+[extra])
                with self.assertRaises(ValueError):e.tar_inventory(p,False,True)
            tar_fixture(p,[("app/src/main/jniLibs","symlink","different/")])
            with self.assertRaises(ValueError):e.tar_inventory(p,False,True)

    def test_generated_jni_target_is_ordinary_internal_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();main=root/"app/src/main";main.mkdir(parents=True)
            try:os.symlink("libs/",main/"jniLibs",target_is_directory=True)
            except OSError:self.skipTest("Local symlink privilege unavailable")
            self.assertEqual(e.directory_inventory(root,True)[e.JNI_LINK]["target"],"libs/")
            with self.assertRaises((OSError,ValueError)):e.verify_generated_jni_link(root)
            for abi in ("arm64-v8a","armeabi-v7a","x86_64"):(main/"libs"/abi).mkdir(parents=True)
            self.assertEqual(e.verify_generated_jni_link(root),main/"libs")
            (main/"libs/x86_64").rmdir();os.symlink("arm64-v8a",main/"libs/x86_64",target_is_directory=True)
            with self.assertRaises(ValueError):e.verify_generated_jni_link(root)

    def test_exact_git_snapshot_and_blob_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);root=p/"git";root.mkdir()
            def git(*args):return subprocess.check_output(["git","-C",str(root),*args],stderr=subprocess.DEVNULL,timeout=10)
            git("init","-q");git("config","user.name","Fixture");git("config","user.email","fixture@example.invalid");(root/"LICENSE").write_bytes(b"notice");(root/"file.c").write_bytes(b"code");git("add","LICENSE","file.c");git("commit","-qm","fixture");head=git("rev-parse","HEAD").decode().strip()
            rows=e.directory_inventory(root);proof=e.git_snapshot(root,head,rows);self.assertEqual(len(proof),1);self.assertEqual(proof[0]["commit"],head)
            (root/"file.c").write_bytes(b"tampered")
            with self.assertRaises(ValueError):e.git_snapshot(root,head,e.directory_inventory(root))

    def test_workflow_keeps_existing_whole_build(self):
        s=Path(__file__).with_name("build.sh").read_text()
        self.assertIn('if [[ $name == mpv-android && -z "$candidate" ]]',s)
        self.assertLess(s.index('source_evidence.py record'),s.index('source_evidence.py patch'))
        self.assertLess(s.index('source_evidence.py preflight'),s.index('tar -xf'))
        # The installed NDK remains the identity/metadata source. Both
        # ordinary and selected observation paths execute the same complete
        # native recipe once; only the selected path points build_ndk at its
        # private copied SDK. No extra build or hidden fallback.
        lines=s.splitlines()
        self.assertEqual([l for l in lines if l.startswith("ndk=")],
                         ['ndk=${ANDROID_HOME:?}/ndk/$v_ndk_n'])
        self.assertEqual([l.strip() for l in lines if l.strip().startswith("build_ndk=")],
                         ['build_ndk=$ndk','build_ndk="$ordinary_private/ndk"'])
        mode='ordinary_link=${RILLFRAME_ANDROID_ORDINARY_SELECTED_LINK-off}'
        guard='if [[ "$ordinary_link" != off ]]; then'
        prepare='ordinary_pin=$(python3 -IB "$root/release-tools/android_ordinary_selected_link.py" prepare "$root" "$ndk" "$ordinary_private")'
        copied='build_ndk="$ordinary_private/ndk"'
        sdk_alias='ln -s "$build_ndk" "sdk/android-ndk-$v_ndk"'
        loop='for arch in arm64 armv7l x86_64; do'
        call='./buildall.sh --arch "$arch" mpv'
        jni='"$build_ndk/ndk-build" -C "$src/app/src/main" -j"$(nproc)"'
        self.assertEqual([l.strip() for l in lines if "buildall.sh" in l],[call])
        self.assertEqual([l.strip() for l in lines if "ndk-build" in l],[jni])
        self.assertEqual(lines.count(loop),1)
        begin=s.index(guard)
        end=s.index("\nfi\n",begin)
        self.assertLess(s.index('build_ndk=$ndk'),s.index(mode))
        self.assertLess(s.index(mode),begin)
        self.assertTrue(begin < s.index(prepare) < s.index(copied) < end)
        self.assertLess(end,s.index(sdk_alias))
        self.assertLess(s.index(sdk_alias),s.index(loop))
        self.assertLess(s.index(loop),s.index(call))
        self.assertLess(s.index(call),s.index("\ndone\n",s.index(loop)))
        self.assertLess(s.index("\ndone\n",s.index(loop)),s.index(jni))
        self.assertLess(s.index(jni),s.index('source_evidence.py verify-generated-jni'))
        for original in ('cp "$ndk/source.properties" "$root/out/build/ndk.properties"',
                         'export PATH="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"',
                         'python3 -B android/candidate_manifest.py out "$ndk"',
                         'python3 -B release-tools/android_ordinary_materials.py "$root" "$ndk"'):
            self.assertEqual(s.count(original),1)
        self.assertLess(s.index('source_evidence.py verify-generated-jni'),s.index('python3 android/package.py'))
        self.assertLess(s.index('python3 android/package.py'),s.index('source_evidence.py native-link'))
        self.assertLess(s.index('source_evidence.py native-link'),s.index('candidate_manifest.py out'))
        evidence=Path(e.__file__).read_text()
        check=evidence.split('def native_link_observation(',1)[1].split('def validate_output(',1)[0]
        self.assertLess(check.index('before_dirs=directory_identity()'),check.index('for abi in abis:'))
        self.assertLess(check.index('for abi in abis:'),check.index('directory_identity()==before_dirs'))
        self.assertLess(check.index('directory_identity()==before_dirs'),check.index('write_json('))


if __name__=="__main__":unittest.main()
