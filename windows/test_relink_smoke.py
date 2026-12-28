import errno
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
import relink_smoke as r
import fresh_whole_prefix as whole

class RelinkTest(unittest.TestCase):
    def test_exact_modified_source_and_smoke_parser(self):
        raw=b"return FFMPEG_CONFIGURATION;\nreturn FFMPEG_VERSION;"
        self.assertEqual(r.modified_source(raw).count(r.MARKER.encode()),2)
        with self.assertRaises(ValueError):r.modified_source(r.modified_source(raw))
        base=r.parse_smoke(b"api=131074 marker=0 decode=1 eof=1\n",0)
        self.assertFalse(base["modified_marker"])
        self.assertEqual(r.parse_smoke(b"api=131074 marker=1 decode=1 eof=1\n",1)["api_version"],base["api_version"])
        for bad in (b"api=131074 marker=0 decode=1 eof=1",b"api=0 marker=1 decode=1 eof=1",b"api=131074 marker=1 decode=0 eof=1"):
            with self.assertRaises(ValueError):r.parse_smoke(bad,1)
    def test_actual_archive_selection_exact_and_bounded(self):
        materials=[];rows={}
        for i,name in enumerate(sorted(r.FFMPEG_ARCHIVES|{"libgmp.a","libzlib.a"})):
            sha=str(i)*64;role="relink-inputs/opaque_ffbuild_prefix/lib/"+name
            rows[role]={"bytes":1,"sha256":sha};materials.append({"path":"/opt/ffbuild/lib/"+name,"domain":"opaque_ffbuild_prefix","bytes":1,"sha256":sha})
        chosen=r.selected_lgpl_archives({"materials":materials},rows)
        self.assertEqual(set(chosen),r.FFMPEG_ARCHIVES|{"libgmp.a"})
        with self.assertRaises(ValueError):r.selected_lgpl_archives({"materials":materials+materials[:1]},rows)
    def test_prefix_relocation_preflight_exact_owned_directory_modes(self):
        # Model the actual cap-dropped guest owner/mode facts with real tiny
        # trees and lstat results; Windows cannot create Linux UID 1001 files.
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve(); nested=root/"include/AMF"
            nested.mkdir(parents=True); (nested/"header.h").write_bytes(b"header")
            lstat=Path.lstat
            def owned(path):
                actual=lstat(path)
                if stat.S_ISDIR(actual.st_mode):
                    uid,gid,mode=ownership.get(path,(0,0,0o755))
                    return SimpleNamespace(st_uid=uid,st_gid=gid,st_mode=stat.S_IFDIR|mode,st_dev=actual.st_dev)
                return actual
            ownership={nested:(1001,1001,0o755)}
            with patch.object(Path,"lstat",owned):
                with self.assertRaisesRegex(ValueError,"include/AMF.*uid=1001.*gid=1001.*mode=0755"):
                    r.verify_relink_prefix_directories(root)
                ownership[nested]=(0,0,0o555)
                with self.assertRaisesRegex(ValueError,"include/AMF.*uid=0.*mode=0555"):
                    r.verify_relink_prefix_directories(root)
                ownership[nested]=(0,0,0o755)
                r.verify_relink_prefix_directories(root)
            self.assertEqual((nested/"header.h").read_bytes(),b"header")
            self.assertTrue(nested.is_dir())
    @unittest.skipUnless(os.name=="posix","overlayfs isolation is a Linux guest seam")
    def test_overlay_directory_exdev_hides_and_restores_both_trees(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);prefix=root/"prefix";hidden=root/"prefix-hidden"
            mpv=root/"mpv";mpv_hidden=root/"mpv-hidden"
            (prefix/"lib/nested").mkdir(parents=True);mpv.mkdir()
            leaf=prefix/"lib/nested/a.a";leaf.write_bytes(b"archive")
            leaf.chmod(0o640);leaf.parent.chmod(0o750)
            (prefix/"lib/link.a").symlink_to("nested/a.a")
            (prefix/"dangling").symlink_to("missing")
            (mpv/"original.dll").write_bytes(b"original")
            rename=Path.rename
            def overlay(path,target):
                if stat.S_ISDIR(path.lstat().st_mode):raise OSError(errno.EXDEV,"lower-layer directory")
                return rename(path,target)
            class SmokeFailure(Exception):pass
            with patch.object(Path,"rename",overlay):
                with self.assertRaises(SmokeFailure):
                    with r.hidden_tree(mpv,mpv_hidden),r.hidden_tree(prefix,hidden):
                        self.assertFalse(os.path.lexists(prefix));self.assertFalse(os.path.lexists(mpv))
                        self.assertEqual((hidden/"lib/link.a").read_bytes(),b"archive")
                        self.assertTrue((hidden/"dangling").is_symlink())
                        self.assertEqual((mpv_hidden/"original.dll").read_bytes(),b"original")
                        raise SmokeFailure()
                self.assertEqual(leaf.read_bytes(),b"archive")
                self.assertEqual(stat.S_IMODE(leaf.stat().st_mode),0o640)
                self.assertEqual(stat.S_IMODE(leaf.parent.stat().st_mode),0o750)
                self.assertEqual(os.readlink(prefix/"lib/link.a"),"nested/a.a")
                self.assertEqual(os.readlink(prefix/"dangling"),"missing")
                self.assertEqual((mpv/"original.dll").read_bytes(),b"original")
                self.assertFalse(os.path.lexists(hidden));self.assertFalse(os.path.lexists(mpv_hidden))
    @unittest.skipUnless(os.name=="posix","overlayfs isolation is a Linux guest seam")
    def test_overlay_failed_leaf_rolls_back_nested_moves_and_never_enters_smoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/"original";hidden=root/"hidden"
            (source/"a").mkdir(parents=True);(source/"a/first").write_bytes(b"first");(source/"a/second").write_bytes(b"second")
            (source/"z").write_bytes(b"last")
            rename=Path.rename
            def overlay(path,target):
                if stat.S_ISDIR(path.lstat().st_mode):raise OSError(errno.EXDEV,"lower-layer directory")
                if path==source/"a/second":raise OSError(errno.EXDEV,"unexpected leaf cross-device")
                return rename(path,target)
            with patch.object(Path,"rename",overlay),self.assertRaises(OSError):
                with r.hidden_tree(source,hidden):self.fail("smoke entered after partial concealment")
            self.assertEqual((source/"a/first").read_bytes(),b"first")
            self.assertEqual((source/"a/second").read_bytes(),b"second")
            self.assertEqual((source/"z").read_bytes(),b"last")
            self.assertFalse(os.path.lexists(hidden))
            hidden.symlink_to("missing")
            with self.assertRaises(ValueError):
                with r.hidden_tree(source,hidden):self.fail("smoke entered with occupied destination")
            self.assertTrue(hidden.is_symlink())

    def test_gme_positive_and_gpl_negative(self):
        b={"files":{r.GME_ARCHIVE:{"kind":"file","sha256":"a"*64}}}
        self.assertTrue(r.gme_proof(b"Ym2612_Nuked.cpp.obj\n",b,b)["gpl_mame_member_absent"])
        for raw in (b"Ym2612_MAME.cpp.obj\n",b"Ym2612_Nuked.cpp.obj\nYm2612_MAME.cpp.obj\n",b"other.o\n"):
            with self.assertRaises(ValueError):r.gme_proof(raw,b,b)

if __name__=="__main__":unittest.main()
