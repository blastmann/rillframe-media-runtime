import hashlib
import errno
import time
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import fresh_ffbuild_iconv_guest as guest
import fresh_ffbuild_iconv_bootstrap as boot
import fresh_ffbuild_iconv_recipe as recipe

def row(name,kind,**kw):
    return {"path":"sources/iconv/"+name,"role":"sources","kind":kind,**kw}
class GuestSeam(unittest.TestCase):
    def fixture(self):
        d=hashlib.sha256(b"abc").hexdigest()
        return {"entries":[row("gnulib","directory",mode=0o755),row("gnulib/a","file",mode=0o644,bytes=3,sha256=d),row("a","file",mode=0o644,bytes=3,sha256=d)]}
    def test_copied_gnulib_mutation_refused(self):
        m=self.fixture();expected=guest.expected_copy(m)
        with patch.object(boot,"snapshots",return_value=expected):self.assertTrue(guest.compare_copy(Path("unused"),m)["complete_manifest_path_mode_hash_match"])
        expected["gnulib/a"]["sha256"]="0"*64
        with patch.object(boot,"snapshots",return_value=expected),self.assertRaises(ValueError):guest.compare_copy(Path("unused"),m)
    def test_copy_rejects_missing_nested_and_git(self):
        for rows in ([row("a","file")],[row("gnulib","directory"),row("gnulib/.git","directory")]):
            with self.assertRaises(ValueError):guest.expected_copy({"entries":rows})
    def test_symlink_resolution_refuses_nested_escape(self):
        rows={"x":{"kind":"directory"},"x/y":{"kind":"directory"},"z":{"kind":"directory"},
              "x/y/l":{"kind":"symlink","target":"../../z"},"x/l":{"kind":"symlink","target":"y/l/../.."}}
        with self.assertRaises(ValueError):boot.validate_generated_links(rows)
    def test_sampling_transient_enoent_requires_complete_second_sample(self):
        r=object.__new__(guest.GuestRunner);r.verify_scratch_roots=lambda:None
        r.deadline=time.monotonic()+30;r.scratch=Path("unused-scratch");r.output=Path("unused-output")
        missing=FileNotFoundError(errno.ENOENT,"synthetic transient file")
        # A real enumerated transient file can disappear just before lstat.
        with tempfile.TemporaryDirectory(prefix="iconv-scratch-fixture-") as d:
            p=Path(d)/"temporary.o";p.write_bytes(b"x")
            original=Path.lstat
            def vanish(path):
                if path==p:
                    path.unlink()
                    return original(path)
                return original(path)
            with patch.object(Path,"lstat",vanish),self.assertRaises(FileNotFoundError):guest.stage.size(Path(d))
            # Same actual owned-directory disappearance, now through the
            # complete guest sampler: first scan fails, second re-enumerates.
            p.write_bytes(b"x")
            real_size=guest.strict_scratch_size
            def sample(path,deadline):
                return real_size(Path(d),deadline) if path==Path("/work") else 0
            with patch.object(Path,"lstat",vanish),patch.object(guest,"strict_scratch_size",side_effect=sample) as size:
                r.check();self.assertEqual(size.call_count,8);self.assertFalse(p.exists())
        # First complete guest sample interrupted after inherited scratch
        # sample. Must re-run inherited and all three guest root checks.
        with patch.object(guest,"strict_scratch_size",side_effect=[0,0,missing,0,0,0,0,0]) as size:
            r.check();self.assertEqual(size.call_count,8)
        with patch.object(guest,"strict_scratch_size",side_effect=[missing,missing,missing]) as size:
            with self.assertRaisesRegex(ValueError,"guest scratch sample repeated ENOENT"):r.check()
            self.assertEqual(size.call_count,3)
        with patch.object(guest,"strict_scratch_size",side_effect=OSError(errno.ENOSPC,"synthetic disk full")) as size:
            with self.assertRaises(guest.diag.ScratchSampleIOError) as e:r.check()
            self.assertEqual(guest.diag.reason(e.exception),"scratch_sample_io_enospc")
            self.assertEqual(size.call_count,1)
        with patch.object(guest,"strict_scratch_size",side_effect=[missing,0,0,608*1024**2+1,0,0]):
            with self.assertRaisesRegex(ValueError,"combined guest scratch limit"):r.check()
    def test_strict_sampler_vanished_directory_and_non_enoent(self):
        r=object.__new__(guest.GuestRunner);r.deadline=time.monotonic()+30;r.verify_scratch_roots=lambda:None
        r.scratch=Path("unused-scratch");r.output=Path("unused-output")
        with tempfile.TemporaryDirectory(prefix="iconv-dir-fixture-") as d:
            root=Path(d);p=root/"transient";p.mkdir();original=Path.lstat
            def vanish(path):
                if path==p:
                    path.rmdir()
                    return original(path)
                return original(path)
            with patch.object(Path,"lstat",vanish),self.assertRaises(FileNotFoundError):
                guest.strict_scratch_size(root,r.deadline)
            p.mkdir();strict=guest.strict_scratch_size
            def sample(path,deadline):return strict(root,deadline) if path==Path("/work") else 0
            with patch.object(Path,"lstat",vanish),patch.object(guest,"strict_scratch_size",side_effect=sample) as size:
                r.check();self.assertEqual(size.call_count,8);self.assertFalse(p.exists())
            # An unreadable subtree must not be silently omitted by walk.
            def unreadable(*args,**kwargs):
                kwargs["onerror"](PermissionError(errno.EACCES,"synthetic unreadable subtree"))
                yield
            with patch.object(guest.os,"walk",unreadable),self.assertRaises(PermissionError):
                strict(root,r.deadline)
        # Simulate a walker skipping a directory after enumerating it:
        # it exists but was never visited. The complete sample refuses.
        with tempfile.TemporaryDirectory(prefix="iconv-dir-fixture-") as d:
            root=Path(d);(root/"omitted").mkdir()
            with patch.object(guest.os,"walk",return_value=iter([(str(root),["omitted"],[])])):
                with self.assertRaisesRegex(ValueError,"incomplete directory walk"):guest.strict_scratch_size(root,r.deadline)
    def test_owned_child_inode_replacement_retries_full_aggregate(self):
        with tempfile.TemporaryDirectory(prefix="iconv-child-churn-") as td:
            outer=Path(td);root=outer/"root";root.mkdir();p=root/"child";p.mkdir();(p/"old").write_bytes(b"old")
            r=object.__new__(guest.GuestRunner);r.deadline=time.monotonic()+30
            r.scratch=Path("unused-scratch");r.output=Path("unused-output")
            r.scratch_roots={root:guest.scratch_directory_identity(root)}
            original=Path.lstat;seen=0
            def replace_child(path):
                nonlocal seen
                if path==p:
                    seen+=1
                    if seen==2:
                        p.rename(outer/"retired");p.mkdir();(p/"new").write_bytes(b"new bytes")
                return original(path)
            with patch.object(Path,"lstat",replace_child),self.assertRaises(guest.ScratchDirectoryChurn):
                guest.strict_scratch_size(root,r.deadline)
            strict=guest.strict_scratch_size
            (outer/"retired"/"old").unlink();(outer/"retired").rmdir()
            seen=0
            def sample(path,deadline):return strict(root,deadline) if path==Path("/work") else 0
            with patch.object(Path,"lstat",replace_child),patch.object(guest,"strict_scratch_size",side_effect=sample) as size:
                r.check();self.assertEqual(size.call_count,8)
            self.assertEqual(strict(root,r.deadline),len(b"new bytes"))
            churn=guest.ScratchDirectoryChurn("synthetic")
            with patch.object(guest,"strict_scratch_size",side_effect=[churn,churn,churn]) as size:
                with self.assertRaisesRegex(ValueError,"repeated directory churn"):r.check()
                self.assertEqual(size.call_count,3)
            with patch.object(guest,"strict_scratch_size",side_effect=[churn,0,0,608*1024**2+1,0,0]):
                with self.assertRaisesRegex(ValueError,"combined guest scratch limit"):r.check()
            # Root replacement remains fatal even if the child sample reports
            # ENOENT/churn. No retry is allowed against a different root.
            root.rename(outer/"changed-root");root.mkdir()
            with patch.object(guest,"strict_scratch_size") as size:
                with self.assertRaisesRegex(ValueError,"root identity changed"):r.check()
                size.assert_not_called()
            root.rmdir()
            with patch.object(guest,"strict_scratch_size") as size:
                with self.assertRaisesRegex(ValueError,"root missing"):r.check()
                size.assert_not_called()

    def test_ordinary_child_change_to_symlink_or_volume_is_not_retryable(self):
        with tempfile.TemporaryDirectory(prefix="iconv-unsafe-child-") as td:
            outer=Path(td);root=outer/"root";root.mkdir();p=root/"child";p.mkdir()
            original=Path.lstat;seen=0
            def replace_type(path):
                nonlocal seen
                if path==p:
                    seen+=1
                    if seen==2:
                        p.rmdir();p.write_bytes(b"not a directory")
                return original(path)
            with patch.object(Path,"lstat",replace_type):
                with self.assertRaisesRegex(ValueError,"unsafe type") as cm:guest.strict_scratch_size(root,time.monotonic()+30)
                self.assertNotIsInstance(cm.exception,guest.ScratchDirectoryChurn)
            p.unlink();p.mkdir()
            info=original(p)
            class OtherDevice:
                st_dev=info.st_dev+1;st_ino=info.st_ino;st_mode=info.st_mode
            def volume(path):return OtherDevice() if path==p else original(path)
            with patch.object(Path,"lstat",volume):
                with self.assertRaisesRegex(ValueError,"volume changed"):guest.strict_scratch_size(root,time.monotonic()+30)
            class Reparse:
                st_dev=info.st_dev;st_ino=info.st_ino;st_mode=info.st_mode;st_file_attributes=0x400
            def reparse(path):return Reparse() if path==p else original(path)
            with patch.object(Path,"lstat",reparse):
                with self.assertRaisesRegex(ValueError,"unsafe type"):guest.strict_scratch_size(root,time.monotonic()+30)

    def test_recipe_exact_and_flag_projection(self):
        p=Path(__file__).parent/"fresh_ffbuild_iconv_run_stage.sh.txt"
        data=p.read_bytes();image={**recipe.IMAGE_FIELDS,**{k:v for k,v in recipe.IMAGE_FLAG_SELECTION.items() if v is not None}}
        r=recipe.project_flags(image,data)
        self.assertTrue(r["effective_flags"]["CFLAGS"].endswith(" -fno-semantic-interposition"))
        image["STAGE_CFLAGS"]="unexpected"
        with self.assertRaises(ValueError):recipe.project_flags(image,data)
        with self.assertRaises(ValueError):recipe.postprocess_projection(data+b"x")
if __name__=="__main__":unittest.main()
