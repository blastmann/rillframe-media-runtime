import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import libiconv_bootstrap_guest as guest
import libiconv_bootstrap_result as result
import libiconv_bootstrap_boundary as boundary

class BootstrapTests(unittest.TestCase):
    def test_source_snapshot_and_generated_diff(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/".git").mkdir();(root/".git"/"ignore").write_text("ignored")
            (root/"a").write_bytes(b"old");before=guest.snapshots(root)
            (root/"a").write_bytes(b"new");(root/"new").write_bytes(b"generated")
            after=guest.snapshots(root);rows=guest.changes(before,after)
            self.assertEqual([r["path"] for r in rows],["a","new"])
            self.assertEqual(result.validate_diff({"schema":"libiconv-generated-path-diff-v1","before_count":len(before),"after_count":len(after),"changes":rows}),2)
            rows[0]["path"]="../outside"
            with self.assertRaises(ValueError):result.validate_diff({"schema":"libiconv-generated-path-diff-v1","before_count":len(before),"after_count":len(after),"changes":rows})
    def test_nested_git_metadata_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/".git").mkdir();(root/"gnulib").mkdir();(root/"gnulib/.git").mkdir()
            with self.assertRaises(ValueError):guest.snapshots(root)
    @unittest.skipUnless(os.name=="posix","actual symlink support on hosted Linux")
    def test_generated_symlink_inside_and_outside(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/".git").mkdir();(root/"a").write_bytes(b"a");(root/"ok").symlink_to("a")
            self.assertEqual(guest.snapshots(root)["ok"]["target"],"a")
            (root/"bad").symlink_to("../outside")
            with self.assertRaises(ValueError):guest.snapshots(root)
    def test_chained_link_cannot_escape_actual_iconv_root(self):
        rows={"x":{"kind":"directory"},"x/y":{"kind":"directory"},
              "z":{"kind":"directory"},
              "x/y/l":{"kind":"symlink","target":"../../z"},
              "x/l":{"kind":"symlink","target":"y/l/../.."}}
        with self.assertRaisesRegex(ValueError,"escapes actual iconv root"):
            guest.validate_generated_links(rows)
        rows["x/l"]["target"]="y/l/.."
        with self.assertRaisesRegex(ValueError,"resolves root"):
            guest.validate_generated_links(rows)
        rows["x/l"]["target"]="y/l"
        guest.validate_generated_links(rows)
    def test_walk_error_is_not_silently_omitted(self):
        def fake_walk(root,*,followlinks,onerror):
            self.assertFalse(followlinks)
            onerror(PermissionError("unreadable synthetic directory"))
        with mock.patch.object(guest.os,"walk",side_effect=fake_walk):
            with self.assertRaises(PermissionError):guest.snapshots(Path("."))
    def test_discovery_limit_before_processing_entries(self):
        with mock.patch.object(guest.os,"walk",return_value=[("owned",[".git","d1","d2"],["f1","f2"])]),mock.patch.object(guest,"MAX_NODES",2):
            with mock.patch.object(Path,"is_symlink",return_value=False):
                with self.assertRaisesRegex(ValueError,"discovery node limit"):guest.snapshots(Path("owned"))
    def test_generated_symlink_hardlink_count_refused(self):
        import stat
        from types import SimpleNamespace
        with mock.patch.object(guest.os,"walk",return_value=[("owned",[".git"],["link"])]), \
                mock.patch.object(Path,"is_symlink",return_value=False), \
                mock.patch.object(Path,"lstat",return_value=SimpleNamespace(st_mode=stat.S_IFLNK|0o777,st_nlink=2)):
            with self.assertRaisesRegex(ValueError,"symlink hardlink count"):guest.snapshots(Path("owned"))
    def test_exact_original_bootstrap_argv_and_log(self):
        with tempfile.TemporaryDirectory() as d:
            scratch=Path(d);out=scratch/"out";out.mkdir()
            class R:
                env={};calls=[]
                def __init__(self):self.scratch=scratch
                def run(self,argv,source,target,cap):
                    self.calls.append(argv)
                    target.write_bytes(b"synthetic generator\n")
                    (scratch/"cmd.stderr").write_bytes(b"")
            r=R();guest.run_bootstrap(r,scratch,out)
            self.assertEqual(r.calls,[["/bin/sh","-c","unset CC CFLAGS GMAKE; ./autogen.sh"]])
            log=json.loads((out/"bootstrap-log.json").read_bytes());result.validate_log(log)
            log["argv"][-1]+=" --skip-gnulib"
            with self.assertRaises(ValueError):result.validate_log(log)
    def test_missing_tool_fail_closed(self):
        class R:env={"PATH":"/usr/bin"}
        with mock.patch.object(guest.shutil,"which",return_value=None):
            with self.assertRaises(ValueError):guest.tools(R(),Path("."))
    def test_output_parser_refuses_extra_or_unsafe(self):
        import tarfile
        raw=io.BytesIO()
        with tarfile.open(fileobj=raw,mode="w",format=tarfile.USTAR_FORMAT) as t:
            for name in boundary.LIMITS:
                i=tarfile.TarInfo(name);i.size=1;t.addfile(i,io.BytesIO(b"x"))
        self.assertEqual(set(boundary.parse_output(raw.getvalue())),set(boundary.LIMITS))
        raw=io.BytesIO()
        with tarfile.open(fileobj=raw,mode="w",format=tarfile.USTAR_FORMAT) as t:
            i=tarfile.TarInfo("../escape");i.size=1;t.addfile(i,io.BytesIO(b"x"))
        with self.assertRaises(ValueError):boundary.parse_output(raw.getvalue())
if __name__=="__main__":unittest.main()
