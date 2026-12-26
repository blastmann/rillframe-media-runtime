import hashlib
import io
from pathlib import Path, PurePosixPath
import tempfile
import tarfile
import unittest
import copy
import os
import shutil
import subprocess
import json
from unittest.mock import patch
import libiconv_recipe_diagnostics as diag
from test_archive_compare import archive,record,coff
import libiconv_recipe_segments as segment
import libiconv_recipe_result as result
import libiconv_recipe_boundary as boundary

class RecipeProofTests(unittest.TestCase):
    def test_exact_suffix_and_outer_block(self):
        here=Path(__file__).parent
        raw=(here/"libiconv_ffbuild_recipe.sh").read_bytes()
        suffix,wrapper=segment.recipe_suffix(raw)
        self.assertIn(b'./configure "${myconf[@]}"',suffix)
        self.assertIn(b'make install DESTDIR="$FFBUILD_DESTDIR"',suffix)
        self.assertNotIn(b"autogen",wrapper)
        with self.assertRaises(ValueError):segment.recipe_suffix(raw+b"\n")
        outer=(here/"zlib_ffbuild_run_stage.sh.txt").read_bytes()
        block=segment.postprocess_projection(outer)
        self.assertEqual(hashlib.sha256(block).hexdigest(),segment.BLOCK_SHA)
        self.assertNotIn(b"rm -rf",block)
        with self.assertRaises(ValueError):segment.postprocess_projection(outer+b"x")
    def test_install_exact_two_archive_scope(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);lib=p/"opt/ffbuild/lib";lib.mkdir(parents=True)
            for n in segment.ARCHIVES:(lib/n).write_bytes(b"dummy")
            segment.validate_install(p)
            (lib/"unexpected.a").write_bytes(b"extra")
            with self.assertRaises(ValueError):segment.validate_install(p)
            (lib/"unexpected.a").unlink();(lib/"unexpected.dll.a").write_bytes(b"import")
            with self.assertRaises(ValueError):segment.validate_install(p)
    def test_ar_metadata_and_non_amd64_rejected(self):
        valid=record(b"a.o/",coff())
        self.assertEqual(result.members(archive([valid])),["a.o"])
        index0=record(b"/",b"\0"*4)
        table=record(b"//",b"long_member_name.o/\n",None,None,None,None)
        malformed=[
            archive([record(b"a.o/",coff(machine=0x14c))]),
            archive([record(b"a.o/",b"\x64\x86"+b"\0"*18)]),
            archive([record(b"a.o/",b"\0\0\xff\xff\0\0\x64\x86"+b"\0"*48)]),
            archive([record(b"a.o/",coff(),mode=0o120777)]),
            b"!<arch>\n"+index0+index0+valid,
            b"!<arch>\n"+table+index0+valid,
            b"!<arch>\n"+valid+index0,
        ]
        for raw in malformed:
            with self.subTest(raw=raw[:50]),self.assertRaises(ValueError):result.members(raw)
    def test_pinned_image_stage_flags_reach_tool_discovery(self):
        from types import SimpleNamespace
        class ReachedToolDiscovery(Exception):pass
        image={"TARGET":"win64","FFBUILD_PREFIX":"/opt/ffbuild","FFBUILD_TOOLCHAIN":"x86_64-w64-mingw32",
               "FFBUILD_CROSS_PREFIX":segment.PREFIX,"VARIANT":"lgpl","ADDINS_STR":"",
               "CFLAGS":segment.FLAGS["CFLAGS"],"CXXFLAGS":segment.FLAGS["CFLAGS"],"LDFLAGS":segment.FLAGS["LDFLAGS"],
               "STAGE_CFLAGS":"-fno-semantic-interposition","STAGE_CXXFLAGS":"-fno-semantic-interposition"}
        runner=SimpleNamespace(env={"PATH":"/usr/bin"})
        with patch("libiconv_recipe_segments.shutil.which",side_effect=ReachedToolDiscovery):
            with self.assertRaises(ReachedToolDiscovery):
                segment.target_context(runner,Path("/work/iconv"),PurePosixPath("/work/install"),image,(Path(__file__).parent/"zlib_ffbuild_run_stage.sh.txt").read_bytes())
        self.assertEqual(runner.env["CFLAGS"],image["CFLAGS"]+" "+image["STAGE_CFLAGS"])
        self.assertEqual(runner.env["CXXFLAGS"],image["CXXFLAGS"]+" "+image["STAGE_CXXFLAGS"])
    def test_target_context_exact(self):
        upstream=(Path(__file__).parent/"zlib_ffbuild_run_stage.sh.txt").read_bytes()
        image={**segment.IMAGE_FIELDS,**{k:v for k,v in segment.IMAGE_FLAG_SELECTION.items() if v is not None}}
        projection=segment.project_flags(image,upstream)
        env=segment.fixed_target_env(projection)
        rows=[{"name":segment.PREFIX+t,"path":"/opt/ct-ng/bin/"+segment.PREFIX+t,
               "sha256":segment.KNOWN_TOOLS.get(t,"a"*64),"version":"version fixture"}
              for t in segment.TARGET_TOOLS]
        ctx={"historical_environment_verified":False,"selected_target_environment":env,"target_tool_records":rows,"flag_projection":projection}
        self.assertEqual(segment.validate_target_context(ctx,upstream),ctx)
        for k in env:
            bad=copy.deepcopy(ctx);bad["selected_target_environment"][k]="unexpected"
            with self.subTest(field=k),self.assertRaises(ValueError):segment.validate_target_context(bad,upstream)
        for key,value in (("CXXFLAGS","x"*4097),("CXXFLAGS","x\ny"),("unknown","x")):
            bad=copy.deepcopy(ctx);bad["selected_target_environment"][key]=value
            with self.subTest(field=key),self.assertRaises(ValueError):segment.validate_target_context(bad,upstream)
        for k in projection:
            bad=copy.deepcopy(ctx);bad["flag_projection"][k]="unexpected"
            with self.subTest(projection=k),self.assertRaises(ValueError):segment.validate_target_context(bad,upstream)
        for kind in ("duplicate","missing","reorder","bad_path","bad_digest","bad_version","extra_field"):
            bad=copy.deepcopy(ctx);r=bad["target_tool_records"]
            if kind=="duplicate":r[1]=r[0]
            elif kind=="missing":r.pop()
            elif kind=="reorder":r[0],r[1]=r[1],r[0]
            elif kind=="bad_path":r[0]["path"]="/tmp/gcc"
            elif kind=="bad_digest":r[0]["sha256"]="f"*64
            elif kind=="bad_version":r[0]["version"]="bad\nversion"
            elif kind=="extra_field":r[0]["unexpected"]=True
            with self.subTest(kind=kind),self.assertRaises(ValueError):segment.validate_target_context(bad,upstream)
    def test_pinned_projection_rejects_drift_and_matches_exact_shell(self):
        upstream=(Path(__file__).parent/"zlib_ffbuild_run_stage.sh.txt").read_bytes()
        image={**segment.IMAGE_FIELDS,**{k:v for k,v in segment.IMAGE_FLAG_SELECTION.items() if v is not None}}
        projected=segment.project_flags(image,upstream)
        self.assertEqual(projected["effective_flags"]["CFLAGS"],image["CFLAGS"]+" -fno-semantic-interposition")
        self.assertEqual(projected["effective_flags"]["CXXFLAGS"],image["CXXFLAGS"]+" -fno-semantic-interposition")
        self.assertEqual(projected["effective_flags"]["LDFLAGS"],image["LDFLAGS"])
        self.assertIsNone(projected["stage_flags"]["STAGE_LDFLAGS"])
        self.assertIsNone(projected["image_cppflags"])
        for k in image:
            bad=dict(image);bad[k]="unexpected"
            with self.subTest(field=k),self.assertRaises(ValueError):segment.project_flags(bad,upstream)
        for k in ("STAGE_CFLAGS","CXXFLAGS","TARGET","ADDINS_STR"):
            bad=dict(image);del bad[k]
            with self.subTest(missing=k),self.assertRaises(ValueError):segment.project_flags(bad,upstream)
        for k in ("STAGE_LDFLAGS","CPPFLAGS"):
            for value in ("","-unknown"):
                with self.subTest(absent=k,value=value),self.assertRaises(ValueError):segment.project_flags({**image,k:value},upstream)
        with self.assertRaises(ValueError):segment.project_flags(image,upstream+b"x")
        shell=(r"C:\Program Files\Git\bin\bash.exe" if os.name=="nt" else shutil.which("bash"))
        if not shell or not Path(shell).is_file():self.skipTest("No stock Bash for original six-line projection")
        block=b"".join(upstream.splitlines(keepends=True)[3:9])
        variables=dict(os.environ);variables.update(image)
        for key in ("CPPFLAGS","STAGE_LDFLAGS"):variables.pop(key,None)
        names=["RAW_"+k for k in segment.FLAG_NAMES]+list(segment.FLAG_NAMES)
        body=block.decode()+"\nprintf '%s\\n' "+" ".join('"$'+n+'"' for n in names)
        proc=subprocess.run([shell,"-c",body],env=variables,capture_output=True,text=True,timeout=10)
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertEqual(proc.stdout.splitlines(),[projected["raw_flags"][k] for k in segment.FLAG_NAMES]+[projected["effective_flags"][k] for k in segment.FLAG_NAMES])
    def test_groff_record_exact_for_both_outcomes(self):
        rec={"name":"groff","path":"/usr/bin/groff","sha256":"a"*64,"version":"GNU groff version 1.23.0","prior_inventory_omitted":True}
        self.assertEqual(segment.validate_groff(rec),rec)
        for key,value in (("name","other"),("path","/tmp/groff"),("sha256","not_sha"),("version",""),("prior_inventory_omitted",False),("unexpected","x")):
            bad={**rec,key:value}
            with self.subTest(field=key),self.assertRaises(ValueError):segment.validate_groff(bad)
        for key in rec:
            bad=dict(rec);del bad[key]
            with self.subTest(missing=key),self.assertRaises(ValueError):segment.validate_groff(bad)
    def test_failed_phase_diagnostic_drops_raw_data(self):
        raw=(b"RF_RECIPE_DIAGNOSTIC_V1 phase guest_preflight\n"
             b"RF_RECIPE_DIAGNOSTIC_V1 phase stage_verify\n"
             b"secret signed URL token=raw-private-payload\n"
             b"RF_RECIPE_DIAGNOSTIC_V1 phase native_tools\n"
             b"RF_RECIPE_DIAGNOSTIC_V1 failure native_tools generator_digest_mismatch\n")
        self.assertEqual(diag.parse_stderr(raw),{"status":"GUEST_REPORTED_FAILURE","last_guest_phase":"native_tools","guest_reason":"generator_digest_mismatch"})
        meta={"status":"HASHED","bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
        doc=diag.receipt("guest_execute",1,raw,meta,{"status":"NOT_PRESENT"})
        self.assertNotIn("raw-private-payload",json.dumps(doc))
        self.assertFalse(doc["target_recipe_observed"]);self.assertFalse(doc["release_authorized"])
        self.assertEqual(diag.reason(ValueError("prior generator tool receipt mismatch")),"generator_digest_mismatch")
        self.assertEqual(diag.reason(ValueError("unknown secret/payload")),"other_value_error")
    def test_absent_and_invalid_diagnostic_rows(self):
        self.assertEqual(diag.parse_stderr(b"unknown output")["status"],"NOT_OBSERVED")
        start=b"RF_RECIPE_DIAGNOSTIC_V1 phase guest_preflight\n"
        self.assertEqual(diag.parse_stderr(start)["status"],"BREADCRUMB_ONLY")
        for tail in (start,b"RF_RECIPE_DIAGNOSTIC_V1 phase secret\n",
                     b"RF_RECIPE_DIAGNOSTIC_V1 failure guest_preflight secret\n",
                     b"RF_RECIPE_DIAGNOSTIC_V1 phase native_tools",
                     b"RF_RECIPE_DIAGNOSTIC_V1 phase native_tools\nRF_RECIPE_DIAGNOSTIC_V1 failure guest_preflight io_error\n"):
            self.assertEqual(diag.parse_stderr(start+tail)["status"],"INVALID")
        with self.assertRaises(ValueError):diag.receipt("unknown",1,b"",{}, {})
        with self.assertRaises(ValueError):diag.receipt("guest_execute",0,b"",{}, {})
    def test_failed_diagnostic_missing_empty_and_bounded_read(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"guest.stderr"
            self.assertEqual(diag.read_output(p),(None,{"status":"NOT_PRESENT"}))
            p.write_bytes(b"")
            self.assertEqual(diag.read_output(p)[1]["status"],"EMPTY")
            p.write_bytes(b"private synthetic")
            with patch("zlib_proof_boundary.read_regular",return_value=b"private synthetic") as rd:
                raw,info=diag.read_output(p);rd.assert_called_once_with(p,diag.MAX_OUTPUT)
                self.assertEqual(info["sha256"],hashlib.sha256(raw).hexdigest())
            with patch("zlib_proof_boundary.read_regular",side_effect=ValueError("oversize")):
                self.assertEqual(diag.read_output(p),(None,{"status":"REFUSED"}))
    def test_finish_trap_preserves_original_failure(self):
        shell=(r"C:\Program Files\Git\bin\bash.exe" if os.name=="nt" else shutil.which("bash"))
        if not shell or not Path(shell).is_file():self.skipTest("No approved stock Bash")
        script=(Path(__file__).parent/"libiconv_recipe_proof.sh").read_text()
        # Run ONLY the exact trap function with inert mock functions, never the
        # actual workflow, Docker, artifact intake or filesystem cleanup.
        start=script.index("finish() {\n")
        end=script.index("trap finish EXIT",start)+len("trap finish EXIT")
        trap=script[start:end]
        for initial,cleanup_rc,expected in ((0,0,0),(0,7,7),(23,0,23),(23,7,23)):
            with self.subTest(initial=initial,cleanup=cleanup_rc):
                fixture=("set -euo pipefail\nwork=fixture\nhost_phase=fixture\n"
                         "python3() { printf 'diagnostic:%s\\n' \"$5\"; return 0; }\n"
                         "cleanup() { printf 'cleanup\\n'; return "+str(cleanup_rc)+"; }\n"+
                         trap+"\nexit "+str(initial)+"\n")
                run=subprocess.run([shell,"-c",fixture],capture_output=True,text=True,timeout=10)
                self.assertEqual(run.returncode,expected,run.stderr)
                self.assertEqual(run.stdout.splitlines(),(["diagnostic:"+str(initial)] if initial else [])+["cleanup"])
    def test_mismatch_output_cannot_include_archives(self):
        def tar(names):
            out=io.BytesIO()
            with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as t:
                for n in names:
                    item=tarfile.TarInfo(n);item.size=1;t.addfile(item,io.BytesIO(b"x"))
            return out.getvalue()
        self.assertEqual(set(boundary.parse_output(tar(boundary.MISMATCH_NAMES))),boundary.MISMATCH_NAMES)
        self.assertEqual(set(boundary.parse_output(tar(boundary.COMPLETE_NAMES))),boundary.COMPLETE_NAMES)
        with self.assertRaises(ValueError):boundary.parse_output(tar(boundary.MISMATCH_NAMES|{"raw-libiconv.a"}))
if __name__=="__main__":unittest.main()
