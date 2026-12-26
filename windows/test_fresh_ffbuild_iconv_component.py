import unittest
import json
import os
import shutil
import tempfile
import subprocess
from pathlib import Path
import fresh_ffbuild_iconv_component as component

class ReceiptTests(unittest.TestCase):
    def test_log_record_fail_closed(self):
        empty={"bytes":0,"sha256":component.sha(b"")}
        good={"stdout":empty,"stderr":empty,"exit_code":0}
        component.log_record(good,10)
        for bad in ({**good,"exit_code":False},{**good,"stdout":{**empty,"sha256":"0"*64}},
                    {**good,"stderr":{"bytes":11,"sha256":"1"*64}}):
            with self.assertRaises(ValueError):component.log_record(bad,10)
    def test_diff_order_and_count_fail_closed(self):
        row={"path":"generated","status":"added","before":None,"after":{"kind":"directory","mode":493}}
        doc={"schema":"fresh-libiconv-generated-path-diff-v1","before_count":1,"after_count":2,"changes":[row]}
        f=component.canonical
        self.assertEqual(component.validate_diff(f(doc)),doc)
        for bad in ({**doc,"after_count":3},{**doc,"changes":[row,row]},{**doc,"changes":[{**row,"path":"gnulib/.git"}]}):
            with self.assertRaises(ValueError):component.validate_diff(f(bad))
    def test_trace_observation_binds_actual_post_output(self):
        from fresh_ffbuild_iconv_recipe import postprocess_observations
        a={"bytes":100,"sha256":"1"*64};b={"bytes":99,"sha256":"2"*64};c={"bytes":98,"sha256":"3"*64}
        archives={n:{"raw":dict(a),"postprocess":dict(c)} for n in ("libiconv.a","libcharset.a")}
        rows=[]
        for n in archives:
            rows.extend([{"archive":n,"tool":"strip","exit_code":0,"before":a,"after":b},
                         {"archive":n,"tool":"ranlib","exit_code":0,"before":b,"after":c}])
        result=postprocess_observations(rows,archives)
        self.assertEqual(result["libiconv.a"]["status"],"STRIP_RANLIB_SUCCEEDED_SHRUNK_OUTPUT_OBSERVED")
        self.assertFalse(result["libiconv.a"]["raw_post_link_semantic_equivalence_verified"])
        archives["libiconv.a"]["postprocess"]={"bytes":98,"sha256":"4"*64}
        with self.assertRaises(ValueError):postprocess_observations(rows,archives)
        archives["libiconv.a"]["postprocess"]=a
        fallback=[{**rows[0],"exit_code":1}]+rows[2:]
        self.assertEqual(postprocess_observations(fallback,archives)["libiconv.a"]["status"],"STRIP_FAILED_RAW_KEPT")
        self.assertFalse(postprocess_observations(fallback,archives)["libiconv.a"]["postprocess_promotion_authorized"])
        with self.assertRaises(ValueError):postprocess_observations(rows[1:],archives)
    def test_synthetic_shell_preserves_original_fallback(self):
        from fresh_ffbuild_iconv_recipe import observed_projection,parse_trace,postprocess_observations
        bash=Path("C:/Program Files/Git/bin/bash.exe") if os.name=="nt" else Path("/bin/bash")
        if not bash.is_file():self.skipTest("No approved local Bash for synthetic shell fixture")
        with tempfile.TemporaryDirectory(prefix="iconv-observer-test-") as folder:
            root=Path(folder);install=root/"install";lib=install/"opt/ffbuild/lib";lib.mkdir(parents=True)
            tools=root/"tools";tools.mkdir();scratch=root/"scratch";scratch.mkdir()
            for n in ("libiconv.a","libcharset.a"):(lib/n).write_bytes(b"x"*10)
            strip=tools/"x86_64-w64-mingw32-strip"
            strip.write_text("""#!/bin/bash
if [[ "$1" == --version ]]; then echo GNU strip; exit 0; fi
if [[ "$3" == *libcharset.a.strip ]]; then exit 7; fi
truncate -s 9 "$3"
""",encoding="utf8",newline="\n")
            ranlib=tools/"x86_64-w64-mingw32-ranlib"
            ranlib.write_text("""#!/bin/bash
truncate -s 8 "$1"
""",encoding="utf8",newline="\n")
            strip.chmod(0o755);ranlib.chmod(0o755)
            upstream=(Path(__file__).parent/"fresh_ffbuild_iconv_run_stage.sh.txt").read_bytes()
            script=observed_projection(upstream).replace(b"/work/install",install.as_posix().encode()).replace(b"/work/scratch",scratch.as_posix().encode()).replace(b"/opt/ct-ng/bin",tools.as_posix().encode())
            file=root/"test.sh";file.write_bytes(script)
            env=dict(os.environ)
            env.update(FFBUILD_DESTDIR=install.as_posix(),FFBUILD_CROSS_PREFIX="x86_64-w64-mingw32-",
                       STRIP="x86_64-w64-mingw32-strip",RANLIB="x86_64-w64-mingw32-ranlib",ADDINS_STR="")
            result=subprocess.run([str(bash),str(file)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
            self.assertEqual(result.returncode,0,result.stderr[-2048:].decode(errors="replace"))
            rows=parse_trace((scratch/"postprocess-trace.tsv").read_bytes())
            archives={n:{"raw":component.record(b"x"*10),"postprocess":component.record((lib/n).read_bytes())} for n in ("libiconv.a","libcharset.a")}
            obs=postprocess_observations(rows,archives)
            self.assertEqual(obs["libiconv.a"]["status"],"STRIP_RANLIB_SUCCEEDED_SHRUNK_OUTPUT_OBSERVED")
            self.assertEqual(obs["libcharset.a"]["status"],"STRIP_FAILED_RAW_KEPT")
            self.assertEqual(obs["libcharset.a"]["strip_exit_code"],7)
    def test_exact_observed_uutils_aliases_and_forged_paths(self):
        digest="f84e76ea4da1e0c4e92254bd0d7dccdabe2c8b3098e734f27997dae3ee5d8e02"
        for n in ("sort","chmod","touch"):
            record={"name":n,"path":"/usr/lib/cargo/bin/coreutils/"+n,"sha256":digest,"version":n+" (uutils coreutils) 0.10.0"}
            # The prior validator rejected this actual pinned image path.
            self.assertFalse(record["path"].startswith(("/usr/bin/","/bin/","/usr/local/bin/")))
            self.assertEqual(component.validate_generator_record(n,record),record)
            for bad in ({**record,"path":"/usr/lib/cargo/bin/coreutils/other"},
                        {**record,"path":"/usr/lib/unknown/"+n},{**record,"path":"/usr/bin/"+n},{**record,"sha256":"0"*64},
                        {**record,"version":n+" (uutils coreutils) other"},{**record,"name":"grep"}):
                with self.assertRaises(ValueError):component.validate_generator_record(n,bad)
        forged={"name":"grep","path":"/usr/lib/cargo/bin/coreutils/sort","sha256":digest,"version":"sort (uutils coreutils) 0.10.0"}
        with self.assertRaises(ValueError):component.validate_generator_record("grep",forged)
        ordinary={"name":"git","path":"/usr/bin/git","sha256":"1"*64,"version":"git version 2.0"}
        self.assertEqual(component.validate_generator_record("git",ordinary),ordinary)
    def test_scratch_monitor_exact_scope_no_live_logical_claim(self):
        r=object.__new__(component.guest.GuestRunner)
        r.drained_commands=2;r.live_samples=5;r.quiescent_samples=4;r.peak_allocated_bytes=4096
        m=r.monitor_receipt();self.assertEqual(component.validate_scratch_monitor(m),m)
        for bad in ({**m,"continuous_logical_byte_bound_verified":True},{**m,"quiescent_samples":3},
                    {**m,"peak_observed_allocated_bytes":m["aggregate_allocated_cap"]+1},
                    {**m,"mount_caps":{**m["mount_caps"],"/work":2**40}}):
            with self.assertRaises(ValueError):component.validate_scratch_monitor(bad)

    def test_negative_flags_present(self):
        self.assertIn("release_authorized",component.NEGATIVE)
        self.assertIn("source_assembly_verified",component.NEGATIVE)
        self.assertIn("historical_binary_correspondence_verified",component.NEGATIVE)
if __name__=="__main__":unittest.main()
