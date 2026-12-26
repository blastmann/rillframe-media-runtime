"""Source-only diagnostics tests; no Meson, compiler, container or network."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import fresh_ffbuild_meson_diagnostics as d
import fresh_ffbuild_leaf_a_component as a

CROSS=b"""[binaries]
c = 'x86_64-w64-mingw32-gcc'
cpp = '/opt/ct-ng/bin/x86_64-w64-mingw32-g++'
ar = 'x86_64-w64-mingw32-ar'
pkg-config = 'pkg-config'
[properties]
needs_exe_wrapper = true
[host_machine]
system = 'windows'
cpu_family = 'x86_64'
"""
def ctx():
    env={"PATH":"/no-real-tools","CC":"x86_64-w64-mingw32-gcc","CXX":"x86_64-w64-mingw32-g++",
         "PKG_CONFIG_LIBDIR":"/opt/ffbuild/lib/pkgconfig","PKG_CONFIG_PATH":"","PKG_CONFIG_SYSROOT_DIR":""}
    tools=[{"name":n,"sha256":"a"*64,"version":"1.2.3","path":"/private/tool"} for n in d.TOOLS]
    with patch.object(d.shutil,"which",side_effect=lambda n,path: "/safe/tool" if n in ("cc","c++","x86_64-w64-mingw32-gcc","pkg-config") else None):
        return d.context(env,CROSS,tools)

class MesonDiagnostics(unittest.TestCase):
    def test_closed_cross_context_and_known_tool_resolution(self):
        c=ctx();x=c["cross_file"]
        self.assertEqual(x["host_system"],"windows");self.assertEqual(x["host_cpu_family"],"x86_64")
        self.assertEqual(x["binaries"]["c"],{"kind":"cross","known_tool_resolves":True})
        self.assertEqual(x["binaries"]["cpp"],{"kind":"cross","known_tool_resolves":False})
        self.assertEqual(x["binaries"]["pkg_config"],{"kind":"native","known_tool_resolves":True})
        self.assertTrue(c["cc_is_target"]);self.assertFalse(c["cc_for_build_declared"])
        self.assertTrue(c["isolated_pkg_config"])
        with patch.object(d.shutil,"which") as which:
            self.assertEqual(d.binary_observation("'/secret/program'","c","/none"),{"kind":"other","known_tool_resolves":None});which.assert_not_called()
        self.assertEqual(d.cross_observation(b"[malformed","/none")["status"],"unparsed")
        self.assertNotIn("/private",json.dumps(c));self.assertNotIn("/safe",json.dumps(c))

    def test_sanity_and_error_observations_are_not_raw_logs(self):
        data=b"Sanity testing C compiler: x86_64-w64-mingw32-gcc\nIs cross compiler: False.\nmeson.build:12:3: ERROR: Executables created by c compiler x86_64-w64-mingw32-gcc are not runnable. /secret/home\n"
        x=d.categorize(data)
        self.assertEqual(x["categories"],["compiler_not_runnable"])
        self.assertTrue(x["target_compiler_observed_build_sanity"]);self.assertFalse(x["target_compiler_observed_host_sanity"])
        self.assertNotIn("secret",json.dumps(x))
        self.assertEqual(d.categorize(b"Dependency SDL2 not found (normal search)\n")["categories"],[])
        self.assertEqual(d.categorize(b"meson.build: ERROR: Dependency 'secret-package' not found\n")["categories"],["dependency_missing"])
        self.assertEqual(d.categorize(b"ERROR: Unknown options: secret\nERROR: Read-only file system /private/file\n")["categories"],["readonly_filesystem","unknown_option"])

    def test_missing_or_refused_meson_log_never_raw(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            self.assertEqual(d.observe_log(root)["status"],"missing")
            p=root/"build/meson-logs";p.mkdir(parents=True)
            log=p/"meson-log.txt";log.write_bytes(b"ERROR: Unknown compiler private-name\n")
            with patch.object(d.common,"read",side_effect=lambda p,n:p.read_bytes()):
                r=d.observe_log(root)
            self.assertEqual(r["status"],"observed");self.assertEqual(r["observation"]["categories"],["compiler_or_linker_unavailable"])
            self.assertNotIn("private-name",json.dumps(r))
            with patch.object(d.common,"read",side_effect=ValueError("private raw error")):
                self.assertEqual(d.observe_log(root),{"status":"refused","material":None,"observation":None})

    def test_host_marker_exact_schema_dedup_and_no_cross_component(self):
        raw=b"ERROR: Executables created by c compiler x are not runnable.\n"
        for name in d.COMPONENTS:
            data={"schema":"fresh-meson-failure-observation-v1","component":name,"context":ctx(),
                  "log":{"status":"observed","material":d.digest(raw),"observation":d.categorize(raw)}}
            marker=d.MARK+d.canonical(data).strip()+b"\n"
            self.assertEqual(d.from_stderr(marker,name),data)
            self.assertIsNone(d.from_stderr(marker+marker,name))
            self.assertIsNone(d.from_stderr(marker,"zstd"))
            self.assertIsNone(d.from_stderr(marker,"lcms2" if name=="fribidi" else "fribidi"))
            bad=copy.deepcopy(data);bad["log"]["observation"]["categories"].append("/private/error")
            self.assertIsNone(d.from_stderr(d.MARK+d.canonical(bad).strip(),name))
            self.assertIsNone(d.from_stderr(d.MARK+b'{"component":"secret"}',name))
        data["component"]="fribidi"
        marker=d.MARK+d.canonical(data).strip()+b"\n"
        payload=b"RF_FRESH_LEAF_A_PHASE original_recipe\n"+marker+b"RF_FRESH_LEAF_A_REFUSED original_recipe bounded_command_failed\n"
        observed=a.failure_observation(payload,"fribidi",1)
        self.assertEqual(observed["meson_detail"],data);self.assertFalse(observed["release_authorized"])
        self.assertIsNone(a.failure_observation(payload,"brotli",1)["meson_detail"])

if __name__=="__main__":unittest.main()
