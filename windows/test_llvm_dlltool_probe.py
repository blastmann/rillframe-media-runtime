"""Source-only checks for standalone DLL import micro-probe; no native execution."""
import importlib.util
from pathlib import Path
import unittest
import json
import tempfile

spec=importlib.util.spec_from_file_location("probe_check",Path(__file__).parent/"llvm-dlltool-proof/check.py")
probe=importlib.util.module_from_spec(spec);spec.loader.exec_module(probe)

class ProbeTests(unittest.TestCase):
    def test_pe_both_imports_must_be_of_same_expected_dll(self):
        good="\tDLL Name: fixture.dll\n\t08994a58 <none> 0001 fixture_alpha\n\t08994a60 <none> 0002 fixture_beta\n"
        self.assertEqual(probe.fixture_imports(good),{"fixture_alpha","fixture_beta"})
        with self.assertRaisesRegex(ValueError,"missing disjoint"):
            probe.fixture_imports(good.replace("\t08994a60", "\tDLL Name: other.dll\n\t08994a60"))
        with self.assertRaisesRegex(ValueError,"missing disjoint"):
            probe.fixture_imports(good.replace("fixture_beta", "fixture_other"))
    def test_argv_evidence_requires_disjoint_def_and_exact_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve();log=root/"probe.jsonl"
            tool="/usr/bin/llvm-dlltool";digest="a"*64
            def row(name):
                return {"mode":"llvm","tool_invocation":tool,"resolved_tool_sha256":digest,"cwd":str(root),
                        "argv":["-d",str(root/f"{name}.def"),"-D","fixture.dll","-l",str(root/f"{name}.lib"),"-m","i386:x86-64","-f","--64","--no-leading-underscore","--temp-prefix","fixture.dll"],
                        "def_sha256":name*64,"argv_unchanged":True}
            entries=[row("b"),row("c")]
            def write():log.write_text("\n".join(json.dumps(x) for x in entries))
            write();probe.verify_argv(log,"llvm",tool,digest,root)
            entries[1]["def_sha256"]="b"*64;write()
            with self.assertRaisesRegex(ValueError,"disjoint DEF"):
                probe.verify_argv(log,"llvm",tool,digest,root)
            entries[1]["tool_invocation"]="/usr/bin/llvm-ar";write()
            with self.assertRaisesRegex(ValueError,"identity mismatch"):
                probe.verify_argv(log,"llvm",tool,digest,root)

    def test_bounds_reject_native_artifact(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            self.assertFalse(probe.evidence_bounds(root/"absent"))
            self.assertFalse(probe.evidence_bounds(root))
            (root/"metadata.json").write_text("{}")
            self.assertTrue(probe.evidence_bounds(root))
            (root/"bad.dll").write_bytes(b"not metadata")
            with self.assertRaisesRegex(ValueError,"unexpected fixture artifact"):
                probe.evidence_bounds(root)

    def test_bounds_reject_oversize_and_many_metadata_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); large=root/"large.txt"
            with large.open("wb") as stream: stream.truncate(16*1024**2+1)
            with self.assertRaisesRegex(ValueError,"file exceeds bound"):
                probe.evidence_bounds(root)
            large.unlink()
            for i in range(65):(root/f"file{i}.txt").touch()
            with self.assertRaisesRegex(ValueError,"file count exceeds bound"):
                probe.evidence_bounds(root)

    def test_ld_exact_pinned_pair_only(self):
        configured={"invocation":probe.EXPECTED_LD_CONFIGURED,"resolved_path":probe.EXPECTED_LD_CONFIGURED,
                    "sha256":probe.EXPECTED_LD_SHA256,"version":probe.EXPECTED_LD_VERSION+"\n"}
        selected={"invocation":"/opt/ct-ng/lib/gcc/x86_64-w64-mingw32/16.2.0/../../../../x86_64-w64-mingw32/bin/ld",
                  "resolved_path":probe.EXPECTED_LD_GCC_SELECTED,"sha256":probe.EXPECTED_LD_SHA256,"version":probe.EXPECTED_LD_VERSION+"\n"}
        receipt=probe.verify_ld_byte_equivalence(configured,selected)
        self.assertTrue(receipt["byte_equivalent"]);self.assertFalse(receipt["same_resolved_path"])
        self.assertNotEqual(receipt["configured"]["resolved_path"],receipt["gcc_selected"]["resolved_path"])
        for key,value in (("resolved_path","/other/ld"),("sha256","a"*64),("version","GNU ld other\n"),("version",probe.EXPECTED_LD_VERSION+"\ndifferent")):
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):
                probe.verify_ld_byte_equivalence(configured,{**selected,key:value})
        with self.assertRaises(ValueError):probe.verify_ld_byte_equivalence(selected,configured)

    def test_workflow_has_no_production_build_or_release(self):
        repo=Path(__file__).parent.parent
        workflow=(repo/".github/workflows/windows-dlltool-probe.yml").read_text()
        self.assertIn("branches: [proof/llvm-dlltool-micro-20261226-v4]",workflow)
        self.assertIn("github.repository == 'blastmann/rillframe-media-runtime'",workflow)
        self.assertIn("github.event_name == 'push'",workflow)
        self.assertNotIn("workflow_dispatch:",workflow)
        self.assertIn("contents: read",workflow)
        self.assertNotIn("contents: write",workflow)
        self.assertNotIn("gh release",workflow)
        self.assertNotIn("bash build.sh",workflow)
        self.assertIn("path: dlltool-probe-evidence/",workflow)
        self.assertIn("id: bound_metadata",workflow)
        self.assertIn("if: ${{ always() }}",workflow)
        self.assertIn("steps.bound_metadata.outcome == 'success' && steps.bound_metadata.outputs.present == 'true'",workflow)
        self.assertIn("if-no-files-found: error",workflow)
        script=(repo/"windows/llvm-dlltool-proof/probe.sh").read_text()
        self.assertNotIn("apt-get",script)
        self.assertNotIn("cargo install",script)
        self.assertIn("cmp -s",script)
        self.assertIn('for mode in gnu llvm',script)
        self.assertIn('timeout 120s wine',script)
        self.assertIn('RILLFRAME_DLLTOOL_RAW_DYLIB_PASS',script)
