"""Source-only checks of the strict two-crate deterministic GNU experiment."""
import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).parent/"gnu-dlltool-proof"))
# Load by file, avoiding generic 'check' module name collision with LLVM tests.
spec=importlib.util.spec_from_file_location("gnu_probe_check",Path(__file__).parent/"gnu-dlltool-proof/check.py")
check=importlib.util.module_from_spec(spec);spec.loader.exec_module(check)
import adapter

class GNUProbeTests(unittest.TestCase):
    def test_same_fixture_def_across_roots_same_name_distinct_crates(self):
        names={context:adapter.deterministic_name(context,f"EXPORTS\nfixture_{context}".encode()) for context in ("alpha","beta")}
        self.assertNotEqual(names["alpha"],names["beta"])
        with tempfile.TemporaryDirectory() as tmp:
            work=Path(tmp).resolve()
            for trial in ("stable-one","stable-two"):
                for context in names:
                    cwd=work/trial/context/"rustcABC123";cwd.mkdir(parents=True)
                    definition=cwd/"fixture.dll_imports.def";definition.write_bytes(f"EXPORTS\nfixture_{context}".encode())
                    output=cwd/"fixture.dll_imports.lib"
                    args=["-d",str(definition),"-D","fixture.dll","-l",str(output),"-m","i386:x86-64","-f","--64","--no-leading-underscore","--temp-prefix","fixture.dll"]
                    _,_,data=adapter.validate_call(args,work/trial,context,cwd)
                    self.assertEqual(adapter.deterministic_name(context,data),names[context])
                    with self.assertRaises(ValueError):adapter.validate_call(args,work/trial,"aggregate",cwd)
                    bad=list(args);bad[9]="--32"
                    with self.assertRaises(ValueError):adapter.validate_call(bad,work/trial,context,cwd)
                    definition.write_bytes(b"EXPORTS\nwrong")
                    with self.assertRaises(ValueError):adapter.validate_call(args,work/trial,context,cwd)
    def test_labels_and_cross_trial_import_hashes_fail_closed(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def records(trial):
                rows=[]
                for context in ("alpha","beta"):
                    payload=f"EXPORTS\nfixture_{context}".encode();name=adapter.deterministic_name(context,payload)
                    original=["-d",f"/{trial}/{context}/rustcXXX123/fixture.dll_imports.def","-D","fixture.dll","-l",f"/{trial}/{context}/rustcXXX123/fixture.dll_imports.lib","-m","i386:x86-64","-f","--64","--no-leading-underscore","--temp-prefix","fixture.dll"]
                    generated=list(original);generated[5]=name
                    rows.append({"trial":trial,"mode":"stable","context":context,"original_argv":original,"tool_argv":generated,"tool_path":adapter.GNU_TOOL,"tool_sha256":adapter.GNU_SHA,"def_sha256":hashlib.sha256(payload).hexdigest(),"stable_label_filename":name,"archive_sha256":hashlib.sha256(context.encode()).hexdigest(),"archive_bytes":123})
                path=root/(trial+".jsonl");path.write_text("\n".join(json.dumps(x) for x in rows));return path,rows
            first,rows=records("stable-one");second,other=records("stable-two")
            result=check.compare(first,second);self.assertTrue(result["generated_import_library_bytes_match"]);self.assertFalse(result["release_authorized"])
            labels=[x["stable_label_filename"].replace(".","_") for x in rows]
            symbols=[symbol for label in labels for symbol in ("_head_"+label,"__"+label+"_iname")]
            actual_rows="\n".join("                0x00000003c2ec23d4                "+symbol for symbol in symbols)
            text="Linker script and memory map\n"+actual_rows
            parsed=check.read_records(first,"stable-one")
            check.verify_labels(parsed,text)
            for invalid in (
                "Linker script and memory map\n"+actual_rows.replace(symbols[-1],symbols[-1]+"_suffix"),
                "Archive member included to satisfy reference by file (symbol)\n"+actual_rows+"\nLinker script and memory map\n",
                "Discarded input sections\n"+actual_rows+"\nLinker script and memory map\n",
                "Linker script and memory map\nCross Reference Table\n"+actual_rows,
                "Linker script and memory map\n"+actual_rows.replace(symbols[-1],symbols[-1]+" = 0")):
                with self.subTest(invalid=invalid),self.assertRaises(ValueError):check.verify_labels(parsed,invalid)
            other[1]["archive_sha256"]="a"*64;second.write_text("\n".join(json.dumps(x) for x in other))
            with self.assertRaisesRegex(ValueError,"differs across scratch roots"):check.compare(first,second)
            other[1]["tool_argv"][9]="--32";second.write_text("\n".join(json.dumps(x) for x in other))
            with self.assertRaisesRegex(ValueError,"argument transformation"):check.read_records(second,"stable-two")
    def test_no_production_workflow_or_release(self):
        repo=Path(__file__).parent.parent; workflow=(repo/".github/workflows/windows-gnu-dlltool-probe.yml").read_text();script=(repo/"windows/gnu-dlltool-proof/probe.sh").read_text()
        self.assertIn("branches: [proof/gnu-dlltool-micro-20261226-wine-control]",workflow)
        self.assertIn("github.ref == 'refs/heads/proof/gnu-dlltool-micro-20261226-wine-control'",workflow)
        self.assertNotIn("contents: write",workflow); self.assertNotIn("bash build.sh",workflow); self.assertNotIn("gh release",workflow)
        self.assertIn('for trial_name in baseline stable-one stable-two',script)
        self.assertIn('timeout 120s wine',script);self.assertIn('cmp -s',script)
        self.assertIn('WINEPREFIX: /tmp/wine',workflow)
        self.assertIn('ulimit -c 0',script)
        self.assertIn('env -u TMPDIR -u WINEDEBUG timeout 120s wine ./control.exe',script)
        self.assertLess(script.index('RILLFRAME_WINE_CONTROL_PASS'),script.index('for trial_name in baseline stable-one stable-two'))
        self.assertIn("ordinary C Wine control failed; no GNU baseline or stable trials",script)
        self.assertIn('Rust runtime failed: $trial_name',script)
        self.assertNotIn('WINEPREFIX="$work/wine-prefix"',script)
