"""Small synthetic input/recipe instrumentation tests. Never run Ninja or a compiler."""
import importlib.util
import json
import os
import subprocess
import textwrap
import sys
from pathlib import Path
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("evidence", Path(__file__).with_name("link_evidence.py"))
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)


class ProducerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_instrument_exact_target_and_keep_rsp(self):
        (self.root / "ci").mkdir()
        meson = self.root / "meson.build"
        meson.write_text("libmpv = library('mpv', sources,\n" + e.ORIGINAL_LINK +
                         "\n                 build_by_default: true)\n")
        script = self.root / "ci/build-mingw64-full.sh"
        script.write_text(e.ORIGINAL_COMPILE + e.ORIGINAL_STRIP)
        e.prepare(self.root)
        self.assertIn("libmpv-link.map", meson.read_text())
        self.assertIn("ninja -C build -d keeprsp -v", script.read_text())
        self.assertIn(e.CAPTURE_STRIP, script.read_text())
        self.assertNotIn(e.ORIGINAL_STRIP, script.read_text())
        with self.assertRaises(ValueError):
            e.prepare(self.root)

    def test_original_target_mismatch(self):
        (self.root / "ci").mkdir()
        meson = self.root / "meson.build"
        meson.write_text("unrelated = library('mpv', sources,\n" + e.ORIGINAL_LINK)
        (self.root / "ci/build-mingw64-full.sh").write_text(e.ORIGINAL_COMPILE)
        with self.assertRaisesRegex(ValueError, "pinned libmpv"):
            e.prepare(self.root)

    def test_strip_reproduction_same_exact_flags_and_bytes(self):
        linked = self.root / "linked.dll"; linked.write_bytes(b"linked")
        packaged = self.root / "packaged.dll"; packaged.write_bytes(b"stripped")
        output = self.root / "review"; output.mkdir()
        def strip_shim(argv, *, check, timeout):
            self.assertEqual(argv[:-1], ["/exact/strip", "--preserve-dates"])
            self.assertTrue(check); self.assertEqual(timeout, 120)
            path = Path(argv[-1]); self.assertEqual(path.read_bytes(), b"linked")
            path.write_bytes(b"stripped")
        with mock.patch.object(e.subprocess, "run", side_effect=strip_shim):
            e.reproduce_strip(linked, packaged, "/exact/strip", output)
        self.assertFalse((output / "strip-verification-failure.json").exists())
        packaged.write_bytes(b"different")
        with mock.patch.object(e.subprocess, "run", side_effect=strip_shim):
            with self.assertRaisesRegex(ValueError, "does not reproduce"):
                e.reproduce_strip(linked, packaged, "/exact/strip", output)
        failure = json.loads((output / "strip-verification-failure.json").read_text())
        self.assertEqual(failure["strip_arguments"], ["--preserve-dates"])
        self.assertFalse(failure["release_authorized"])
        self.assertNotEqual(failure["packaged"]["sha256"], failure["reproduced"]["sha256"])

    def test_synthetic_linker_identity_rejects_wrapper_in_command_and_response(self):
        environment={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime",
                     "CONTAINER_ID":"producer-container","CXX":"g++"}
        for flag in ("-wrapper", "--wrapper", "-wrapper=evil", "--wrapper=evil"):
            for where in ("command","response"):
                with self.subTest(flag=flag,where=where), mock.patch.dict(e.os.environ,environment), \
                     mock.patch.object(e,"tool_path",return_value="/verified/g++"), \
                     mock.patch.object(e,"bounded_command",side_effect=AssertionError("linker query despite wrapper")):
                    args=[flag] if "=" in flag else [flag,"evil"]
                    result=e.linker_identity("g++ " + (" ".join(args) if where=="command" else "@rsp"),
                                             args if where=="response" else [])
                    self.assertFalse(result["verified_pinned_ld"])
                    self.assertEqual(result["reason"],"linker_override_or_compiler_mismatch")

    def test_source_date_environment_and_actual_timestamp_receipt(self):
        obj = self.root / "common_version.c.obj"
        obj.write_bytes(b"header" + e.EXPECTED_MPV_BUILD_DATE + b"\0other")
        pe = (b"Time/Date\t\t" + e.EXPECTED_PE_COFF_DATE + b"\nTime/Date stamp \t\t"
              + f"{e.SOURCE_DATE_EPOCH:x}".encode() + b"\n")
        with mock.patch.dict(e.os.environ,{"SOURCE_DATE_EPOCH":"1796309951","TZ":"UTC","LC_ALL":"C"}):
            receipt=e.source_date_evidence(obj,pe)
            self.assertEqual(receipt["source_date_epoch"],1796309951)
            self.assertEqual(receipt["mpv_version_object_sha256"],e.digest(obj))
            with self.assertRaisesRegex(ValueError,"PE COFF/export"):
                e.source_date_evidence(obj,pe.replace(e.EXPECTED_PE_COFF_DATE,b"Sat Dec 26 03:51:06 2026"))
            with self.assertRaisesRegex(ValueError,"PE COFF/export"):
                e.source_date_evidence(obj,pe.replace(f"{e.SOURCE_DATE_EPOCH:x}".encode(),b"6b2f39a8"))
            obj.write_bytes(b"Dec 26 2026 03:51:06\0")
            with self.assertRaisesRegex(ValueError,"Compiled MPV source date"):
                e.source_date_evidence(obj,pe)
        with mock.patch.dict(e.os.environ,{"SOURCE_DATE_EPOCH":"0","TZ":"UTC","LC_ALL":"C"}):
            with self.assertRaisesRegex(ValueError,"environment"):
                e.source_date_evidence(obj,pe)

    def test_linker_mismatch_records_both_public_pinned_tools(self):
        env={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime",
             "CONTAINER_ID":"public","CXX":"g++","LD":"ld"}
        def resolve(name):
            return {"g++":"/opt/ct-ng/bin/g++","ld":"/opt/ct-ng/bin/ld","selected":"/opt/ct-ng/libexec/ld"}.get(name,name)
        def record(path):
            return {"path":path,"sha256":"a"*64,"version":e.archive_evidence.LD_VERSION+"\n"}
        with mock.patch.dict(e.os.environ,env),mock.patch.object(e,"tool_path",side_effect=resolve), \
             mock.patch.object(e,"bounded_command",return_value=b"selected\n"),mock.patch.object(e,"tool_record",side_effect=record):
            result=e.linker_identity("g++ @rsp",[])
        self.assertFalse(result["verified_pinned_ld"])
        self.assertEqual(result["observed_configured_ld"]["path"],"/opt/ct-ng/bin/ld")
        self.assertEqual(result["observed_gcc_selected_ld"]["path"],"/opt/ct-ng/libexec/ld")
        self.assertEqual(result["reason"],"linker_path_or_version_mismatch")

    def test_rust_toolchain_reports_real_selected_executables_and_lock(self):
        source=self.root; sub=source/"subrandr";sub.mkdir();lock=sub/"Cargo.lock";lock.write_bytes(b"lock")
        def query(argv,**kwargs):
            if argv[-1]=="cargo": return b"/opt/rustup/toolchains/stable/bin/cargo\n"
            if argv[-1]=="rustc": return b"/opt/rustup/toolchains/stable/bin/rustc\n"
            self.assertEqual(argv[-1],"-vV");return b"rustc test verbose\n"
        def record(path):return {"path":path,"sha256":"b"*64,"version":"actual tool\n"}
        with mock.patch.dict(e.os.environ,{"SUBRANDR_LOCK_SHA":e.digest(lock)}), \
             mock.patch.object(e,"tool_path",side_effect=lambda x:x),mock.patch.object(e,"tool_record",side_effect=record), \
             mock.patch.object(e,"bounded_command",side_effect=query):
            result=e.rust_toolchain_evidence(source)
            self.assertEqual(result["post_build_rustup_selected_tools"]["cargo"]["path"],"/opt/rustup/toolchains/stable/bin/cargo")
            self.assertEqual(result["post_build_rustup_selected_tools"]["rustc"]["verbose_version"],"rustc test verbose\n")
            self.assertFalse(result["actual_rustc_cargo_invocations_verified"])
            self.assertTrue(result["cargo_lock_sha256_before_after_match"])
            self.assertEqual(result["cargo_lock_sha256"],e.digest(lock))
            self.assertFalse(result["raw_dylib_temp_symbol_reproducibility_verified"])
            lock.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError,"Cargo.lock changed"):
                e.rust_toolchain_evidence(source)

    def test_extract_actual_link_and_log(self):
        target = "cc -o libmpv-2.dll @link.rsp"
        command = e.link_command("cc -o some.exe obj.o\n" + target + "\n")
        self.assertEqual(command, target)
        log = self.root / "verbose.log"
        log.write_text("[1/2] cc -o some.exe obj.o\n[2/2] " + target + "\n")
        e.verify_executed_command(log, command)
        with self.assertRaisesRegex(ValueError, "not seen"):
            e.verify_executed_command(log, command + " -lunknown")

    def test_target_output_in_real_response(self):
        (self.root / "mpv.rsp").write_text("-o libmpv-2.dll obj.o")
        self.assertEqual(e.link_command("cc @mpv.rsp", self.root), "cc @mpv.rsp")
        (self.root / "mpv.rsp").write_text("-o libmpv-2.dll @nested.rsp")
        with self.assertRaisesRegex(ValueError, "Nested"):
            e.link_command("cc @mpv.rsp", self.root)

    def pointer_fixture(self):
        linked=self.root/"linked.dll";linked.write_bytes(b"linked")
        package=self.root/"runtime.dll";package.write_bytes(b"stripped")
        evidence=self.root/"review";evidence.mkdir()
        for name in e.BASE_MATERIALS:
            (evidence/name).write_bytes(b"fixture")
        (evidence/e.MAP_NAME).write_bytes(b"Archive member included to satisfy reference by file (symbol)\n"
            b"liba.a(a.o)                   file.o (symbol)\nMemory Configuration\nLinker script and memory map\nLOAD file.o\n")
        (self.root/e.MAP_NAME).write_bytes((evidence/e.MAP_NAME).read_bytes())
        (evidence/"libmpv-link-command.txt").write_text(
            f'cc -o libmpv-2.dll "-Wl,-Map={self.root.resolve()/e.MAP_NAME}"\n')
        (evidence/"response-index.json").write_text("[]")
        (evidence/"link-input-intake.json").write_text(json.dumps({
            "gnu_map_selected_archive_members":[{"path":"liba.a","member":"a.o","status":"unresolved_outside_or_missing"}],
            "gnu_map_load_records":[{"path":"file.o","status":"unresolved_outside_or_missing"}],
            "actual_link_closure_verified":False,"component_source_notice_mapping_complete":False,
            "unresolved_input_names":["liba.a","file.o"]}))
        (evidence/"archive-member-intake.json").write_text(json.dumps(e.archive_evidence.make_supplement(
            json.loads((evidence/"link-input-intake.json").read_text()), {"verified_pinned_ld":False})))
        intake=evidence/"producer-link-intake.json"
        pointer=self.root/"pointer.json"
        record={"schema":"rillframe-windows-media-link-evidence-intake-v1",
            "recipe_revision":"a"*40,"run_id":123,"run_attempt":1,
            "linked_binary_sha256":e.digest(linked),"packaged_binary_sha256":e.digest(package),
            "strip_reproduction_matches":True,"release_authorized":False,
            "producer_receipt_shape_complete":False,"actual_link_closure_verified":False}
        ptr={"schema":"rillframe-windows-media-link-intake-pointer-v1",
            "recipe_revision":"a"*40,"run_id":123,"run_attempt":1,
            "linked_binary_sha256":e.digest(linked),"runtime_binary_sha256":e.digest(package),
            "review_artifact_name":"rillframe-media-windows-link-evidence-"+"a"*40,
            "release_authorized":False}
        def rewrite():
            record["materials"]=[{"path":x.name,"sha256":e.digest(x),"bytes":x.stat().st_size}
                for x in sorted(evidence.iterdir()) if x!=intake]
            intake.write_text(json.dumps(record))
            ptr["producer_link_intake_sha256"]=e.digest(intake)
            pointer.write_text(json.dumps(ptr))
        rewrite()
        return linked,package,evidence,pointer,record,ptr,rewrite

    def test_pointer_blocks_changed_candidate_or_review_material(self):
        linked,package,evidence,pointer,_,_,_=self.pointer_fixture()
        e.verify_pointer(linked,package,evidence,pointer)
        linked.write_bytes(b"rebuilt")
        with self.assertRaisesRegex(ValueError,"candidate changed"):
            e.verify_pointer(linked,package,evidence,pointer)
        linked.write_bytes(b"linked");package.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"candidate changed"):
            e.verify_pointer(linked,package,evidence,pointer)
        package.write_bytes(b"stripped")
        (evidence/e.MAP_NAME).write_bytes(b"other")
        with self.assertRaisesRegex(ValueError,"material changed"):
            e.verify_pointer(linked,package,evidence,pointer)

    def test_pointer_rejects_rewritten_original_map(self):
        linked,package,evidence,pointer,_,_,_=self.pointer_fixture()
        (linked.parent/e.MAP_NAME).write_bytes(b"changed original raw map")
        with self.assertRaisesRegex(ValueError,"raw map changed"):
            e.verify_pointer(linked,package,evidence,pointer)

    def test_pointer_rejects_self_consistent_missing_material(self):
        linked,package,evidence,pointer,_,_,rewrite=self.pointer_fixture()
        for name in sorted(e.BASE_MATERIALS):
            with self.subTest(name=name):
                path=evidence/name;data=path.read_bytes();path.unlink();rewrite()
                with self.assertRaisesRegex(ValueError,"Missing mandatory"):
                    e.verify_pointer(linked,package,evidence,pointer)
                path.write_bytes(data);rewrite()

    def test_pointer_rejects_schema_and_flags(self):
        linked,package,evidence,pointer,record,ptr,rewrite=self.pointer_fixture()
        ptr["review_artifact_name"]="other";rewrite()
        with self.assertRaisesRegex(ValueError,"pointer mismatch"):
            e.verify_pointer(linked,package,evidence,pointer)
        ptr["review_artifact_name"]="rillframe-media-windows-link-evidence-"+"a"*40
        for flag in ("actual_link_closure_verified","producer_receipt_shape_complete","release_authorized"):
            with self.subTest(flag=flag):
                record[flag]=True;rewrite()
                with self.assertRaisesRegex(ValueError,"candidate changed"):
                    e.verify_pointer(linked,package,evidence,pointer)
                record[flag]=False
        ptr["run_id"]=0;record["run_id"]=0;rewrite()
        with self.assertRaisesRegex(ValueError,"pointer mismatch"):
            e.verify_pointer(linked,package,evidence,pointer)

    def test_pointer_response_evidence_cannot_be_omitted(self):
        linked,package,evidence,pointer,_,_,rewrite=self.pointer_fixture()
        (evidence/"libmpv-link-command.txt").write_text(
            f'cc -o libmpv-2.dll "-Wl,-Map={self.root.resolve()/e.MAP_NAME}" @missing.rsp\n')
        rewrite()
        with self.assertRaisesRegex(ValueError,"response evidence"):
            e.verify_pointer(linked,package,evidence,pointer)

    def test_pointer_accepts_complete_response_index(self):
        linked,package,evidence,pointer,_,_,rewrite=self.pointer_fixture()
        (evidence/"libmpv-link-command.txt").write_text("cc @link.rsp\n")
        rsp=evidence/"response-000.rsp"
        rsp.write_text(f'-o libmpv-2.dll "-Wl,-Map={self.root.resolve()/e.MAP_NAME}"')
        idx=evidence/"response-index.json"
        idx.write_text(json.dumps([{"argument_path":"link.rsp","evidence_path":rsp.name,
                                    "sha256":e.digest(rsp)}]))
        rewrite();e.verify_pointer(linked,package,evidence,pointer)
        rsp.unlink();rewrite()
        with self.assertRaisesRegex(ValueError,"retained response"):
            e.verify_pointer(linked,package,evidence,pointer)

    def test_pointer_unresolved_input_cannot_be_silently_omitted(self):
        linked,package,evidence,pointer,_,_,rewrite=self.pointer_fixture()
        path=evidence/"link-input-intake.json";record=json.loads(path.read_text())
        record["unresolved_input_names"]=[];path.write_text(json.dumps(record));rewrite()
        with self.assertRaisesRegex(ValueError,"Unresolved linker inputs"):
            e.verify_pointer(linked,package,evidence,pointer)

    def test_pointer_rejects_resolved_input_without_hash(self):
        linked,package,evidence,pointer,_,_,rewrite=self.pointer_fixture()
        path=evidence/"link-input-intake.json";record=json.loads(path.read_text())
        record["gnu_map_load_records"]=[{"path":"file.o","resolved_path":"file.o","bytes":1}]
        record["unresolved_input_names"]=["liba.a"]
        path.write_text(json.dumps(record));rewrite()
        with self.assertRaisesRegex(ValueError,"resolved map input identity"):
            e.verify_pointer(linked,package,evidence,pointer)

    def test_bounded_tool_stdout(self):
        self.assertEqual(e.bounded_command([sys.executable,"-c","print('ok')"],timeout=10,limit=16).strip(),b"ok")
        with self.assertRaisesRegex(ValueError,"output exceeds"):
            e.bounded_command([sys.executable,"-c","print('x'*10000)"],timeout=10,limit=32)

    def test_duplicate_link_commands_fail(self):
        with self.assertRaisesRegex(ValueError, "Expected one"):
            e.link_command("cc -o libmpv-2.dll a.o\ncc -o libmpv-2.dll b.o")

    def test_response_paths_and_escape(self):
        p = self.root / "link.rsp"
        p.write_text("a.o -Wl,-Map=fixture.map")
        self.assertEqual(e.response_paths("cc -o libmpv-2.dll @link.rsp", self.root), [p.resolve()])
        for command in ("cc @../escape.rsp", "cc @missing.rsp", "cc -Wl,@nested.rsp"):
            with self.subTest(command=command):
                with self.assertRaises(ValueError):
                    e.response_paths(command, self.root)

    def test_map_member_and_load_sections(self):
        data = b"""Archive member included to satisfy reference by file (symbol)

/opt/ffbuild/lib/liba.a(a.o)  mpv.o (sample)
subprojects/libmujs.a(js.o)   mpv.o (js)

Discarded input sections
/opt/ffbuild/lib/libghost.a(other.o)
Memory Configuration
Linker script and memory map
LOAD mpv.o
LOAD /opt/ffbuild/lib/liba.a
"""
        members, loads = e.parse_map(data)
        self.assertEqual(members, [("/opt/ffbuild/lib/liba.a", "a.o"),
                                   ("subprojects/libmujs.a", "js.o")])
        self.assertEqual(loads, ["/opt/ffbuild/lib/liba.a", "mpv.o"])
        self.assertNotIn(("libghost.a", "other.o"), members)

    def test_gnu_map_causal_rows_not_selected(self):
        header = e.ARCHIVE_HEADER + "\n\n"
        end = "\nMemory Configuration\nLinker script and memory map\nLOAD liba.a\n"
        wrapped = "/opt/ffbuild/lib/lib_long_archive_name.a(member.o)"
        short = "liba.a(a.o)"
        # This is the exact wrapping/padding rule in GNU ld ldmain.c.
        data = (header + wrapped + "\n" + " " * 30 + "libcause.a(cause.o) (sym)\n"
                + short.ljust(30) + "libother.a(other.o) (demangled symbol())\n"
                + end).encode()
        self.assertEqual(e.parse_map(data), ([("/opt/ffbuild/lib/lib_long_archive_name.a", "member.o"),
                                              ("liba.a", "a.o")], ["liba.a"]))

    def test_gnu_map_no_cause_and_exact_asneeded_header(self):
        data = (e.ARCHIVE_HEADER + "\n" + "liba.a(a.o)".ljust(30) + "(nested operator() symbol)\n"
                + "As-needed library included to satisfy reference by file (symbol)\n"
                + "ignored.so file.o (symbol)\nMemory Configuration\nLinker script and memory map\nLOAD liba.a\n").encode()
        self.assertEqual(e.parse_map(data), ([("liba.a", "a.o")], ["liba.a"]))

    def test_gnu_map_unsupported_or_ambiguous_rows_fail_closed(self):
        header = e.ARCHIVE_HEADER + "\n\n"
        end = "\nMemory Configuration\nLinker script and memory map\nLOAD liba.a\n"
        wrapped = "/opt/ffbuild/lib/lib_long_archive_name.a(member.o)"
        valid = "liba.a(a.o)".ljust(30) + "file.o (sym)\n"
        bad = [" " * 30 + "libcause.a(cause.o) (sym)",
               wrapped + "\n" + " " * 29 + "file.o (sym)",
               wrapped + "\nlibother.a(other.o)",
               wrapped + " file.o (sym)",
               "liba.a(a(nested).o)".ljust(30) + "file.o (sym)",
               "thin-member.o".ljust(30) + "file.o (sym)",
               "liba.a(a.o)", wrapped,
               "liba.a(a.o)".ljust(30) + "libcause.a(cause.o)",
               wrapped + "\n" + " " * 30 + "libcause.a(cause.o)",
               "liba.a(a.o)".ljust(30) + "file.o ()",
               "liba.a(a.o)".ljust(30) + "( )",
               "liba.a(a.o)".ljust(30) + "file.o (symbol)(extra)",
               "Discarded input sections EXTRA", "As-needed library included EXTRA"]
        for row in bad:
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, "archive-member"):
                e.parse_map((header + valid + row + "\n" + end).encode())

    def test_missing_or_empty_map_header(self):
        for data in (b"not a real map", b"Archive member included to satisfy reference by file (symbol)\n"
                     b"Linker script and memory map\nLOAD file.o\n"):
            with self.subTest(data=data):
                with self.assertRaisesRegex(ValueError, "Unrecognized"):
                    e.parse_map(data)

    def test_recipe_capture_before_test_and_verify_before_checksums(self):
        repo = Path(__file__).parent.parent
        recipe = (repo / "build.sh").read_text()
        self.assertLess(recipe.index("link_evidence.py\" collect"),
                        recipe.index("meson test -C build"))
        self.assertLess(recipe.index("meson test -C build"),
                        recipe.index("link_evidence.py\" verify-pointer"))
        self.assertLess(recipe.index("link_evidence.py\" verify-pointer"),
                        recipe.index("sha256sum -c SHA256SUMS"))
        workflow = (repo / "docs/experiments/workflows/windows.yml").read_text()
        self.assertIn("on:\n  workflow_dispatch:\n", workflow)
        self.assertIn("\n  workflow_call:\n", workflow)
        self.assertNotIn("  push:", workflow)
        self.assertNotIn("  pull_request:", workflow)
        self.assertLess(workflow.index("path: review-evidence/"), workflow.index("path: out/"))

    def test_full_candidate_windows_caller_and_dispatch_guard(self):
        repo = Path(__file__).parent.parent
        workflow = (repo / "docs/experiments/workflows/windows.yml").read_text()
        caller = (repo / "docs/experiments/workflows/build-runtime-candidate.yml").read_text()
        self.assertIn("uses: ./.github/workflows/windows.yml", caller)
        self.assertIn("candidate_version: ${{ inputs.candidate_version }}", caller)
        self.assertEqual(caller.count("publish_release: false"), 2)
        self.assertNotIn("contents: write", caller)
        self.assertNotIn("secrets: inherit", caller)
        bash = Path("/bin/bash") if os.name == "posix" else Path("C:/Program Files/Git/bin/bash.exe")
        if not bash.is_file(): self.skipTest("No fixed Bash for synthetic dispatch guard")
        shell = textwrap.dedent(workflow.split("id: candidate", 1)[1].split("run: |\n", 1)[1].split("\n      - uses:", 1)[0])
        output = self.root / "github-output"
        env = {**os.environ, "PUBLISH": "false", "VERSION": "0.2.0", "GITHUB_SHA": "a"*40,
               "GITHUB_WORKFLOW_REF": "blastmann/rillframe-media-runtime/.github/workflows/build-runtime-candidate.yml@refs/heads/main",
               "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
               "GITHUB_OUTPUT": output.as_posix()}
        def run(overrides, expected):
            output.write_text("")
            result = subprocess.run([str(bash), "-c", shell], env={**env, **overrides}, capture_output=True, timeout=10)
            if expected is None:
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(output.read_text(), "")
            else:
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
                self.assertEqual(output.read_text(), "runtime_name=" + expected + "\n")
        run({}, "rillframe-media-windows-x64-candidate-0.2.0-" + "a"*40)
        for overrides in ({"VERSION": ""}, {"PUBLISH": "true"}, {"GITHUB_RUN_ATTEMPT": "2"},
                          {"GITHUB_REF": "refs/heads/other"}, {"GITHUB_EVENT_NAME": "push"},
                          {"GITHUB_WORKFLOW_REF": "blastmann/rillframe-media-runtime/.github/workflows/other.yml@refs/heads/main"}):
            run(overrides, None)
        run({"VERSION": "", "GITHUB_WORKFLOW_REF": "blastmann/rillframe-media-runtime/.github/workflows/windows.yml@refs/heads/legacy"},
            "rillframe-media-windows-x64-" + "a"*40)

    def test_vulkan_compatibility_patch_preserves_extension_and_provenance(self):
        repo = Path(__file__).parent.parent
        recipe = (repo / "build.sh").read_text()
        patchname = "windows/ffmpeg-vulkan-portability-subset.patch"
        patch = (repo / patchname).read_text()
        self.assertIn("-    { VK_KHR_PORTABILITY_SUBSET_EXTENSION_NAME,", patch)
        self.assertIn('+    { "VK_KHR_portability_subset",', patch)
        self.assertEqual(patch.count("FF_VK_EXT_PORTABILITY_SUBSET"), 2)
        self.assertIn("6821e70fc6c4ed591f2772de32eb5f3796fe7dd7", recipe)
        self.assertLess(recipe.index(f'git -C ffmpeg apply --check "$root/{patchname}"'),
                        recipe.index(f'git -C ffmpeg apply "$root/{patchname}"'))
        self.assertLess(recipe.index(f'cp "$root/{patchname}" "$root/out/build/"'),
                        recipe.index("./ci/build-mingw64-full.sh"))
        self.assertIn("grep -q '^#define CONFIG_VULKAN 1$' ffmpeg/config.h", recipe)

    def test_unresolved_input_not_closure(self):
        result = e.capture_inputs([("/unavailable/lib.a", "obj.o")],
                                  ["/other/missing.o"], self.root, self.root, "not-called")
        self.assertEqual(len(result["unresolved_input_names"]), 2)
        self.assertFalse(result["actual_link_closure_verified"])
        self.assertFalse(result["component_source_notice_mapping_complete"])


if __name__ == "__main__":
    unittest.main()
