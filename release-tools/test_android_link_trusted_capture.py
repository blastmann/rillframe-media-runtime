"""Real LLVM fixture. No downloaded runtime, NDK, runner token or CI required."""
from pathlib import Path
import contextlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import android_link_trusted_capture as A

C, O, T = A.C, A.O, A.T


class CaptureTests(unittest.TestCase):
    def test_no_cli_or_workflow_activation(self):
        root = Path(A.__file__).resolve().parents[1]
        self.assertFalse(A.REVIEWED)
        self.assertEqual(125, subprocess.call([sys.executable, "-IB", A.__file__]))
        workflow = (root / ".github/workflows/android.yml").read_text()
        self.assertIn('Actual trusted-public-source linked build is not admitted"; exit 125', workflow)
        self.assertIn('Actual linked-evidence build is not admitted"; exit 125', workflow)
        self.assertNotIn("android_link_trusted_capture", workflow)

    def test_incomplete_census(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            O.initial_state(root, "a"*64, A.time.monotonic_ns())
            with self.assertRaisesRegex(ValueError, "INCOMPLETE"):
                O.summarize(root, "a"*64, {}, A.time.monotonic_ns())

    @unittest.skipUnless(sys.platform == "linux" and os.getuid() and
                         all(shutil.which(n) for n in ("ld.lld", "llvm-mc", "llvm-ar", "llvm-strip")),
                         "requires nonroot Linux with LLVM")
    def test_real_three_machine_capture_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            private, work, ndk = (root / n for n in ("private", "work", "sdk"))
            for path in (private, work, ndk):
                path.mkdir(mode=0o700)
            (ndk / A.BIN).mkdir(parents=True)
            (ndk / "source.properties").write_text("Pkg.Revision = 30.0.16248370\n")
            for name in A.E.TOOLS | {"llvm-ar", "llvm-ranlib", "clang++"}:
                shutil.copy2(shutil.which(name) or shutil.which("llvm-mc"), ndk / A.BIN / name)
            sha = C.digest(ndk / A.BIN / "ld.lld")["sha256"]
            subject = dict(toolSha256=sha, freshSourceBindingSha256="a"*64,
                           runId=1, recipeRevision="b"*40, candidateVersion="0.2.1")
            with patch.object(O, "GPL_LINKER_SHA", sha), patch.object(A, "REVIEWED", {(1,"b"*40,"0.2.1")}):
                copy, cfg, pin = A.overlay(ndk, private, work, subject)
                self.assertEqual(C.digest(ndk / A.BIN / "ld.lld")["sha256"], sha)
                self.assertNotEqual(C.digest(copy / A.BIN / "ld.lld")["sha256"], sha)
                real = copy / A.BIN.parent / "original/ld.lld"
                main = work / "mpv-android/app/src/main"
                main.mkdir(parents=True)
                (main / "jniLibs").symlink_to("libs/")
                for name in ("NOTICE", "package.xml"):
                    (copy / name).write_text("fixture")
                deps = work / "mpv-android/buildscripts/deps"
                for arch in A.G.ARCHES:
                    ff = deps / "ffmpeg" / ("_build_" + arch)
                    mpv = deps / "mpv" / ("_build_" + arch)
                    ff.mkdir(parents=True)
                    (mpv / "common").mkdir(parents=True)
                    (deps / "mpv/common").mkdir(exist_ok=True)
                    (ff / "config.h").write_text("#define CONFIG_GPL 1\n#define CONFIG_GPLV3 1\n"
                                                 "#define CONFIG_VERSION3 1\n#define CONFIG_NONFREE 0\n")
                    (mpv / "config.h").write_text("#define HAVE_GPL 1\n")
                    for path in (ff / "config_components.h", mpv / "common/version.h",
                                 deps / "mpv/common/version.h.in", deps / "mpv/common/meson.build",
                                 mpv / "compile_commands.json"):
                        path.write_text("fixture")
                for before, (abi, role) in C.exact_roles(work).items():
                    before.parent.mkdir(parents=True, exist_ok=True)
                    with contextlib.chdir(before.parent):
                        subprocess.run(["llvm-mc", "-triple", A.TRIPLES[abi], "-filetype=obj", "-o", "foo.o"],
                                       input=b".text\n.globl foo\nfoo:\n.byte 0\n", check=True)
                        subprocess.run(["llvm-ar", "rcs", "libtest.a", "foo.o"], check=True)
                        Path("args.rsp").write_text("-shared -u foo libtest.a -o " + before.name)
                        self.assertEqual(A.launch(private, pin, ["@args.rsp"]), 0)
                        with before.open("rb") as f:
                            A.E.binary_shape(f, f"lib/{abi}/lib{role}.so")
                        slot = private / "ledger/captures" / f"{abi}-{role}"
                        installed = main / "libs" / abi / f"lib{role}.so"
                        installed.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(before, installed)
                        self.assertEqual(A.launch(private, pin, ["--strip-unneeded", str(installed)], "strip"), 0)
                        if role == "player":
                            sdk = copy / A.BIN.parent / "sysroot/usr/lib" / A.TRIPLES[abi] / "libc++_shared.so"
                            sdk.parent.mkdir(parents=True)
                            shutil.copyfile(before, sdk)
                            shutil.copyfile(sdk, installed.parent / sdk.name)
                        self.assertIn(b"foo.o", (slot / "why.txt").read_bytes())
                package = private / "package/android-runtime.zip"
                package.parent.mkdir(mode=0o700)
                with A.zipfile.ZipFile(package, "x", A.zipfile.ZIP_DEFLATED) as z:
                    for name in sorted(A.G.NATIVES):
                        z.write(main / "libs" / name[4:], name)
                zip_pin = C.digest(package)
                receipt = A.finish(private, pin, zip_pin)
                observed, raw = O.bounded_json(private / "observations.json")
                self.assertEqual(T.sha(raw), receipt["sha256"])
                self.assertEqual(set(observed["sdk"]["prebuilts"]), A.E.SDK)
                self.assertEqual(set(observed["links"]), A.E.LINKS)
                self.assertTrue(all("stripReceiptSha256" in x["install"] for x in observed["links"].values()))
                for row in observed["links"].values():
                    self.assertEqual(row["selected"][0]["member"]["name"], "foo.o")
                    self.assertGreater(row["selected"][0]["member"]["bytes"], 0)
                self.assertFalse(any(observed[k] for k in T.AUTH_FALSE))
                with self.assertRaisesRegex(ValueError, "STRIP_CHAIN"):
                    A.compare_install(private, cfg, f"lib/{abi}/lib{role}.so", C.digest(before), {})
                self.assertEqual(observed["runtimeZip"], zip_pin)
                strip = private / "strips" / f"{abi}-lib{role}.so/strip.json"
                strip.write_bytes(strip.read_bytes().replace(b"--strip-unneeded", b"--strip-xxxxxxxx"))
                with self.assertRaisesRegex(ValueError, "evidence hash"):
                    A.compare_install(private, cfg, f"lib/{abi}/lib{role}.so", C.digest(before), C.digest(installed))
                census = O.summarize(private / "ledger", pin, cfg, A.time.monotonic_ns())
                self.assertEqual(census["selectedCaptureSlots"], 27)
                self.assertFalse(census["releaseAuthorized"])
                run = A.execute
                def replace_input(command, pin, cwd, *args):
                    rc = run(command, pin, cwd, *args)
                    path = next(cwd.rglob("libtest.a"))
                    replacement = cwd / "replacement"
                    shutil.copyfile(path, replacement)
                    replacement.replace(path)
                    return rc
                with patch.object(A, "execute", replace_input), self.assertRaisesRegex(ValueError, "REPLAY_INPUT_CHANGED"):
                    A.replay_one(slot, before, real, sha, private)
                raw_rsp = slot / "input-rsp-0.bin"
                original = raw_rsp.read_bytes()
                raw_rsp.write_bytes(b"x" * len(original))
                with self.assertRaisesRegex(ValueError, "evidence hash"):
                    A.replay_one(slot, before, real, sha, private)
                raw_rsp.write_bytes(original)
                (slot / "link.map").write_text("changed")
                with self.assertRaisesRegex(ValueError, "MATERIAL_CHANGED"):
                    A.replay_one(slot, before, real, sha, private)
                with self.assertRaisesRegex(ValueError, "SLOT_CHANGED"):
                    O.summarize(private / "ledger", pin, cfg, A.time.monotonic_ns())


@unittest.skipUnless(sys.platform == "linux" and os.getuid(), "requires nonroot Linux")
class SupervisionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        for name in ("ledger", "strips", "generated", "strip-pins", "home", "tmp"):
            (self.root / name).mkdir(mode=0o700)
        O.initial_state(self.root / "ledger", "a"*64, A.time.monotonic_ns())
        self.env = T.trusted_env(self.root / "home", self.root / "tmp")

    def native(self, code):
        with (self.root / "test.log").open("xb") as log:
            return A.native_command([sys.executable, "-IB", "-c", code], self.root, self.env, log, self.root)

    def test_native_observed(self):
        r = self.native("import subprocess; subprocess.run(['/bin/sleep','0.35'], check=True)")
        self.assertGreaterEqual(r["peakProcesses"], 2)
        self.assertGreater(r["peakEvidenceBytes"], 0)
        self.assertTrue(r["ownedCleanupVerified"])
        log = self.root / "test.processes.jsonl"
        self.assertEqual(r["processHistorySha256"], C.digest(log)["sha256"])
        self.assertGreaterEqual(len({T.json.loads(line)["pid"] for line in log.read_bytes().splitlines()}), 2)

    def orphan(self, new_session):
        with self.assertRaisesRegex((ValueError, T.Refused), "ORPHAN|SURVIVOR|NATIVE"):
            self.native("import subprocess,time,pathlib; p=subprocess.Popen(['/bin/sleep','30'],"
                        f"start_new_session={new_session}); pathlib.Path('pid').write_text(str(p.pid));"
                        "time.sleep(.3)")
        pid = int((self.root / "pid").read_text())
        self.assertFalse(Path(f"/proc/{pid}").exists())

    def test_root_exit_same_group_cleanup(self):
        self.orphan(False)

    def test_root_exit_detached_session_cleanup(self):
        self.orphan(True)

    def test_sampled_byte_budget(self):
        with patch.object(T, "MAX_TREE_BYTES", 4096), self.assertRaisesRegex(ValueError, "PRIVATE_BUDGET"):
            self.native("import time;open('large.log','wb').write(b'a'*8192);time.sleep(10)")

    def test_file_cap_applied_during_exec(self):
        tool = Path(sys.executable).resolve()
        rc = A.execute([str(tool), "-IB", "-c", "import os;f=open('overflow','wb');os.write(f.fileno(),b'x'*8192);os.write(f.fileno(),b'y')"],
                       C.digest(tool)["sha256"], self.root, self.root, self.root, cap=4096)
        self.assertNotEqual(rc, 0)
        self.assertEqual((self.root / "overflow").stat().st_size, 4096)

    def test_zip_identity_and_member_tamper(self):
        path = self.root / "runtime.zip"
        with A.zipfile.ZipFile(path, "x") as z:
            for name in A.G.NATIVES:
                z.writestr(name, b"fixture")
        expected = dict.fromkeys(A.G.NATIVES, {"bytes": 7, "sha256": T.sha(b"fixture")})
        pin = C.digest(path)
        self.assertEqual(A.check_zip(path, pin, expected), pin)
        expected[next(iter(A.E.LINKS))] = {"bytes": 7, "sha256": "0"*64}
        with self.assertRaisesRegex(ValueError, "ZIP_BYTES"):
            A.check_zip(path, pin, expected)
        with path.open("ab") as f:
            f.write(b"changed")
        with self.assertRaisesRegex(ValueError, "evidence size"):
            A.check_zip(path, pin, expected)
