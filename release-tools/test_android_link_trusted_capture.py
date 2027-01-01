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
                receipt = A.finish(private, pin)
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
                census = O.summarize(private / "ledger", pin, cfg, A.time.monotonic_ns())
                self.assertEqual(census["selectedCaptureSlots"], 27)
                self.assertFalse(census["releaseAuthorized"])
                (slot / "link.map").write_text("changed")
                with self.assertRaisesRegex(ValueError, "MATERIAL_CHANGED"):
                    A.replay_one(slot, before, real, sha, private)
                with self.assertRaisesRegex(ValueError, "SLOT_CHANGED"):
                    O.summarize(private / "ledger", pin, cfg, A.time.monotonic_ns())
