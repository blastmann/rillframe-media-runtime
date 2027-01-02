"""Real LLVM fixture. No downloaded runtime, NDK, runner token or CI required."""
from pathlib import Path
import contextlib
import io
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import android_link_trusted_capture as A

import android_link_trusted_normalize as N

C, O, T = A.C, A.O, A.T
FOO = b".text\n.globl foo\nfoo:\n.byte 0\n"
BAR = b".globl avsubtitle_free\navsubtitle_free:\n.text\n.globl bar\nbar:\n.byte 1\n"


@unittest.skipUnless(sys.platform == "linux" and os.uname().machine == "x86_64",
                     "hosted Linux x86_64 toolchain")
class BuildMachineTests(unittest.TestCase):
    def test_host_gcc_avoids_ndk_alias_and_shadow_bfd(self):
        cfg = dict(buildMachine=A.build_machine_tools())
        env = A.build_machine_env(cfg)
        self.assertEqual(set(env), {"CC_FOR_BUILD", "CXX_FOR_BUILD", "host_cc", "host_ld"})
        self.assertEqual(env["host_cc"], env["CC_FOR_BUILD"])
        self.assertEqual(env["host_ld"], env["CC_FOR_BUILD"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            launcher = root / "ld.lld"
            launcher.write_text('#!/bin/sh\nprintf "%s" "$1" > "$HOME/intercept"\nexit 125\n')
            launcher.chmod(0o700)
            for name in ("ld", "ld.bfd"):
                (root/name).symlink_to("ld.lld")
            child = dict(PATH=f"{root}:/usr/bin:/bin", HOME=tmp, LC_ALL="C")
            def check(argv):
                return subprocess.run([*argv,"-Wl,--version"], cwd=tmp, env=child,
                                      capture_output=True, timeout=15)
            before = check(["/usr/bin/gcc"])
            self.assertNotEqual(before.returncode,0)
            marker = root / "intercept"
            self.assertEqual(marker.read_text(), "-plugin")
            marker.unlink()
            for key in ("CC_FOR_BUILD", "CXX_FOR_BUILD", "host_cc", "host_ld"):
                argv = shlex.split(env[key])
                resolved = subprocess.check_output([*argv,"-print-prog-name=ld.bfd"],env=child)
                self.assertEqual(resolved.strip(), b"/usr/bin/ld.bfd")
                after = check(argv)
                self.assertEqual(after.returncode,0)
                self.assertIn(b"GNU ld",after.stdout)
                self.assertFalse(marker.exists())

    def test_ffmpeg_host_link_avoids_ndk_alias(self):
        # The pinned FFmpeg configure consumes lower-case host_cc/host_ld;
        # the exact configure-function replay is separate offline evidence.
        env = A.build_machine_env(dict(buildMachine=A.build_machine_tools()))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake = root / "ld"
            fake.write_text('#!/bin/sh\nprintf "%s" "$1" > "$HOME/intercept"\nexit 125\n')
            fake.chmod(0o700)
            (root / "ld.bfd").symlink_to("ld")
            (root / "probe.c").write_text("int main(void) { return 0; }\n")
            child = dict(PATH=f"{root}:/usr/bin:/bin", HOME=tmp, LC_ALL="C")
            subprocess.run(["/usr/bin/gcc", "-c", "probe.c", "-o", "probe.o"], cwd=root,
                           env=child, check=True, timeout=15)
            before = subprocess.run(["/usr/bin/gcc", "probe.o", "-o", "probe"], cwd=root,
                                    env=child, capture_output=True, timeout=15)
            self.assertNotEqual(before.returncode, 0)
            marker = root / "intercept"
            self.assertEqual(marker.read_text(), "-plugin")
            marker.unlink()
            subprocess.run([*shlex.split(env["host_cc"]), "-c", "probe.c", "-o", "probe.o"],
                           cwd=root, env=child, check=True, timeout=15)
            subprocess.run([*shlex.split(env["host_ld"]), "probe.o", "-o", "probe"],
                           cwd=root, env=child, check=True, timeout=15)
            self.assertFalse(marker.exists())
            self.assertEqual((root / "probe").read_bytes()[:4], b"\x7fELF")

    def test_tool_or_command_drift_is_fatal(self):
        for name in ("gcc", "g++", "ld.bfd", "CC_FOR_BUILD", "CXX_FOR_BUILD", "host_cc", "host_ld"):
            pins = A.build_machine_tools()
            if name in pins["commands"]:
                pins["commands"][name] = "cc"
            else:
                pins["binaries"][name]["sha256"] = "a"*64
            with self.assertRaisesRegex(ValueError,"TOOLCHAIN_MISMATCH"):
                A.build_machine_env(dict(buildMachine=pins))


class CaptureTests(unittest.TestCase):
    def test_default_closed_and_no_direct_capture(self):
        root = Path(A.__file__).resolve().parents[1]
        self.assertEqual(125, subprocess.call([sys.executable, "-IB", A.__file__]))
        workflow = (root / ".github/workflows/android.yml").read_text()
        self.assertIn('TRUSTED_REQUEST_REFUSED"; exit 125', workflow)
        self.assertIn('Actual linked-evidence build is not admitted"; exit 125', workflow)
        self.assertNotIn("android_link_trusted_capture", workflow)

    def normalize_fixture(self, private, obs, pin):
        # Unit-test reviewer only. Never derive real intake authority from a receipt.
        E = A.E
        source = obs["subject"]
        binaries = {name: row["binary"] for name, row in obs["sdk"]["prebuilts"].items()}
        installed = {name: row["shipped"] for name, row in obs["links"].items()}
        sdk = E.canonical(dict(component="libcxx", metadata=obs["sdk"]["metadata"], revision="3"*40,
                               files={"bar.s": dict(kind="file", sha256=T.sha(BAR))}, binaries=binaries))
        notice = b"fixture sdk component notice"
        subject = dict(profile="gpl", recipeHead=source["recipeRevision"], recipeTree=source["recipeTree"],
                       candidateArtifactSha256="c"*64, sourceReceiptSha256=source["freshSourceEvidenceSha256"],
                       noticeReceiptSha256=source["noticeInventorySha256"], sourceGroups=source["sourceGroups"],
                       toolchainReceiptSha256=obs["toolchainReceiptSha256"], ndkVersion="30.0.16248370",
                       mesonVersion="1.12.1", androidApi=23, tools={k: obs["tools"][k] for k in E.TOOLS},
                       sdkComponents={"libcxx": dict(provenanceSha256=T.sha(sdk), noticeSha256=T.sha(notice))},
                       runtimeLibraries={**installed, **binaries}, sdkPrebuilt=binaries)
        review = dict(subjectSha256=T.sha(E.canonical(subject)), observationSha256=pin["sha256"],
                      runtimeZipSha256=obs["runtimeZip"]["sha256"], links={})
        for name, row in obs["links"].items():
            entries = review["links"][name] = {}
            arch = next(k for k, v in C.ARCH.items() if v == name.split("/")[1])
            for selected in row["selected"]:
                key = selected["input"]
                meta = row["inputs"][key]
                if "member" in selected:
                    member = selected["member"]
                    binary = {k: member[k] for k in ("bytes", "sha256")}
                    kind, group, source_name, data = "source", "ffmpeg", "foo.s", FOO
                    index = str(member["offset"])
                    identity = subject["sourceGroups"][group]
                    notice_sha = identity["noticeEvidenceSha256"]
                    header = obs["generated"][arch]["config_components.h"]
                    generated = {"config_components.h": {k: header[k] for k in ("bytes", "sha256")}}
                else:
                    binary = meta
                    kind, group, source_name, data = "sdk", "libcxx", "bar.s", BAR
                    index = "direct"
                    identity = subject["sdkComponents"][group]
                    notice_sha = identity["noticeSha256"]
                    generated = {}
                unit = dict(binary=binary, sourcePath=source_name, sourceSha256=T.sha(data),
                            noticeSha256=notice_sha, generated=generated)
                origin = dict(kind=kind, id=group, evidenceSha256=T.sha(E.canonical(identity)))
                entries[key] = dict(input=meta, origin=origin, units={index: unit})
            for key, kind in row["kinds"].items():
                if kind == "linker-script":
                    role = name.split("/")[-1][3:-3]
                    identity = subject["sourceGroups"]["ffmpeg"]
                    origin = dict(kind="source", id="ffmpeg", evidenceSha256=T.sha(E.canonical(identity)))
                    meta = row["inputs"][key]
                    unit = dict(binary=meta, sourcePath=f"lib{role}/lib{role}.v",
                                sourceSha256=T.sha(A.R.version_bytes(role)[0]),
                                noticeSha256=identity["noticeEvidenceSha256"], generated={})
                    entries[key] = dict(input=meta, origin=origin, units={"generated": unit})
        raw = E.canonical(review)
        kwargs = dict(observation_pin=pin, expected_subject=subject, review_raw=raw,
                      review_pin=T.sha(raw), sdk_sources={"libcxx": (sdk, notice)})
        with self.assertRaisesRegex(ValueError, "SDK_PROVENANCE"):
            N.normalize(private, private / "bad-sdk", **{**kwargs, "sdk_sources": {"libcxx": (sdk, b"changed")}})
        with self.assertRaisesRegex(ValueError, "REVIEW_PIN"):
            N.normalize(private, private / "bad-pin", **{**kwargs, "review_pin": "0"*64})
        with patch.dict(subject, candidateArtifactSha256=review["runtimeZipSha256"]), self.assertRaisesRegex(
                ValueError, "REVIEW_ZIP"):
            bad = E.canonical(dict(review, subjectSha256=T.sha(E.canonical(subject))))
            N.normalize(private, private / "bad-outer", **{**kwargs, "review_raw": bad, "review_pin": T.sha(bad)})
        receipt, result = N.normalize(private, private / "normalized", **kwargs)
        self.assertEqual(result["receiptSha256"], T.sha(receipt))
        self.assertEqual((result["linkedRoles"], result["sdkPrebuiltRoles"]), (27, 3))
        self.assertFalse(any(result[k] for k in E.NEGATIVE))
        extra = next((private / "relays").iterdir()) / "extra.bin"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "REPLAY_CHANGED"):
            N.normalize(private, private / "extra-replay", **kwargs)
        extra.unlink()
        first = next(iter(review["links"].values()))
        item = next(v for v in first.values() if v["origin"]["kind"] == "source" and "generated" not in v["units"])
        unit = next(iter(item["units"].values()))
        for field, reason in (("sourceSha256", "UNIT_SOURCE"), ("noticeSha256", "UNIT_NOTICE")):
            with patch.dict(unit, {field: "0"*64}), self.assertRaisesRegex(ValueError, reason):
                bad = E.canonical(review)
                N.normalize(private, private / ("bad-" + field), **{**kwargs, "review_raw": bad,
                                                                    "review_pin": T.sha(bad)})
        with patch.dict(unit["generated"]["config_components.h"], {"sha256": "0"*64}), self.assertRaisesRegex(
                ValueError, "UNIT_GENERATED"):
            bad = E.canonical(review)
            N.normalize(private, private / "bad-generated", **{**kwargs, "review_raw": bad, "review_pin": T.sha(bad)})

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
            groups = {}
            for group in A.E.GROUPS:
                path = private / ("inventory-" + group + ".json")
                files = {"foo.s": dict(kind="file", sha256=T.sha(FOO))}
                if group == "ffmpeg":
                    for role in C.FF:
                        files[f"lib{role}/lib{role}.v"] = dict(kind="file", sha256=T.sha(A.R.version_bytes(role)[0]))
                C.write_json(path, files)
                groups[group] = dict(archiveSha256=T.sha(group.encode()), inventorySha256=C.digest(path)["sha256"],
                                     noticeEvidenceSha256=T.sha(("notice-" + group).encode()))
            subject = dict(reviewRulesSha256=A.review_rules(), recipeTree="e"*40, freshSourceEvidenceSha256="f"*64, noticeInventorySha256="2"*64,
                           sourceGroups=groups, toolSha256=sha, freshSourceBindingSha256="a"*64,
                           runId=1, recipeRevision="b"*40, candidateVersion="0.2.1")
            T.write_json(private / "admission.json", A.D.receipt(subject))
            T.write_json(private / "capability.json", {"fixture": True})
            T.write_json(private / "fresh-source-binding.json", {"fixture": True})
            subject.update(admissionSha256=C.digest(private / "admission.json")["sha256"],
                           capabilitySha256=C.digest(private / "capability.json")["sha256"],
                           freshSourceBindingSha256=C.digest(private / "fresh-source-binding.json")["sha256"])
            T.write_json(private / "subject.json", subject)
            with patch.object(O, "GPL_LINKER_SHA", sha):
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
                probe = deps / "dav1d"
                probe.mkdir(parents=True)
                output = io.TextIOWrapper(io.BytesIO())
                with contextlib.chdir(probe), contextlib.redirect_stdout(output):
                    rc = A.launch(private, pin, ["-m", "aarch64linux", "-pie", "-o", "a.out",
                                                 "--version", "-O1", "--icf=safe", "-z", "max-page-size=16384"])
                self.assertEqual(rc, 0)
                self.assertRegex(output.buffer.getvalue(), rb"^LLD [0-9.]+ \(compatible with GNU linkers\)\n$")
                state = O.load_state(private / "ledger", pin)
                self.assertEqual((state["calls"], state["completedRoles"]), (1, []))
                self.assertFalse((probe / "a.out").exists())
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
                                       input=FOO, check=True)
                        subprocess.run(["llvm-mc", "-triple", A.TRIPLES[abi], "-filetype=obj", "-o", "bar.o"],
                                       input=BAR, check=True)
                        subprocess.run(["llvm-ar", "rcs", "libtest.a", "foo.o"], check=True)
                        Path("args.rsp").write_text("-shared -u foo libtest.a bar.o -o " + before.name)
                        if role in C.FF:
                            lib = "lib" + role
                            template, script = A.R.version_bytes(role)
                            src = before.parents[2] / lib
                            src.mkdir(exist_ok=True)
                            (src / (lib + ".v")).write_bytes(template)
                            Path(lib + ".ver").write_bytes(script)
                            Path("args.rsp").write_text(f"-shared -soname {lib}.so --version-script {lib}/{lib}.ver -u foo "
                                                        f"{lib}/libtest.a {lib}/bar.o -o {lib}/{before.name}")
                            with contextlib.chdir(before.parents[1]):
                                self.assertEqual(A.launch(private, pin, [f"@{lib}/args.rsp"]), 0)
                        else:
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
                reports = {}
                for stage in A.K.STAGES:
                    with (private / (stage + ".log")).open("xb") as log:
                        report = A.native_command(["/bin/sleep", "0.2"], work,
                                                  T.trusted_env(private / "home", private / "tmp"), log, private)
                    A.K.record_stage(private, reports, stage, report)
                slots = A.K.checkpoint(private, pin, {})
                receipt = A.finish(private, pin, zip_pin, reports, slots)
                observed, raw = O.bounded_json(private / "observations.json")
                self.assertEqual(T.sha(raw), receipt["sha256"])
                self.assertEqual(set(observed["sdk"]["prebuilts"]), A.E.SDK)
                self.assertEqual(set(observed["links"]), A.E.LINKS)
                self.assertEqual(sum(list(r["kinds"].values()).count("linker-script")
                                     for r in observed["links"].values()), 21)
                self.assertTrue(all("stripReceiptSha256" in x["install"] for x in observed["links"].values()))
                for row in observed["links"].values():
                    member = next(x["member"] for x in row["selected"] if "member" in x)
                    self.assertEqual(member["name"], "foo.o")
                    self.assertGreater(member["bytes"], 0)
                self.assertFalse(any(observed[k] for k in T.AUTH_FALSE))
                with self.assertRaisesRegex(ValueError, "STRIP_CHAIN"):
                    A.compare_install(private, cfg, f"lib/{abi}/lib{role}.so", C.digest(before), {})
                self.assertEqual(observed["runtimeZip"], zip_pin)
                saved = T.json.loads((private / "owner-census.json").read_bytes())
                self.assertEqual(saved["beforeSha256"], saved["afterSha256"])
                self.assertEqual(saved["rawSlots"], slots)
                for row in observed["links"].values():
                    self.assertGreaterEqual(row["budget"]["samples"], 5)
                    self.assertEqual(row["budget"]["peakProcesses"], 1)
                # Run only the native verification core in a fresh interpreter.
                # The production source and admission gates cannot accept this fixture.
                verify = """import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import android_link_trusted_verify as V
private = Path(sys.argv[2])
obs = V.E.strict_json(V.read(private / 'observations.json', 32 * V.E.MIB, sys.argv[3]))
fields = {}
code = V.finish(private, obs, {"sha256": sys.argv[3]}, "", lambda stage: None, fields)
V.A.Result.emit("COMPLETE", code, **fields)
"""
                result = subprocess.check_output([sys.executable, "-IB", "-c", verify,
                        str(Path(A.__file__).parent), str(private), receipt["sha256"]],
                        env=T.trusted_env(private / "home", private / "tmp"), preexec_fn=T.child_limits,
                        timeout=150, text=True)
                import android_link_trusted_job as J
                phase, code, fields = J.response(result.encode(), 0, "", receipt["sha256"])
                self.assertEqual((phase, code), ("COMPLETE", A.Result.OBSERVED))
                self.assertEqual(fields["runtimeZipSha256"], zip_pin["sha256"])
                self.assertNotIn("normalizedSha256", fields)
                self.assertNotIn(str(private), result)
                import android_link_trusted_verify as V
                def recompute():
                    return V.inventory(private, observed, receipt, fields["nativeSha256"])
                self.assertEqual(recompute(), fields)
                with patch.dict(member, offset=member["offset"] + 1):
                    self.assertNotEqual(recompute()["archiveOccurrencesSha256"], fields["archiveOccurrencesSha256"])
                with patch.dict(member, sha256="0"*64):
                    self.assertNotEqual(recompute()["selectedOutputsSha256"], fields["selectedOutputsSha256"])
                with patch.dict(observed["subject"], reviewRulesSha256="0"*64), self.assertRaisesRegex(
                        ValueError, "REVIEW_PIN"):
                    recompute()
                self.normalize_fixture(private, observed, receipt)
                extra = slot / "extra.bin"
                extra.touch()
                with self.assertRaisesRegex(ValueError, "CAPTURE_CHANGED"):
                    A.K.checkpoint(private, pin, slots, sealed=True)
                extra.unlink()
                removed = slot / "trace.txt"
                original = removed.read_bytes()
                removed.unlink()
                with self.assertRaisesRegex(ValueError, "CAPTURE_CHANGED"):
                    A.K.checkpoint(private, pin, slots, sealed=True)
                removed.write_bytes(original)
                strip = private / "strips" / f"{abi}-lib{role}.so/strip.json"
                strip.write_bytes(strip.read_bytes().replace(b"--strip-unneeded", b"--strip-xxxxxxxx"))
                with self.assertRaisesRegex(ValueError, "evidence hash"):
                    A.compare_install(private, cfg, f"lib/{abi}/lib{role}.so", C.digest(before), C.digest(installed))
                (private / "strip-pins" / strip.parent.name).write_bytes(T.canonical_json(C.digest(strip)))
                with self.assertRaisesRegex(ValueError, "RAW_CHANGED"):
                    A.K.checkpoint(private, pin, slots, sealed=True)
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

    def test_native_failure_bounded_after_cleanup(self):
        T.write_json(self.root / "config.json", {"fixture": True})
        ledger = self.root / "ledger"
        state = O.load_state(ledger, "a"*64)
        state["configSha256"] = C.digest(self.root / "config.json")["sha256"]
        O.save_state(ledger, state)
        raw = (b"\x1b[1;34mPreparing mpv...\x1b[m\n\x1b[1;34mPreparing ffmpeg...\x1b[m\n"
               b"\x1b[1;34mPreparing mbedtls...\x1b[m\n\x1b[1;34mBuilding mbedtls...\x1b[m\n"
               b"\x1b[1;34mPreparing dav1d...\x1b[m\n\x1b[1;34mBuilding dav1d...\x1b[m\n"
               b"meson.build:1:0: ERROR: Unable to detect linker for compiler \x60/private/secret\x60\n"
               b"\x1b[1;34mBuilding secret...\x1b[m\n" + b"x"*4096 + b"\x1b[1;34mBuilding lua...\x1b[m\n")
        failure = {}
        code = f"import os,time;os.write(2,{raw!r});time.sleep(.2);raise SystemExit(1)"
        with (self.root / "test.log").open("xb") as log, self.assertRaisesRegex(ValueError, "NATIVE"):
            A.native_command([sys.executable, "-IB", "-c", code], self.root, self.env, log, self.root, failure)
        self.assertEqual(failure, dict(phase="Building", target="dav1d", markerOrdinal=6, phrase="MESON_LINKER",
                                      recordedRoles=0, calls=0, ledgerFailed=False, refusal="NONE",
                                      returnClass="NONZERO", primaryBeforeCleanup="NONZERO", observationPhase="CHILD_TERMINAL", peakProcesses=1, cleanupVerified=True))
        self.assertNotIn("secret", str(failure))

    def test_deadline_snapshot_not_live_state_generation(self):
        path=self.root/"ledger/owner-state.json"
        before=O.bounded_json(path)[0]
        reads=[]
        original=O.bounded_json
        def observed(p,*args,**kwargs):
            if p==path: reads.append(1)
            return original(p,*args,**kwargs)
        code=("import json,os,time;from pathlib import Path;"
              f"p=Path({str(path)!r});d=json.loads(p.read_bytes());"
              "time.sleep(.2);d['startNs']+=1;"
              "q=p.with_name('owner-state.next');q.write_text(json.dumps(d));os.replace(q,p);time.sleep(.2)")
        with patch.object(O,"bounded_json",observed),self.assertRaisesRegex(ValueError,"OWNER_STATE_REFUSED"):
            self.native(code)
        self.assertEqual(len(reads),2)
        self.assertEqual(O.bounded_json(path)[0]["startNs"],before["startNs"]+1)

    def test_missing_proc_limit_rows_live_refused_with_finite_phase(self):
        failure={}
        original=T.proc_read
        def empty(path,*args,**kwargs):
            if Path(path).name=="limits":return ""
            return original(path,*args,**kwargs)
        with patch.object(T,"proc_read",empty),(self.root/"test.log").open("xb") as log:
            with self.assertRaisesRegex(T.Refused,"PROC_LIMIT_ROWS") as caught:
                A.native_command(["/bin/sleep","5"],self.root,self.env,log,self.root,failure)
        self.assertEqual(A.Result.reason(caught.exception),"PROC_LIMIT_ROWS")
        self.assertEqual(failure["observationPhase"],"PROCESS_SAMPLE")
        self.assertEqual(failure["processSamplePhase"],"LIMITS")
        self.assertEqual(failure["primaryBeforeCleanup"],"PENDING_OR_NOT_STARTED")
        self.assertEqual(failure["returnClass"],"SIGNAL")
        self.assertEqual(failure["exitedEmptyLimitSamples"],0)
        self.assertTrue(failure["cleanupVerified"])

    def test_held_pidfd_only_empty_exited_limits(self):
        from android_link_trusted_scope import exited_pidfd,sampled_limits
        import select
        child=subprocess.Popen(["/bin/sleep","5"],start_new_session=True)
        fd=os.pidfd_open(child.pid)
        try:
            self.assertFalse(exited_pidfd(fd))
            self.assertRaisesRegex(T.Refused,"PROC_LIMIT_ROWS",sampled_limits,"",fd,allow_exited_empty=True)
            # An actual held proc file for the exact task. The real kernel
            # returns ESRCH after reap; inject only the empty-read boundary.
            with Path(f"/proc/{child.pid}/limits").open("rb") as limits:
                child.terminate()
                poll=select.poll();poll.register(fd,select.POLLIN)
                self.assertTrue(poll.poll(3000))
                child.wait(timeout=3)
                self.assertTrue(exited_pidfd(fd))
                try:self.assertEqual(limits.read(),b"")
                except (ProcessLookupError,FileNotFoundError):pass
                self.assertRaisesRegex(T.Refused,"PROC_LIMIT_ROWS",sampled_limits,"",fd)
                self.assertFalse(sampled_limits("",fd,allow_exited_empty=True))
            self.assertRaisesRegex(T.Refused,"PROC_LIMIT_ROWS",sampled_limits,"partial",fd,allow_exited_empty=True)
            valid="\n".join(f"{label} {T.LIMITS[key]} {T.LIMITS[key]} units"
                            for key,label in T.PROC_LIMIT_NAMES.items())
            self.assertTrue(sampled_limits(valid,fd))
            self.assertRaisesRegex(T.Refused,"PROC_LIMIT_ROWS",sampled_limits,
                                   valid+"\nMax cpu time 0 0",fd)
            self.assertRaisesRegex(T.Refused,"CHILD_LIMIT",sampled_limits,
                                   valid.replace("Max cpu time 180 180","Max cpu time 181 181"),fd)
        finally:
            if child.poll() is None:child.kill();child.wait(timeout=3)
            os.close(fd)
        for code in ("PROC_BOUND","PROC_STAT","PROC_PID","PROC_OWNER","PROC_LIMIT_ROWS"):
            self.assertEqual(A.Result.reason(T.Refused(code)),code)

    def test_proc_owner_finite_diagnostic_keeps_refusal(self):
        import android_link_trusted_scope as S
        from types import SimpleNamespace
        import select
        uid=1000; pid=123; prior={"pid":pid,"start":456}
        ordinary=SimpleNamespace(st_uid=uid,st_dev=7,st_ino=8)
        cases=(
            ("PINNED_FSTAT",0,"PRIOR_HELD","READABLE","UNOBSERVED"),
            ("PINNED_FSTAT",65534,"PRIOR_HELD","READABLE","UNOBSERVED"),
            ("VISIBLE_STAT",0,"PRIOR_HELD","NOT_READABLE","SAME"),
            ("VISIBLE_STAT",65534,"PRIOR_HELD","UNKNOWN","DIFFERENT"),
            ("VISIBLE_STAT",65534,"NEWLY_BOUND","UNOBSERVED","SAME"),
        )
        for site, observed, role, state, inode in cases:
            with self.subTest(site=site,role=role,state=state,inode=inode):
                mismatch=SimpleNamespace(st_uid=observed,st_dev=7,st_ino=9 if inode=="DIFFERENT" else 8)
                poll=SimpleNamespace(register=lambda *args:None,
                     poll=lambda *_: [(91,select.POLLIN)] if state=="READABLE" else
                            [] if state=="NOT_READABLE" else [(91,select.POLLERR)])
                with (patch.object(S.os,"open",return_value=90) as opened,
                      patch.object(S.os,"close"), patch.object(S.os,"fstat",return_value=mismatch if site=="PINNED_FSTAT" else ordinary),
                      patch.object(S.Path,"stat",return_value=mismatch), patch.object(S.os,"pidfd_open",return_value=91) as bind,
                      patch.object(S.select,"poll",return_value=poll) as polled):
                    with self.assertRaisesRegex(T.Refused,"^PROC_OWNER$") as ex:
                        S.native_proc_record(pid,uid,prior,91 if role=="PRIOR_HELD" else None,
                                             pidfd_role=role if role=="PRIOR_HELD" else "NONE")
                    self.assertEqual(T.owner_diagnostic(ex.exception.diagnostic),
                       dict(site=site,ownerClass="ROOT" if observed==0 else "OTHER",pidfdRole=role,
                            heldExit=state,sampledInode=inode))
                    self.assertEqual(A.Result.reason(ex.exception),"PROC_OWNER")
                    self.assertEqual(opened.call_count,1) # never read a wrong-owner stat file
                    self.assertEqual(bind.call_count,1 if role=="NEWLY_BOUND" else 0)
                    self.assertEqual(polled.call_count,1 if role=="PRIOR_HELD" else 0)
        for observed in (0,65534):
            with patch.object(T.Path,"stat",return_value=SimpleNamespace(st_uid=observed)):
                with self.assertRaisesRegex(T.Refused,"^PROC_OWNER$") as ex:
                    T.proc_record(pid,uid)
            self.assertEqual(T.owner_diagnostic(ex.exception.diagnostic),
                 dict(site="DIRECT_STAT",ownerClass=T.owner_class(observed),pidfdRole="NONE",
                      heldExit="UNOBSERVED",sampledInode="UNOBSERVED"))
        example=dict(site="DIRECT_STAT",ownerClass="OTHER",pidfdRole="NONE",
                     heldExit="UNOBSERVED",sampledInode="UNOBSERVED")
        for change in (dict(ownerClass=65534),dict(heldExit="READABLE"),dict(site="PRIVATE_SENTINEL"),
                       dict(sampledInode="SAME"),dict(pid=pid)):
            self.assertIsNone(T.owner_diagnostic(dict(example,**change)))

    def test_first_seen_owner_refusal_visible_diagnostic_only(self):
        import android_link_trusted_scope as S
        from types import SimpleNamespace
        uid, pid = 1000, 123
        prior = {"pid": pid, "ppid": 42, "start": 456}
        cases = (
            (FileNotFoundError(), "MISSING", "UNOBSERVED", "UNOBSERVED"),
            (ProcessLookupError(), "MISSING", "UNOBSERVED", "UNOBSERVED"),
            (PermissionError(), "UNKNOWN", "UNOBSERVED", "UNOBSERVED"),
            (OSError(), "UNKNOWN", "UNOBSERVED", "UNOBSERVED"),
            (SimpleNamespace(st_uid=uid, st_dev=7, st_ino=8), "PRESENT", "SAME", "EXPECTED"),
            (SimpleNamespace(st_uid=0, st_dev=7, st_ino=8), "PRESENT", "SAME", "ROOT"),
            (SimpleNamespace(st_uid=65534, st_dev=7, st_ino=9), "PRESENT", "DIFFERENT", "OTHER"),
            (SimpleNamespace(st_uid=uid, st_dev=7, st_ino=9), "PRESENT", "DIFFERENT", "EXPECTED"),
        )
        for pinned_uid in (0, 65534):
            pinned = SimpleNamespace(st_uid=pinned_uid, st_dev=7, st_ino=8)
            for visible, presence, inode, owner in cases:
                with self.subTest(pinned=T.owner_class(pinned_uid), presence=presence, inode=inode, owner=owner):
                    kwargs = {"side_effect": visible} if isinstance(visible, Exception) else {"return_value": visible}
                    with (patch.object(S.os, "open", return_value=90) as opened,
                          patch.object(S.os, "close") as closed, patch.object(S.os, "fstat", return_value=pinned),
                          patch.object(S.Path, "stat", **kwargs) as sampled,
                          patch.object(S.os, "pidfd_open") as bind,
                          patch.object(S.select, "poll") as poll,
                          patch.object(S.os, "fdopen") as read):
                        with self.assertRaisesRegex(T.Refused, "^PROC_OWNER$") as ex:
                            S.native_proc_record(pid, uid, prior, pidfd_role="NONE")
                    expected = dict(site="PINNED_FSTAT", ownerClass=T.owner_class(pinned_uid),
                                    pidfdRole="NONE", heldExit="UNOBSERVED", sampledInode="UNOBSERVED",
                                    firstSeenVisible=dict(presence=presence, inode=inode, owner=owner))
                    self.assertEqual(T.owner_diagnostic(ex.exception.diagnostic), expected)
                    self.assertEqual(A.Result.reason(ex.exception), "PROC_OWNER")
                    self.assertEqual(opened.call_count, 1); closed.assert_called_once_with(90)
                    sampled.assert_called_once_with()
                    bind.assert_not_called(); poll.assert_not_called(); read.assert_not_called()

    def test_first_seen_owner_diagnostic_envelope_strict_copy(self):
        visible = dict(presence="PRESENT", inode="SAME", owner="ROOT")
        base = dict(site="PINNED_FSTAT", ownerClass="ROOT", pidfdRole="NONE",
                    heldExit="UNOBSERVED", sampledInode="UNOBSERVED", firstSeenVisible=visible)
        copy = T.owner_diagnostic(base)
        self.assertEqual(copy, base)
        visible["owner"] = "OTHER"
        self.assertEqual(copy["firstSeenVisible"]["owner"], "ROOT")
        for change in (dict(site="DIRECT_STAT"), dict(site="VISIBLE_STAT", sampledInode="SAME"),
                       dict(pidfdRole="PRIOR_HELD", heldExit="READABLE"), dict(pidfdRole="NEWLY_BOUND"),
                       dict(firstSeenVisible={"presence":"MISSING","inode":"SAME","owner":"ROOT"}),
                       dict(firstSeenVisible={"presence":"PRESENT","inode":"UNOBSERVED","owner":"ROOT"}),
                       dict(firstSeenVisible={"presence":"PRESENT","inode":"SAME","owner":0}),
                       dict(firstSeenVisible={"presence":"UNKNOWN","inode":"UNOBSERVED","owner":"EXPECTED"}),
                       dict(firstSeenVisible={"presence":"MISSING","inode":"UNOBSERVED","owner":"UNOBSERVED","pid":123}),
                       dict(firstSeenVisible=None)):
            self.assertIsNone(T.owner_diagnostic(dict(base, **change)))
        for presence in ("MISSING", "UNKNOWN"):
            self.assertEqual(T.owner_diagnostic(dict(base, firstSeenVisible=dict(
                presence=presence, inode="UNOBSERVED", owner="UNOBSERVED")))["firstSeenVisible"]["presence"], presence)

    def test_direct_sample_owner_mismatch_still_refused(self):
        import android_link_trusted_scope as S
        from types import SimpleNamespace
        import select
        scope=S.Scope.__new__(S.Scope)
        scope.uid=1000;scope.root=10;scope.allow_exited_terminal_rows=True
        prior={"pid":11,"ppid":10,"start":456};scope.live={(11,456):(91,prior)}
        poll=SimpleNamespace(register=lambda *_:None,poll=lambda *_:[(91,select.POLLIN)])
        for category in ("ROOT","OTHER"):
            error=T.ProcOwnerRefused("DIRECT_STAT",category)
            with (patch.object(S,"census",return_value={10:{11:prior}}),
                  patch.object(T,"proc_record",side_effect=error),
                  patch.object(S.select,"poll",return_value=poll),
                  patch.object(S.os,"pidfd_open") as bind):
                with self.assertRaisesRegex(T.Refused,"^PROC_OWNER$") as ex:scope.sample()
            self.assertEqual(scope.sample_phase,"PROC_ROW")
            self.assertEqual(T.owner_diagnostic(ex.exception.diagnostic),
                 dict(site="DIRECT_STAT",ownerClass=category,pidfdRole="PRIOR_HELD",
                      heldExit="READABLE",sampledInode="UNOBSERVED"))
            bind.assert_not_called()
            self.assertEqual(scope.live,{(11,456):(91,prior)})

    def test_proc_owner_failure_projection_before_cleanup(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        failure={}
        error=T.ProcOwnerRefused("VISIBLE_STAT","OTHER","PRIOR_HELD","READABLE","SAME")
        @contextmanager
        def supervised(**_):
            scope=SimpleNamespace(child=None, observation_phase="PROCESS_SAMPLE", sample_phase="PROC_ROW",
                                  cleanup_verified=False, peak=3, exited_empty_limits=0, exited_terminal_rows=0)
            try:yield scope
            finally:
                scope.cleanup_verified=True
                scope.sample_phase="COMPLETE"
                error.diagnostic["ownerClass"]="PRIVATE_SENTINEL"
        with (patch.object(A,"supervised",supervised),patch.object(A,"native_markers",return_value={}),
              patch.object(A,"ledger_markers",return_value={}),patch.object(A,"refusal_marker",return_value={})):
            with self.assertRaisesRegex(T.Refused,"^PROC_OWNER$"):
                with A.native_scope(None,None,failure):raise error
        self.assertEqual(failure["processSamplePhase"],"PROC_ROW")
        self.assertTrue(failure["cleanupVerified"])
        self.assertEqual(failure["procOwnerDiagnostic"],
                         dict(site="VISIBLE_STAT",ownerClass="OTHER",pidfdRole="PRIOR_HELD",
                              heldExit="READABLE",sampledInode="SAME"))
        self.assertNotIn("PRIVATE_SENTINEL",str(failure))

    def test_held_pidfd_only_exact_detached_terminal_stat(self):
        from android_link_trusted_scope import exited_terminal_row, PROC_STAT_STATES
        import select
        child = subprocess.Popen(["/bin/sleep", "5"], start_new_session=True)
        fd = os.pidfd_open(child.pid)
        try:
            prior = T.proc_record(child.pid, os.getuid())
            raw = T.proc_read(Path(f"/proc/{child.pid}/stat"))
            left, _, tail = raw.rpartition(")")
            fields = tail.split()
            self.assertEqual(len(fields), 50)
            def shaped(state="X", ppid="0", group="-1", sid="-1", start=None):
                values = [state, ppid, group, sid] + fields[4:]
                if start is not None: values[19] = str(start)
                return left+") "+" ".join(values)+"\n"
            self.assertEqual(PROC_STAT_STATES,frozenset("RSDTtXZPI"))
            for state in sorted(PROC_STAT_STATES):
                self.assertFalse(exited_terminal_row(shaped(state), prior, fd))
                self.assertRaisesRegex(T.Refused,"PROC_STAT", T.parse_proc_stat, shaped(state))
            child.terminate(); child.wait(timeout=3)
            for state in sorted(PROC_STAT_STATES):
                candidate = shaped(state)
                self.assertTrue(exited_terminal_row(candidate, prior, fd))
                self.assertRaisesRegex(T.Refused,"PROC_STAT", T.parse_proc_stat,candidate)
            for candidate in ("", shaped("Q"), shaped("x"), shaped("RR"), shaped(ppid="1"), shaped(group="0"),
                              shaped(sid="1"), shaped(start=prior["start"]+1),
                              shaped()+" 1", shaped().rsplit(None,1)[0], shaped().replace(" -1", " secret",1),
                              shaped().replace(left,left.replace(str(child.pid),str(child.pid+1),1),1)):
                self.assertFalse(exited_terminal_row(candidate, prior, fd))
            self.assertFalse(exited_terminal_row(shaped(),dict(prior,start=prior["start"]+1),fd))
            self.assertFalse(exited_terminal_row(shaped(),dict(prior,pid=child.pid+1),fd))
            # A hangup/error/invalid or mismatched descriptor is not the
            # exact readable pidfd. State chars alone grant nothing.
            for poll_rows in ([],[(fd,select.POLLHUP)],[(fd,select.POLLIN|select.POLLERR)],
                              [(fd,select.POLLNVAL)],[(fd+1,select.POLLIN)],
                              [(fd,select.POLLIN),(fd+1,select.POLLIN)]):
                with patch.object(select,"poll") as poll:
                    poll.return_value.poll.return_value=poll_rows
                    self.assertFalse(exited_terminal_row(shaped("R"),prior,fd))
        finally:
            if child.poll() is None: child.kill(); child.wait(timeout=3)
            os.close(fd)

    def test_native_proc_record_pinned_terminal_boundary(self):
        import android_link_trusted_scope as S
        # Perform actual proc directory, pidfd and proc stat file binding.
        # Inject only the terminal stat bytes at the held-read boundary,
        # separately reproduced against the real kernel in a churn probe.
        for state, variant, allowed in (("X", "exact", True), ("Z", "exact", True),
                                      ("R", "exact", True), ("R", "wrong_start", False),
                                      ("X", "partial", False), ("R", "still_live", False),
                                      ("Q", "exact", False)):
            with self.subTest(state=state,variant=variant):
                child=subprocess.Popen(["/bin/sleep","5"],start_new_session=True)
                held=os.pidfd_open(child.pid)
                try:
                    prior=T.proc_record(child.pid,os.getuid())
                    self.assertEqual(S.native_proc_record(child.pid,os.getuid(),prior,held),prior)
                    self.assertEqual(S.native_proc_record(child.pid,os.getuid(),prior),prior)
                    raw=T.proc_read(Path(f"/proc/{child.pid}/stat"))
                    left,_,tail=raw.rpartition(")"); fields=tail.split()
                    fields[:4]=[state,"0","-1","-1"]
                    if variant=="wrong_start": fields[19]=str(prior["start"]+1)
                    if variant=="partial": fields=fields[:-1]
                    terminal=(left+") "+" ".join(fields)+"\n").encode("ascii")
                    real_fdopen=os.fdopen
                    class Stream:
                        def __init__(self, fd, mode): self.real=real_fdopen(fd,mode)
                        def __enter__(self): return self
                        def __exit__(self,*exc): self.real.close()
                        def read(self, cap):
                            self.assert_bound()
                            if variant!="still_live":child.terminate(); child.wait(timeout=3)
                            return terminal
                        def assert_bound(self):
                            self_path=os.readlink(f"/proc/self/fd/{self.real.fileno()}")
                            if self_path!=f"/proc/{child.pid}/stat":raise AssertionError(self_path)
                    with patch.object(os,"fdopen",Stream):
                        if allowed:self.assertIsNone(S.native_proc_record(child.pid,os.getuid(),prior,held))
                        else:self.assertRaisesRegex(T.Refused,"PROC_STAT",S.native_proc_record,
                                                    child.pid,os.getuid(),prior,held)
                finally:
                    if child.poll() is None:child.kill();child.wait(timeout=3)
                    os.close(held)

    def test_first_seen_pin_real_owned_natural_reap(self):
        import select
        import android_link_trusted_scope as S
        from types import SimpleNamespace
        # Parent and descendant are only our harmless children. The parent
        # explicitly waits the descendant naturally, remains alive and reports
        # the completion; no external process inspection or signal.
        code = (
            "import subprocess,sys;"
            "p=subprocess.Popen([sys.executable,'-c','import sys;sys.stdin.readline()'],stdin=subprocess.PIPE);"
            "print(p.pid,flush=True);sys.stdin.readline();p.stdin.write(b'go\\n');p.stdin.close();"
            "assert p.wait(timeout=5)==0;print('REAPED',flush=True);sys.stdin.readline()"
        )
        parent = subprocess.Popen([sys.executable,"-u","-c",code],start_new_session=True,
                                  stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        held = lease = None
        def read_line():
            self.assertTrue(select.select([parent.stdout],[],[],5)[0])
            return parent.stdout.readline().strip()
        try:
            uid=os.getuid();pid=int(read_line())
            held=os.pidfd_open(parent.pid)
            primary=T.proc_record(parent.pid,uid);row=T.proc_record(pid,uid)
            self.assertEqual((row["ppid"],row["pgrp"],row["sid"]),(parent.pid,)*3)
            key=(primary["pid"],primary["start"])
            lease=S.pin_first_seen_native(uid,row,key,held,key,held,S.time.monotonic()+2)
            self.assertIsNotNone(lease)
            self.assertEqual(lease.row,row)
            self.assertEqual(S.native_proc_record(pid,uid,row,lease.pidfd,pidfd_role="PRIOR_HELD",first_seen=lease),row)
            # ROOT-shaped metadata by itself never permits a live child skip.
            root=Path("/proc")/str(pid)
            fake=SimpleNamespace(st_uid=0,st_dev=lease.inode[0],st_ino=lease.inode[1])
            self.assertFalse(S.proven_first_seen_reap(root,fake,lease,uid))
            parent.stdin.write("release\n");parent.stdin.flush()
            self.assertEqual(read_line(),"REAPED")
            self.assertTrue(S.exited_pidfd(lease.pidfd))
            actual=os.fstat(lease.procfd)
            self.assertEqual((actual.st_dev,actual.st_ino),lease.inode)
            with self.assertRaises((FileNotFoundError,ProcessLookupError)):root.stat()
            # The local namespace may map reaped proc ownership to OTHER.
            # Only the hosted qualification independently observed ROOT.
            if actual.st_uid==0:
                self.assertTrue(S.proven_first_seen_reap(root,actual,lease,uid))
                self.assertIs(S.native_proc_record(pid,uid,row,lease.pidfd,pidfd_role="PRIOR_HELD",first_seen=lease,permit_pinned_reap=True),S.FIRST_SEEN_REAP)
            else:
                self.assertFalse(S.proven_first_seen_reap(root,actual,lease,uid))
            # Inject only the held-directory ROOT metadata to exercise the
            # hosted-proven mechanism under local UID namespace variation.
            real_fstat=os.fstat
            with patch.object(S.os,"fstat",side_effect=lambda fd:fake if fd==lease.procfd else real_fstat(fd)):
                self.assertIs(S.native_proc_record(pid,uid,row,lease.pidfd,pidfd_role="PRIOR_HELD",first_seen=lease,permit_pinned_reap=True),S.FIRST_SEEN_REAP)
                with self.assertRaisesRegex(T.Refused,"^PROC_OWNER$"):
                    S.native_proc_record(pid,uid,row,lease.pidfd,pidfd_role="PRIOR_HELD",first_seen=lease)
            # Any present/recycled lexical path, wrong inode, OTHER owner or
            # failed second fstat must not grant stale-row credit.
            for bad in (SimpleNamespace(st_uid=65534,st_dev=lease.inode[0],st_ino=lease.inode[1]),
                        SimpleNamespace(st_uid=0,st_dev=lease.inode[0],st_ino=lease.inode[1]+1)):
                self.assertFalse(S.proven_first_seen_reap(root,bad,lease,uid))
            present=SimpleNamespace(stat=lambda:SimpleNamespace(st_uid=uid,st_dev=1,st_ino=2))
            self.assertFalse(S.proven_first_seen_reap(present,fake,lease,uid))
            with patch.object(S.os,"fstat",side_effect=FileNotFoundError()):
                self.assertFalse(S.proven_first_seen_reap(root,fake,lease,uid))
            procfd,pidfd=lease.procfd,lease.pidfd
            lease.close();lease=None
            for fd in (procfd,pidfd):
                with self.assertRaises(OSError):os.fstat(fd)
            parent.stdin.write("finish\n");parent.stdin.flush()
            self.assertEqual(parent.wait(timeout=5),0)
        finally:
            if lease is not None:lease.close()
            if held is not None:os.close(held)
            if parent.stdin is not None:parent.stdin.close()
            if parent.poll() is None:
                try:parent.wait(timeout=5)
                except subprocess.TimeoutExpired:parent.kill();parent.wait(timeout=3)
            if parent.stdout is not None:parent.stdout.close()

    def test_first_seen_pin_refuses_unproven_and_closes(self):
        import android_link_trusted_scope as S
        from types import SimpleNamespace
        from unittest.mock import call
        uid=1000;row=dict(pid=12,ppid=11,pgrp=11,sid=11,start=101);key=(11,100)
        same=SimpleNamespace(st_uid=uid,st_dev=7,st_ino=8)
        root=SimpleNamespace(st_uid=0,st_dev=7,st_ino=8)
        reused=SimpleNamespace(st_uid=uid,st_dev=7,st_ino=9)
        for pinned,visible,rows,alive,want_bound,want_close in (
                (root,[same]*4,[row]*2,True,False,[call(90)]),
                (same,[reused],[row]*2,True,False,[call(90)]),
                (same,[same]*4,[dict(row,start=102)],True,False,[call(90)]),
                (same,[same,same,reused],[row]*2,True,True,[call(90),call(91)]),
                (same,[same]*4,[row,dict(row,start=102)],True,True,[call(90),call(91)]),
                (same,[same]*4,[row]*2,False,False,[])):
            with self.subTest(pinned=pinned.st_uid,visible=len(visible),alive=alive,want_bound=want_bound):
                with (patch.object(S.time,"monotonic",return_value=0),patch.object(S,"live_pidfd",return_value=alive),
                      patch.object(S.os,"open",return_value=90) as opened,patch.object(S.os,"fstat",return_value=pinned),
                      patch.object(S.Path,"stat",side_effect=visible),patch.object(S,"pinned_stat_row",side_effect=rows),
                      patch.object(S.os,"pidfd_open",return_value=91) as bound,patch.object(S.os,"close") as closed):
                    self.assertIsNone(S.pin_first_seen_native(uid,row,key,80,key,80,1))
                self.assertEqual(bound.called,want_bound);self.assertEqual(closed.call_args_list,want_close)
                if not alive:opened.assert_not_called()
        with (patch.object(S.os,"open",return_value=99),patch.object(S.os,"fdopen",side_effect=OSError()),
              patch.object(S.os,"close") as closed):
            with self.assertRaises(OSError):S.pinned_stat_row(90)
            closed.assert_called_once_with(99)
        lease=S.FirstSeenNative(uid,row,90,91,(7,8),key,80,key,80)
        with patch.object(S.os,"close",side_effect=[OSError(),None]) as closed:
            with self.assertRaises(OSError):lease.close()
        self.assertEqual(closed.call_args_list,[call(90),call(91)])
        self.assertIsNone(lease.procfd);self.assertIsNone(lease.pidfd)

    def test_first_seen_callback_owned_scope_and_cap(self):
        import android_link_trusted_scope as S
        from types import SimpleNamespace
        from contextlib import ExitStack
        from unittest.mock import Mock
        scope=S.Scope.__new__(S.Scope);scope.root=1;scope.uid=1000;scope.child=SimpleNamespace(pid=100)
        primary=dict(pid=100,ppid=1,pgrp=100,sid=100,start=10)
        parent=dict(pid=101,ppid=100,pgrp=100,sid=100,start=11)
        scope.live={(100,10):(90,primary),(101,11):(91,parent)}
        early={};leases=[]
        def fake_pin(*args):
            l=SimpleNamespace(close=Mock());leases.append(l);return l
        with (ExitStack() as stack,patch.object(S.time,"monotonic",return_value=0),
              patch.object(S,"pin_first_seen_native",side_effect=fake_pin) as pin):
            observe=scope.first_seen_callback(early,stack)
            for bad in (dict(pid=102,ppid=1,pgrp=100,sid=100,start=12),
                        dict(pid=102,ppid=999,pgrp=100,sid=100,start=12),
                        dict(pid=102,ppid=101,pgrp=999,sid=100,start=12),
                        dict(pid=102,ppid=101,pgrp=100,sid=999,start=12),parent):
                observe(bad)
            pin.assert_not_called()
            for i in range(S.MAX_FIRST_SEEN_PINS+3):
                observe(dict(pid=102+i,ppid=101,pgrp=100,sid=100,start=12+i))
            self.assertEqual(len(early),S.MAX_FIRST_SEEN_PINS)
            self.assertEqual(pin.call_count,S.MAX_FIRST_SEEN_PINS)
        for l in leases:l.close.assert_called_once_with()
        early={}
        with (ExitStack() as stack, patch.object(S.time,"monotonic",side_effect=[0,1]),patch.object(S,"pin_first_seen_native") as pin):
            observe=scope.first_seen_callback(early,stack)
            observe(dict(pid=102,ppid=101,pgrp=100,sid=100,start=12));pin.assert_not_called()
        scope.live[(100,99)]=(92,dict(primary,start=99))
        with ExitStack() as stack:self.assertIsNone(scope.first_seen_callback({},stack))

    def test_first_seen_scope_transfer_and_verified_reap(self):
        import android_link_trusted_scope as S
        from types import SimpleNamespace
        from unittest.mock import Mock
        for action in ("live","reap","refuse-child"):
            with self.subTest(action=action):
                scope=S.Scope.__new__(S.Scope)
                scope.root=10;scope.uid=1000;scope.child=SimpleNamespace(pid=11);scope.source_report=None
                scope.allow_exited_terminal_rows=True;scope.allow_exited_empty_limits=False
                scope.samples=scope.peak=scope.exited_terminal_rows=scope.exited_empty_limits=scope.exited_pinned_reaps=0
                scope.journal=None
                root=dict(pid=11,ppid=10,pgrp=11,sid=11,start=100)
                row=dict(pid=12,ppid=11,pgrp=11,sid=11,start=101)
                rootkey=(11,100);scope.live={rootkey:(90,root)}
                lease=S.FirstSeenNative(1000,row,91,92,(1,2),rootkey,90,rootkey,90)
                table={10:{11:root},11:{12:row}}
                if action=="refuse-child":table[12]={13:dict(pid=13,ppid=12,pgrp=11,sid=11,start=102)}
                def census(**kwargs):
                    if kwargs.get("observed_row") is not None:kwargs["observed_row"](row)
                    return table
                def native(*args,**kwargs):
                    self.assertIs(kwargs["first_seen"],lease)
                    self.assertEqual(kwargs["permit_pinned_reap"],action!="refuse-child")
                    if action=="refuse-child":raise T.ProcOwnerRefused("PINNED_FSTAT","ROOT","PRIOR_HELD","READABLE")
                    return row if action=="live" else S.FIRST_SEEN_REAP
                with (patch.object(S,"census",side_effect=census),patch.object(S,"pin_first_seen_native",return_value=lease),
                      patch.object(S,"live_pidfd",return_value=True),patch.object(T,"proc_record",return_value=root),
                      patch.object(S,"native_proc_record",side_effect=native),patch.object(S.os,"pidfd_open") as opened,
                      patch.object(S.os,"close") as closed,patch.object(T,"status_fields",return_value={"NoNewPrivs":"1","CapEff":"0"}),
                      patch.object(T,"proc_read",return_value=""),patch.object(S,"sampled_limits",return_value=True)):
                    if action=="refuse-child":
                        with self.assertRaisesRegex(T.Refused,"^PROC_OWNER$"):scope.sample()
                    else:self.assertEqual(scope.sample(),2 if action=="live" else 1)
                opened.assert_not_called()
                self.assertEqual(scope.exited_pinned_reaps,int(action=="reap"))
                self.assertEqual(scope.exited_terminal_rows,0)
                self.assertEqual(set(scope.live),{rootkey,(12,101)} if action=="live" else {rootkey})
                self.assertEqual([c.args[0] for c in closed.call_args_list],[91] if action=="live" else [91,92])

    def test_first_seen_primary_or_cleanup_unchanged(self):
        import android_link_trusted_scope as S
        from types import SimpleNamespace
        from unittest.mock import Mock
        scope=S.Scope.__new__(S.Scope);scope.child=SimpleNamespace(pid=11);scope.live={(11,100):(90,{})}
        scope._sample=Mock(return_value=7)
        scope.allow_exited_terminal_rows=False
        self.assertEqual(scope.sample(),7);scope._sample.assert_called_with(True)
        scope.allow_exited_terminal_rows=True
        self.assertEqual(scope.sample(check=False),7);scope._sample.assert_called_with(False)

    def test_sampling_failure_distinguishes_cleanup_signal(self):
        failure = {}
        real=A.sample_evidence
        def sample(private, *, live=False):
            if live: raise FileNotFoundError("private sample failure")
            return real(private, live=live)
        with patch.object(A,"sample_evidence",sample), (self.root/"test.log").open("xb") as log:
            with self.assertRaises(FileNotFoundError):
                A.native_command(["/bin/sleep","5"],self.root,self.env,log,self.root,failure)
        self.assertEqual(failure["observationPhase"],"LIVE_EVIDENCE_SAMPLE")
        self.assertEqual(failure["primaryBeforeCleanup"],"PENDING_OR_NOT_STARTED")
        self.assertEqual(failure["returnClass"],"SIGNAL")
        self.assertTrue(failure["cleanupVerified"])
        self.assertNotIn("private sample failure",str(failure))

    def test_native_success_no_projection_and_forced_refusal(self):
        failure = {}
        for n, reason in enumerate((None, "OWNER_OUTPUT_SCOPE", "/private/secret")):
            if reason:
                (self.root / "launcher-refusal.json").write_bytes(T.canonical_json({"reason": reason}))
            with (self.root / f"test{n}.log").open("xb") as log:
                def command():
                    return A.native_command(["/bin/sleep", ".2"], self.root, self.env, log, self.root, failure)
                if not reason:
                    command()
                    self.assertEqual(failure, {})
                    continue
                with self.assertRaisesRegex(ValueError, "OWNER_OUTPUT_SCOPE" if n == 1 else "NATIVE"):
                    command()
                self.assertEqual(failure["refusal"], reason if n == 1 else "UNKNOWN")
                self.assertEqual(failure["ledger"], "UNAVAILABLE")
                self.assertTrue(failure["cleanupVerified"])
                self.assertNotIn("secret", str(failure))

    def test_held_markers_and_replaced_log(self):
        path = self.root / "test.log"
        for line, phrase in ((b"Can't find toolchain inside NDK\n", "NDK_TOOLCHAIN"),
                             (b"pkg-config is missing!\n", "PKG_CONFIG"),
                             (b"C compiler test failed.\n", "CONFIGURE_CC"),
                             (b"\x1b[1;31mTarget mbedtls not found\x1b[m\n", "DEPENDENCY"),
                             (b"private: meson: command not found\n", "MESON_MISSING")):
            with path.open("wb") as log:
                log.write(line)
                log.flush()
                self.assertEqual(A.native_markers(log)["phrase"], phrase)
        with path.open("wb") as log:
            path.rename(self.root / "old")
            path.write_bytes(b"secret")
            with self.assertRaisesRegex(ValueError, "LOG_IDENTITY"):
                A.native_markers(log)

    def test_driver_version_no_arbitrary_streams(self):
        args = ["-pie", "-m", "aarch64linux", "-o", "a.out", "--version"]
        self.assertTrue(A.driver_version(args))
        for extra in ("--version", "-shared", "@args", "-r"):
            self.assertFalse(A.driver_version(args + [extra]))
        self.assertFalse(A.driver_version(["--version"]))
        path = self.root / "version"
        path.write_bytes(b"LLD 22.0.1 (/secret) (compatible with GNU linkers)\n")
        self.assertEqual(A.version_banner(path), b"LLD 22.0.1 (compatible with GNU linkers)\n")
        for data in (b"LLD 22.0.1 (compatible with GNU linkers)\nsecret", b"X"*513):
            path.write_bytes(data)
            with self.assertRaises((ValueError, T.Refused)):
                A.version_banner(path)

    def test_libass_help_only_fixed_capability_facts(self):
        path=self.root/"help"
        whole=b"  --no-whole-archive      Do not force load of all members in a static library (default)\n"
        elf=b"/private/tool/path: supported targets: elf\n"
        raw=b"raw private unrelated line\n"+whole+elf
        path.write_bytes(raw)
        self.assertEqual(A.libass_help(path),b"--no-whole-archive\nld.lld: supported targets: elf\n")
        for data in (whole,elf,raw+whole,raw.replace(b"targets: elf",b"targets: other"),b"X"*65537):
            path.write_bytes(data)
            with self.assertRaises((ValueError,T.Refused)):
                A.libass_help(path)

    def test_native_observed(self):
        import android_link_trusted_scope as S
        with patch.object(S,"native_proc_record",wraps=S.native_proc_record) as native_rows:
            r = self.native("import subprocess; subprocess.run(['/bin/sleep','0.35'], check=True)")
        self.assertGreater(native_rows.call_count,0)
        self.assertTrue(all(args[2]["ppid"]!=os.getpid() for args, _ in native_rows.call_args_list))
        self.assertIs(type(r["exitedTerminalStatSamples"]),int)
        self.assertGreaterEqual(r["exitedTerminalStatSamples"],0)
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

    def test_replay_budget_all_roots_and_scratch(self):
        scratch = self.root / "scratch/run"
        scratch.mkdir(mode=0o700, parents=True)
        (self.root / "ndk").mkdir()
        for base in ("home", "tmp", "ndk", "scratch/run"):
            with self.subTest(base=base), patch.object(T, "MAX_TREE_BYTES", 4096):
                p = self.root / base / "growth"
                p.write_bytes(bytes(5000))
                with self.assertRaisesRegex(ValueError, "REPLAY_BUDGET"):
                    A.R.Budget(self.root, scratch).sample()
                p.unlink()
        with patch.object(A.R, "REPLAY_ENTRIES", 1):
            (scratch / "x").touch()
            with self.assertRaisesRegex(ValueError, "REPLAY_BUDGET"):
                A.R.Budget(self.root, scratch).sample()

    def test_live_replay_overflow(self):
        scratch = self.root / "scratch/run"
        scratch.mkdir(mode=0o700, parents=True)
        tool = Path(sys.executable).resolve()
        command = [str(tool), "-IB", "-c", "import time;open('oversize','wb').write(bytes(8192));time.sleep(10)"]
        with patch.object(A.R, "REPLAY_BYTES", 4096), self.assertRaisesRegex(ValueError, "REPLAY_BUDGET"):
            A.execute(command, C.digest(tool)["sha256"], scratch, self.root, scratch,
                      seconds=3, budget=A.R.Budget(self.root, scratch))

    def test_history_and_extra_or_missing_log(self):
        report = self.native("import time;time.sleep(.2)")
        for suffix in (".processes.jsonl", ".log"):
            (self.root / ("test" + suffix)).rename(self.root / ("native-0" + suffix))
        reports = {}
        A.K.record_stage(self.root, reports, "native-0", report)
        extra = self.root / "other.log"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "PROCESS_CENSUS"):
            A.K.processes(self.root, reports)
        extra.unlink()
        path = self.root / "native-0.processes.jsonl"
        path.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "PROCESS_CHANGED"):
            A.K.processes(self.root, reports)
        reports["native-0"][".processes.jsonl"] = C.digest(path)
        with self.assertRaisesRegex(ValueError, "PROCESS_HISTORY"):
            A.K.processes(self.root, reports)
        path.unlink()
        with self.assertRaisesRegex(ValueError, "PROCESS_CENSUS"):
            A.K.processes(self.root, reports)


class ReplayGrammarTests(unittest.TestCase):
    def parse(self, tokens, files):
        return A.R.parse(["--chroot", ".", "-shared", "-o", "libfoo.so", *tokens,
                          "--Map", "link.map", "--why-extract=why.txt", "--trace"], files, "libfoo.so")

    def test_locked_version_templates_and_alias_rejection(self):
        # SHA-256 of the seven original d32b387f lib*/lib*.v blobs.
        pins = {
            "avcodec": "de48390969a1224018834c4706d4b8d78d4db1623c8840ec734fdc2baf4841ce",
            "avdevice": "52661082a75af909fab059abfe4d12b2285a3ef9b34180bef15bf8c757419558",
            "avutil": "16862d594be71d92cf4ee82f65ac7eb24bc863a4b4443129ff80595f3ac22b66",
            "swresample": "76b1e601e308e174a8180af5d6ce5705ae8b12a48efab0f03eb749e4d86525dd",
            "avformat": "cd90fc8ec2847dea738a98184bf2728fd89119b4b8c6894d176c771259046f5e",
            "avfilter": "a3af43668f730a8080a6f91ed1ff98571d973bb33b3ead2d1b94b40faf9d3f12",
            "swscale": "bc9f5ef4b093f6b7e1af4a11ea7ded4a756ffabd8bb2be26f314b583254605ed"}
        self.assertEqual({k: T.sha(A.R.version_bytes(k)[0]) for k in C.FF}, pins)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source, ver = A.R.version_bytes("avutil")
            path = root / "libavutil.ver"
            for bad in (source, ver.replace(b"61", b"62"), ver + b"INPUT(foo.o)", b"X"*257):
                path.write_bytes(bad)
                with self.assertRaises(ValueError), contextlib.ExitStack() as stack:
                    A.R.hold_version(stack, root, path.name, ver)
            path.write_bytes(ver)
            alias = root / "alias.ver"
            alias.symlink_to(path)
            with self.assertRaises(ValueError), contextlib.ExitStack() as stack:
                A.R.hold_version(stack, root, alias.name, ver)
            with self.assertRaises(ValueError), contextlib.ExitStack() as stack:
                A.R.hold_version(stack, root, path.name, ver)
                path.rename(root / "moved")
                path.write_bytes(ver)

    def test_version_script_only_for_exact_original_and_replay(self):
        cwd = Path("/work/_build_arm64")
        out = cwd / "libavutil/libavutil.so.61"
        path = "libavutil/libavutil.ver"
        args = ["--version-script", path]
        self.assertEqual(A.R.version_input(args, cwd, out, "avutil"), path)
        for tokens, role, output in ((args, "mpv", out), (args, "avcodec", out),
                                     (args, "avutil", out.with_suffix(".60")), (args*2, "avutil", out),
                                     (["--version-script=" + path], "avutil", out),
                                     (["--version-script", "../" + path], "avutil", out)):
            with self.assertRaisesRegex(ValueError, "VERSION_SCRIPT"):
                A.R.version_input(tokens, cwd, output, role)
        key = (cwd / path).as_posix().lstrip("/")
        start = ["--chroot", ".", "-shared", "-o", out.name, "foo.o"]
        end = ["--Map", "link.map", "--why-extract=why.txt", "--trace"]
        option = ["--version-script", key]
        for extras in ([], [key], option*2, option+[key], ["--version-script", "../"+key],
                       ["--version-script", "foo.o"], ["--version-script="+key], ["-T", key]):
            with self.assertRaises(ValueError):
                A.R.parse(start + extras + end, {key: {}, "foo.o": {}}, out.name, key)

    def test_search_and_library(self):
        self.assertEqual(self.parse(["-Ldeps", "-lfoo"], ["deps/libfoo.a"])["paths"], ["deps/libfoo.a"])
        self.assertEqual(self.parse(["-L", "deps", "-l", "foo"], ["deps/libfoo.a"])["search"], ["deps"])

    def test_joined_nested_missing_unknown_ambiguous(self):
        for arg in ("-L../escape", "-L/escape", "-Ldep/../deps", "-L=deps", "-L$SYSROOT/deps",
                    "@../escape", "-l@nested", "-l:../escape", "--library-path=../escape", "--sysroot=/",
                    "--version-script=../bad", "--chroot", "-oelse", "missing.o", "-Tbad", "--plugin=evil"):
            with self.subTest(arg=arg), self.assertRaises(ValueError):
                self.parse([arg, "foo.o"], ["foo.o"])
        with self.assertRaisesRegex(ValueError, "AMBIGUOUS"):
            self.parse(["-Ldeps", "-lfoo"], ["deps/libfoo.a", "deps/libfoo.so"])
        with self.assertRaisesRegex(ValueError, "INPUT_CENSUS"):
            self.parse(["foo.o"], ["foo.o", "orphan.o"])
