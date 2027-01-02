"""Synthetic ordinary selected-link adapter checks. No native execution."""
import copy
import hashlib
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "release-tools"))
import android_ordinary_selected_link as M
from android_link_evidence import LINKS, SDK, NEGATIVE


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class TestOrdinarySelectedLink(unittest.TestCase):
    def test_ordinary_only(self):
        env = {"RILLFRAME_CANDIDATE_VERSION": "0.2.5", "RILLFRAME_ANDROID_PROFILE": "gpl",
               "RILLFRAME_ANDROID_ORDINARY_SELECTED_LINK": M.MODE, "RILLFRAME_ANDROID_LINK_EVIDENCE": "off",
               "RILLFRAME_ANDROID_EVIDENCE_PUBLISH": "false", "GITHUB_REPOSITORY": "blastmann/rillframe-media-runtime",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
               "GITHUB_RUN_ATTEMPT": "1", "GITHUB_WORKFLOW_REF":
               "blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main",
               "GITHUB_SHA": "1" * 40, "GITHUB_RUN_ID": "123"}
        self.assertEqual(M.request(env)["version"], "0.2.5")
        for key, value in (("RILLFRAME_ANDROID_TRUSTED_EVIDENCE", "gpl-trusted-public-observation-v1"),
                           ("RILLFRAME_ANDROID_LINK_EVIDENCE", "gpl-private-evidence-v1"),
                           ("RILLFRAME_ANDROID_EVIDENCE_PUBLISH", "true"),
                           ("RILLFRAME_ANDROID_TRUSTED_PREFLIGHT", "true"),
                           ("GITHUB_REF", "refs/heads/topic"), ("GITHUB_RUN_ATTEMPT", "2"),
                           ("RILLFRAME_ANDROID_ORDINARY_SELECTED_LINK", "off")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.request(dict(env, **{key: value}))

    def test_exact_roles_and_ordinary_passthrough(self):
        work = Path("/synthetic/work")
        roles = M.C.exact_roles(work)
        self.assertEqual(len(roles), 27)
        for path in roles:
            self.assertTrue(M.selected_link(["-o", str(path)], work, work))
        self.assertFalse(M.selected_link(["--version"], work, work))
        self.assertFalse(M.selected_link(["-o", str(work / "configure-test")], work, work))
        with patch.object(M.os, "execv") as run:
            M.passthrough(Path("/synthetic/ld.lld"), ["--version"])
        run.assert_called_once_with("/synthetic/ld.lld", ["/synthetic/ld.lld", "--version"])

    def test_strip_scope(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            cfg = {"work": str(root)}
            libs = root / "mpv-android/app/src/main/libs/arm64-v8a"
            libs.mkdir(parents=True)
            self.assertTrue(M.strip_selected(["-g", str(libs / "libplayer.so")], root, cfg))
            self.assertFalse(M.strip_selected(["--version"], root, cfg))
            self.assertFalse(M.strip_selected(["-g", str(root / "dependency.so")], root, cfg))
            self.assertFalse(M.strip_selected(["--strip-all", "-s", "first.a", "second.a"], root, cfg))
            for argv in (["@hidden"], ["-g", str(libs / "unknown.so")], ["--unknown", str(libs / "libplayer.so")]):
                with self.subTest(argv=argv), self.assertRaises((ValueError, OSError)):
                    M.strip_selected(argv, root, cfg)

    def fixture(self):
        installed = {n: pin(n.encode()) for n in LINKS | SDK}
        bindings = {n: pin(n.encode()) for n in M.BINDINGS}
        links = {}
        for n in LINKS:
            selected = [{"input": "/private/synthetic/" + n}]
            links[n] = {"rawReplay": installed[n], "shipped": installed[n], "selected": selected,
                        "selectedSha256": M.T.sha(M.E.canonical(selected)), "install": {"unchanged": True},
                        "captureTerminal": pin(b"synthetic")}
        return links, installed, bindings, pin(b"linker")

    def test_projection_exact_no_raw_authority(self):
        links, installed, bindings, tool = self.fixture()
        obj = M.project(links, installed, bindings, tool)
        raw = M.E.canonical(obj)
        self.assertEqual(set(obj["links"]), LINKS)
        self.assertNotIn(b"/private/", raw)
        self.assertTrue(obj["selectedLinkReplayBytesObserved"])
        self.assertFalse(obj["sourceAttributionVerified"])
        self.assertTrue(all(obj[k] is False for k in NEGATIVE))
        self.assertTrue(all(row["selectedCount"] == 1 for row in obj["links"].values()))

    def test_absent_bad_role_bad_chain_refused(self):
        for defect in ("missing", "foreign", "bad_hash", "bad_count", "bad_shipped", "bad_install",
                       "missing_binding", "contradiction", "fake_authority"):
            links, installed, bindings, tool = self.fixture()
            n = sorted(links)[0]
            if defect == "missing": del links[n]
            if defect == "foreign": links["foreign"] = links[n]
            if defect == "bad_hash": links[n]["selectedSha256"] = "0" * 64
            if defect == "bad_count": links[n]["selected"] = []
            if defect == "bad_shipped": links[n]["shipped"] = pin(b"other")
            if defect == "bad_install": links[n]["install"] = {"unchanged": 1}
            if defect == "missing_binding": del bindings["runtimeZip"]
            if defect == "contradiction": links[n]["rawReplay"] = pin(b"wrong preimage")
            if defect == "fake_authority": links[n]["releaseAuthorized"] = True
            with self.subTest(defect=defect), self.assertRaises(ValueError):
                M.project(links, installed, bindings, tool)

    def test_strip_chain_projection(self):
        links, installed, bindings, tool = self.fixture()
        n = sorted(links)[0]
        raw = pin(b"original")
        links[n]["rawReplay"] = raw
        links[n]["install"] = {"stripReceiptSha256": "1" * 64, "stripInput": raw, "stripArgvSha256": "2" * 64}
        self.assertEqual(M.project(links, installed, bindings, tool)["links"][n]["shipped"], installed[n])
        links[n]["install"]["stripInput"] = pin(b"foreign")
        with self.assertRaises(ValueError):
            M.project(links, installed, bindings, tool)

    def test_invoke_real_classification_unselected_and_selected(self):
        with tempfile.TemporaryDirectory() as d:
            top = Path(d)
            private, work = top / "private", top / "work"
            private.mkdir(mode=0o700)
            work.mkdir()
            cwd = work / "configure"
            cwd.mkdir()
            (private / "capture.lock").touch()
            cfg = {"work": str(work), "toolSha256": "1" * 64, "source": {"sha256": "2" * 64}}
            actual_tool = M.originals(private, "ld.lld")
            strip = M.originals(private, "llvm-strip")
            with patch.object(M, "read_config", return_value=cfg), patch.object(M.Path, "cwd", return_value=cwd), \
                 patch.object(M, "passthrough", return_value=17) as direct, patch.object(M.C, "observe", return_value=0) as capture:
                for argv in (["--version"], ["-o", "../configure-probe"], ["-oconftest"],
                             ["--output=../ordinary.o"], ["-omagic", "ordinary.o"]):
                    with self.subTest(argv=argv):
                        self.assertEqual(M.invoke(private, "pin", "ld.lld", argv, {}), 17)
                        direct.assert_called_with(actual_tool, argv)
                for argv in (["--strip-all", "../ordinary.a"], ["-s", "one.a", "two.a"],
                             ["--strip-debug", "-o", "../copy.a", "ordinary.a"]):
                    with self.subTest(argv=argv):
                        self.assertEqual(M.invoke(private, "pin", "llvm-strip", argv, {}), 17)
                        direct.assert_called_with(strip, argv)
                capture.assert_not_called()
                selected = next(iter(M.C.exact_roles(work)))
                argv = ["-o", str(selected)]
                self.assertEqual(M.invoke(private, "pin", "ld.lld", argv, {}), 0)
                capture.assert_called_once()
                self.assertEqual(capture.call_args.args[5], argv)

    def test_invoke_ambiguous_selected_refused_before_passthrough(self):
        for kind in ("joined", "parent", "unknown-role", "duplicate", "long-ambiguous", "strip-unknown", "strip-original"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as d:
                top = Path(d)
                private, work = top / "private", top / "work"
                private.mkdir(mode=0o700)
                work.mkdir()
                cwd = work / "configure"
                cwd.mkdir()
                (private / "capture.lock").touch()
                selected = next(iter(M.C.exact_roles(work)))
                cfg = {"work": str(work), "toolSha256": "1" * 64, "source": {"sha256": "2" * 64}}
                tool = "ld.lld"
                if kind == "joined": argv = ["-o" + str(selected)]
                if kind == "parent": argv = ["-o", "../" + selected.relative_to(work).as_posix()]
                if kind == "unknown-role": argv = ["-o", str(work / "libmpv.so")]
                if kind == "duplicate": argv = ["-o", "probe", "-o", str(selected)]
                if kind == "long-ambiguous": argv = ["-output", str(selected)]
                if kind == "strip-unknown":
                    tool = "llvm-strip"
                    argv = ["--unknown", str(work / "mpv-android/app/src/main/libs/arm64-v8a/libplayer.so")]
                if kind == "strip-original":
                    tool = "llvm-strip"
                    argv = ["--strip-all", str(selected)]
                with patch.object(M, "read_config", return_value=cfg), patch.object(M.Path, "cwd", return_value=cwd), \
                     patch.object(M, "passthrough") as direct, patch.object(M.C, "observe") as capture:
                    with self.assertRaises(ValueError):
                        M.invoke(private, "pin", tool, argv, {})
                    direct.assert_not_called()
                    capture.assert_not_called()
                self.assertEqual((private / "refused").read_bytes(), b"ORDINARY_LINK_OBSERVATION_REFUSED\n")

    def test_raw_symlink_parent_selected_alias_never_passthrough(self):
        for tool in ("ld.lld", "llvm-strip", "response"):
            with self.subTest(tool=tool), tempfile.TemporaryDirectory() as d:
                top = Path(d)
                private, work = top / "private", top / "work"
                private.mkdir(mode=0o700)
                work.mkdir()
                cwd = work / "configure"
                cwd.mkdir()
                (private / "capture.lock").touch()
                selected = next(iter(M.C.exact_roles(work)))
                deeper = selected.parent / "one" / "two" / "three"
                deeper.mkdir(parents=True)
                (cwd / "alias").symlink_to(deeper, target_is_directory=True)
                raw = "alias/../../../" + selected.name
                lexical, actual = M.operand(raw, cwd)
                self.assertFalse(lexical.is_relative_to(work))
                self.assertEqual(actual, selected)
                cfg = {"work": str(work), "toolSha256": "1" * 64, "source": {"sha256": "2" * 64}}
                if tool == "response":
                    (selected.parent / "link.rsp").write_text("-o " + str(selected))
                    argv = ["@alias/../../../link.rsp"]
                    name = "ld.lld"
                else:
                    argv = ["-o", raw] if tool == "ld.lld" else ["--strip-all", raw]
                    name = tool
                with patch.object(M, "read_config", return_value=cfg), patch.object(M.Path, "cwd", return_value=cwd), \
                     patch.object(M, "passthrough") as direct, patch.object(M.C, "observe") as capture:
                    with self.assertRaises(ValueError):
                        M.invoke(private, "pin", name, argv, {})
                    direct.assert_not_called()
                    capture.assert_not_called()
                self.assertEqual((private / "refused").read_bytes(), b"ORDINARY_LINK_OBSERVATION_REFUSED\n")

    def test_ordinary_unwind_exact_archive_namespec(self):
        # Synthetic ordinary GNU ar, not an NDK/native linker execution. The
        # existing held binary classifier must positively identify the archive.
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            archive = root / "sysroot/lib/libunwind.a"
            archive.parent.mkdir(parents=True)
            member = b"synthetic"
            hdr = (b"fixture.o/".ljust(16) + b"0".ljust(12) + b"0".ljust(6) +
                   b"0".ljust(6) + b"100644".ljust(8) + str(len(member)).encode().ljust(10) + b"`\n")
            archive.write_bytes(b"!<arch>\n" + hdr + member + b"\n")
            meta = {"sysroot/lib/libunwind.a": M.C.digest(archive),
                    "response.txt": pin(b"response"), "version.txt": pin(b"version")}
            kinds = M.A.R.binary_inputs(root, meta)
            self.assertEqual(kinds, {"sysroot/lib/libunwind.a": "archive"})
            args = ["--chroot", ".", "-Lsysroot/lib", "-l:libunwind.a", "-o", "libplayer.so",
                    "--Map", "link.map", "--why-extract=why.txt", "--trace"]
            with self.assertRaisesRegex(ValueError, "REPLAY_LIBRARY"):
                M.A.R.parse(args, meta, "libplayer.so")
            self.assertEqual(M.A.R.parse(args, meta, "libplayer.so", ordinary_unwind_kinds=kinds)["paths"],
                             ["sysroot/lib/libunwind.a"])
            for defect in ("missing", "ambiguous", "unknown-colon", "wrong-kind", "untyped"):
                with self.subTest(defect=defect):
                    altered, inventory, classification = list(args), dict(meta), dict(kinds)
                    if defect == "missing":
                        del inventory["sysroot/lib/libunwind.a"]
                        inventory["sysroot/lib/other.a"] = pin(b"other")
                    if defect == "ambiguous":
                        inventory["second/libunwind.a"] = pin(b"other")
                        classification["second/libunwind.a"] = "archive"
                        altered.insert(3, "-Lsecond")
                    if defect == "unknown-colon":
                        altered[3] = "-l:libforeign.a"
                    if defect == "wrong-kind":
                        classification["sysroot/lib/libunwind.a"] = "shared"
                    if defect == "untyped":
                        classification.clear()
                    with self.assertRaises(ValueError):
                        M.A.R.parse(altered, inventory, "libplayer.so", ordinary_unwind_kinds=classification)

    def test_finite_finish_failure_diagnostic(self):
        role = sorted(LINKS)[0]
        def fail(root, ndk, private, pin, env, progress):
            progress.step("FINISH_REPLAY", role)
            raise ValueError("REPLAY_LIBRARY")
        stderr = io.StringIO()
        with patch.object(M.sys, "argv", ["adapter", "finish", "/root", "/ndk", "/private", "pin"]), \
             patch.object(M, "finish", side_effect=fail), contextlib.redirect_stderr(stderr):
            with self.assertRaisesRegex(SystemExit, "ANDROID_ORDINARY_SELECTED_LINK_REFUSED"):
                M.main()
        row = json.loads(stderr.getvalue())
        self.assertEqual(row, {"schema": "android-ordinary-selected-link-failure-v1",
                               "action": "FINISH", "stage": "FINISH_REPLAY", "role": role,
                               "reason": "REPLAY_LIBRARY", "releaseAuthorized": False})
        progress = M.Progress()
        progress.action = "FINISH"
        progress.step("FINISH_PACKAGE_BIND")
        row = progress.failure(ValueError("private arbitrary path /secret/never-retain"))
        self.assertEqual(row["reason"], "INVALID_DATA")
        self.assertNotIn("secret", json.dumps(row))
        self.assertEqual(progress.failure(ValueError("CAPTURE_CENSUS"))["reason"], "CAPTURE_CENSUS")
        with self.assertRaises(ValueError):
            progress.step("FINISH_REPLAY", "/private/foreign")


if __name__ == "__main__":
    unittest.main()
