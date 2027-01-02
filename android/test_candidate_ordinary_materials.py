"""Synthetic component-projection checks; no actual linker, NDK or native build."""
from pathlib import Path
import base64
import hashlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "release-tools"))
import android_ordinary_materials as M
import inspect_android_current as I
sys.path.pop(0)


def fixture(primitive=None):
    if primitive is None:
        primitive = {"bytes": 8, "sha256": "a" * 64}
    generated = {arch: {name: {"source": path, **primitive}
                        for name, path in M.generated_roles(arch).items()} for arch in M.ARCHES}
    installed = {name: dict(primitive) for name in M.E.LINKS | M.E.SDK}
    sdk = {"metadata": {k: dict(primitive) for k in M.METADATA}, "componentSourceVerified": False,
           "prebuilts": {"lib/" + abi + "/libc++_shared.so": {
               "path": "toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/" + triple +
               "/libc++_shared.so", "binary": dict(primitive), "install": {"unchanged": True}}
               for abi, triple in M.TRIPLES.items()}}
    return generated, sdk, installed, *[dict(primitive) for _ in range(4)]


class ProjectionTests(unittest.TestCase):
    def test_exact_component_only(self):
        result = M.project(*fixture())
        self.assertEqual(len(result["generated"]), 3)
        self.assertEqual(len(result["installed"]), 30)
        self.assertEqual(result["selectedLinkReplay"], "NOT_OBSERVED")
        self.assertTrue(result["generatedAndSdkOriginObserved"])
        self.assertTrue(all(result[k] is False for k in M.E.NEGATIVE))
        self.assertFalse(result["sdk"]["componentSourceVerified"])
        self.assertEqual(result["sdkNoticePath"], "build/ndk-NOTICE")

    def test_generated_role_and_raw_text_never_allowed(self):
        for action in (
            lambda g: g.pop("x86_64"),
            lambda g: g["arm64"].pop("compile_commands.json"),
            lambda g: g["arm64"]["compile_commands.json"].update(source="/private/runner/path"),
            lambda g: g["arm64"]["compile_commands.json"].update(raw="private command"),
            lambda g: g["arm64"]["mpv-config.h"].update(bytes=True),
        ):
            args = fixture()
            action(args[0])
            with self.assertRaises(ValueError):
                M.project(*args)

    def test_sdk_mismatch_and_claims_refused(self):
        name = "lib/arm64-v8a/libc++_shared.so"
        for action in (
            lambda sdk: sdk["metadata"].pop("NOTICE"),
            lambda sdk: sdk["metadata"]["NOTICE"].update(bytes=False),
            lambda sdk: sdk.update(componentSourceVerified=True),
            lambda sdk: sdk["prebuilts"][name].update(path="../private"),
            lambda sdk: sdk["prebuilts"][name]["binary"].update(sha256="b" * 64),
            lambda sdk: sdk["prebuilts"][name]["install"].update(unchanged=1),
            lambda sdk: sdk["prebuilts"][name]["install"].update(raw="secret process output"),
        ):
            args = fixture()
            action(args[1])
            with self.assertRaises(ValueError):
                M.project(*args)

    def test_exact_package_and_pins(self):
        for index, key in ((2, "lib/x86_64/libmpv.so"), (3, "bytes"),
                           (4, "sha256"), (5, "bytes"), (6, "sha256")):
            args = fixture()
            args[index].pop(key)
            with self.assertRaises(ValueError):
                M.project(*args)
        args = fixture()
        args[2]["foreign"] = {"bytes": 1, "sha256": "a" * 64}
        with self.assertRaises(ValueError):
            M.project(*args)

    def test_independent_component_binding_and_partial_refusal(self):
        raw = b"synthetic byte fixture"
        pin = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        args = fixture(pin)
        receipt = M.project(*args)
        m = {"schema": "rillframe-android-media-fresh-candidate-v1",
             "runtime_zip": pin, "ndk_properties": pin}
        natives = [{"library": name, **v} for name, v in args[2].items()]
        paths = ("android-runtime.zip", "build/fresh-candidate.json", "build/source-evidence.json",
                 "build/native-link-observation.json", "build/ndk.properties", "build/ndk-NOTICE",
                 "build/android_ordinary_materials.py")
        members = {k: raw for k in paths}
        members.update({"build/" + role + "-" + arch + ".h": raw for role in ("ffmpeg", "mpv")
                        for arch in M.ARCHES})
        members["build/ordinary-materials.json"] = M.E.canonical(receipt) + b"\n"
        def inspect(values, rows=natives, manifest=m):
            buf = io.BytesIO()
            with ZipFile(buf, "w") as z:
                for name, value in values.items():
                    z.writestr(name, value)
            with ZipFile(buf) as z:
                files = {x.filename: x for x in z.infolist()}
                def match(archive, listing, path, expected):
                    value = archive.read(path)
                    M.E.need(expected == {"bytes": len(value), "sha256": hashlib.sha256(value).hexdigest()},
                             "synthetic raw mismatch")
                return I.inspect_ordinary_materials(z, files, manifest, M.E.strict_json, match, rows)
        result = inspect(members)
        self.assertTrue(result["androidOrdinaryMaterialCandidateBindingVerified"])
        self.assertEqual(inspect({}), {})
        for name in I.ORDINARY_MATERIAL_PATHS:
            bad = dict(members)
            del bad[name]
            with self.assertRaises(ValueError):
                inspect(bad)
        for name in ("build/ndk-NOTICE", "build/ffmpeg-arm64.h", "build/fresh-candidate.json"):
            with self.assertRaises(ValueError):
                inspect({**members, name: b"corrupt"})
        with self.assertRaises(ValueError):
            inspect({**members, "build/ordinary-materials.json":
                     M.E.canonical({**receipt, "releaseAuthorized": True}) + b"\n"})
        with self.assertRaises(ValueError):
            inspect(members, rows=natives[:-1])
        with self.assertRaises(ValueError):
            inspect(members, manifest={**m, "schema": "rillframe-android-media-lgpl-candidate-v1"})

    def test_current_recipe_requires_new_gpl_component_and_checks_script(self):
        # The existing review API is mocked with exact official source bytes;
        # no network or actual artifact is used in this in-memory ZIP fixture.
        module = sys.modules.get("ordinary_test_unified")
        if module is None:
            path = Path(__file__).resolve().parents[1] / "release-tools/inspect-unified-candidate.py"
            spec = importlib.util.spec_from_file_location("ordinary_test_unified", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        recipe = {"android/" + name: name for name in ("build.sh", "package.py", "sources.lock",
                  "end-file-reason.patch", "test_track_snapshot_wire.cpp", "test_track_snapshot_wire.py",
                  "source_cache.py", "candidate_manifest.py", "source_evidence.py", "licence_profile.py")}
        recipe.update({".github/workflows/android.yml": "android.yml", "LICENSE": "LICENSE",
                       "docs/experiments/workflows/build-runtime-candidate.yml": "build-runtime-candidate.yml",
                       "release-tools/android_ordinary_materials.py": "android_ordinary_materials.py"})
        official = {path: path.encode() for path in recipe}
        old = { "build/" + name: official[path] for path, name in recipe.items()
                if name != "android_ordinary_materials.py" }
        call = b'        python3 -B release-tools/android_ordinary_materials.py "$root" "$ndk"\n'
        head = "a" * 40
        def check(files, expected_source):
            buf = io.BytesIO()
            with ZipFile(buf, "w") as z:
                for k, v in files.items():
                    z.writestr(k, v)
            def api(endpoint):
                start = "repos/" + module.REPO + "/contents/"
                end = "?ref=" + head
                self.assertTrue(endpoint.startswith(start) and endpoint.endswith(end))
                path = endpoint[len(start):-len(end)]
                body = expected_source[path]
                return {"type": "file", "path": path, "encoding": "base64", "size": len(body),
                        "content": base64.b64encode(body).decode()}
            with patch.object(module, "api", side_effect=api):
                module.verify_current_recipe(buf, head)
        check(old, official)
        updated = {**official, "android/build.sh": call}
        gpl = {**old, "build/build.sh": call, "build/fresh-candidate.json":
               M.E.canonical({"schema": "rillframe-android-media-fresh-candidate-v1"}),
               "build/android_ordinary_materials.py": official["release-tools/android_ordinary_materials.py"],
               "build/ordinary-materials.json": b"component", "build/ndk-NOTICE": b"notice"}
        check(gpl, updated)
        for name in I.ORDINARY_MATERIAL_PATHS:
            bad = dict(gpl)
            del bad[name]
            with self.assertRaises(ValueError):
                check(bad, updated)
        with self.assertRaises(ValueError):
            check({**gpl, "build/android_ordinary_materials.py": b"unreviewed"}, updated)
        with self.assertRaises(ValueError):
            check({**gpl, "build/build.sh": old["build/build.sh"]}, official)
        lgpl = {k: v for k, v in gpl.items() if k not in I.ORDINARY_MATERIAL_PATHS}
        lgpl["build/fresh-candidate.json"] = M.E.canonical({"schema": "rillframe-android-media-lgpl-candidate-v1"})
        check(lgpl, updated)

    def test_copy_sdk_subset_only_exact_six_origin_files(self):
        # This synthetic filesystem fixture contains no real SDK binaries.
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            ndk, private = base / "sdk", base / "private"
            ndk.mkdir()
            private.mkdir()
            rows = list(M.METADATA) + ["toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/" +
                    triple + "/libc++_shared.so" for triple in M.TRIPLES.values()]
            for name in rows:
                p = ndk / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(name.encode("ascii"))
            (ndk / "not-exported-private.txt").write_text("synthetic")
            observed = M.copy_sdk_subset(ndk, private)
            self.assertEqual(set(observed), set(rows))
            for name in rows:
                self.assertEqual(observed[name], M.C.digest(ndk / name))
                self.assertEqual(observed[name], M.C.digest(private / "ndk" / name))
            self.assertFalse((private / "ndk" / "not-exported-private.txt").exists())
            other = base / "other"
            other.mkdir()
            (ndk / "NOTICE").unlink()
            (ndk / "NOTICE").symlink_to(ndk / "not-exported-private.txt")
            with self.assertRaises(ValueError):
                M.copy_sdk_subset(ndk, other)

    def test_trusted_private_or_publish_request_refused_before_io(self):
        for key, value in (("RILLFRAME_ANDROID_PROFILE", "lgpl"),
                           ("RILLFRAME_ANDROID_TRUSTED_EVIDENCE", "gpl-trusted-public-observation-v1"),
                           ("RILLFRAME_ANDROID_LINK_EVIDENCE", "gpl-private-evidence-v1"),
                           ("RILLFRAME_ANDROID_EVIDENCE_PUBLISH", "true")):
            with self.assertRaisesRegex(ValueError, "ORDINARY_CANDIDATE_ONLY"):
                M.observe(None, None, None, {key: value})


if __name__ == "__main__":
    unittest.main()
