import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

import candidate_manifest as candidate
from source_cache import SourceCache


def sha(b):
    return hashlib.sha256(b).hexdigest()


class CandidateTests(unittest.TestCase):
    def test_immutable_cache_hit_and_refuse_tamper_or_extra(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp).resolve()
            blob = b"exact source archive fixture"
            pin = sha(blob)
            url = "https://example.invalid/source.tar.gz"
            cache = SourceCache(p / "cache", [("fixture", pin, url)])
            dest = p / "source.tar.gz"
            cache.materialize(pin, dest, url, lambda _, d: d.write_bytes(blob))
            self.assertEqual(dest.read_bytes(), blob)
            cache.validate(complete=True)
            dest.unlink()
            cache.materialize(pin, dest, url, lambda *_: self.fail("cache hit fetched"))
            self.assertEqual(dest.read_bytes(), blob)
            with self.assertRaises(ValueError):
                cache.materialize(pin, p / "wrong.tar.gz", url, lambda *_: None)
            unknown = cache.root / "unexpected"
            unknown.write_bytes(b"not an archive")
            with self.assertRaises(ValueError):
                cache.validate()
            unknown.unlink()
            (cache.root / (pin + ".archive")).write_bytes(b"bad")
            with self.assertRaises(ValueError):
                cache.validate()

    def test_fresh_stable_digest_retry_once_and_never_cache_wrong_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp).resolve();blob=b"exact archive fixture";pin=sha(blob)
            url="https://example.invalid/source.tar.gz";dest=p/"source.tar.gz"
            cache=SourceCache(p/"cache",[("fixture",pin,url)])
            calls=[]
            def fetch(actual_url,target):
                self.assertEqual(actual_url,url)
                self.assertNotEqual(target,dest)
                self.assertFalse(dest.exists())
                self.assertFalse((cache.root/(pin+".archive")).exists())
                calls.append(target)
                target.write_bytes(b"bad first response" if len(calls)==1 else blob)
            cache.materialize(pin,dest,url,fetch)
            self.assertEqual(len(calls),2);self.assertNotEqual(calls[0],calls[1])
            self.assertEqual(dest.read_bytes(),blob);cache.validate(complete=True)
            self.assertTrue(all(not item.exists() for item in calls))

    def test_fresh_retry_never_identity_size_or_corrupt_cache(self):
        for kind in ("repeated_digest","hardlink","size","cache"):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as tmp:
                p=Path(tmp).resolve();blob=b"exact archive fixture";pin=sha(blob)
                url="https://example.invalid/source.tar.gz";dest=p/"source.tar.gz"
                cache=SourceCache(p/"cache",[("fixture",pin,url)]);calls=[]
                outside=p/"existing";outside.write_bytes(blob)
                if kind=="cache":(cache.root/(pin+".archive")).write_bytes(b"bad cache")
                def fetch(actual_url,target):
                    calls.append(target)
                    if kind=="hardlink":os.link(outside,target)
                    else:target.write_bytes(b"" if kind=="size" else b"bad")
                with self.assertRaises(ValueError):cache.materialize(pin,dest,url,fetch)
                self.assertEqual(len(calls),2 if kind=="repeated_digest" else (0 if kind=="cache" else 1))
                self.assertFalse(dest.exists());self.assertEqual(outside.read_bytes(),blob)
                if kind!="cache":self.assertFalse((cache.root/(pin+".archive")).exists())

    def test_identity_fresh_main_only(self):
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "blastmann/rillframe-media-runtime",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ID": "123",
               "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "a"*40, "RILLFRAME_CANDIDATE_VERSION": "1.2.3",
               "GITHUB_WORKFLOW_REF": "blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main"}
        self.assertEqual(candidate.identity(env)["runtime_artifact_name"], "rillframe-media-android-candidate-1.2.3-" + "a"*40)
        for k, v in (("GITHUB_REF", "refs/heads/other"), ("GITHUB_RUN_ATTEMPT", "2"),
                     ("GITHUB_WORKFLOW_REF", "other"), ("GITHUB_EVENT_NAME", "push"),
                     ("RILLFRAME_CANDIDATE_VERSION", "v1.2.3")):
            with self.assertRaises(ValueError):
                candidate.identity({**env, k: v})

    def test_exact_native_library_digests(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "runtime.zip"
            rows = {name: sha(name.encode()) for name in candidate.NATIVES}
            with ZipFile(p, "w") as z:
                for name in rows:
                    z.writestr(name, name.encode())
            sums = "\n".join(f"{h}  {n}" for n, h in rows.items())
            self.assertEqual(candidate.verify_runtime(p, sums), rows)
            for bad in (sums + "\n" + sums.splitlines()[0], sums.replace(next(iter(rows.values())), "0"*64)):
                with self.assertRaises(ValueError):
                    candidate.verify_runtime(p, bad)

    def test_full_candidate_manifest_synthetic_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            out = p / "out"
            build = out / "build"
            sources = out / "sources"
            notice = out / "licenses/fixture"
            for d in (build, sources, notice):
                d.mkdir(parents=True)
            rows = []
            for i in range(8):
                rows.append(f"git{i} {'a'*40} https://example.invalid/git{i}.git")
                (sources / f"git{i}.tar.gz").write_bytes(f"git{i}".encode())
                b = f"source{i}".encode()
                rows.append(f"arc{i} {sha(b)} https://example.invalid/arc{i}.tar.gz")
                (sources / f"arc{i}.tar.gz").write_bytes(b)
            (build / "sources.lock").write_text("\n".join(rows)+"\n", encoding="ascii")
            (notice / "LICENSE").write_bytes(b"fixture notice")
            (build / "recipe.txt").write_bytes(b"a"*40 + b"\n")
            props = b"Pkg.Revision = 30.0.16248370\n"
            (build / "ndk.properties").write_bytes(props)
            (build / "meson.txt").write_bytes(b"1.12.1\n")
            ndk = p / "ndk"
            bindir = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin"
            bindir.mkdir(parents=True)
            (ndk / "source.properties").write_bytes(props)
            for tool in ("clang", "llvm-readelf", "ld.lld"):
                (bindir / tool).write_bytes(tool.encode())
            with ZipFile(out / "android-runtime.zip", "w") as z:
                for name in candidate.NATIVES:
                    z.writestr(name, name.encode())
            (out / "libraries.sha256").write_text("\n".join(f"{sha(n.encode())}  {n}" for n in candidate.NATIVES)+"\n", encoding="ascii")
            env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "blastmann/rillframe-media-runtime",
                   "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ID": "123",
                   "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "a"*40, "RILLFRAME_CANDIDATE_VERSION": "1.2.3",
                   "GITHUB_WORKFLOW_REF": "blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main"}
            m = candidate.manifest(out, ndk, env)
            self.assertEqual(len(m["sources"]), 16)
            self.assertEqual(len(m["native_libraries_sha256"]), 30)
            self.assertEqual(len(m["ndk_tool_bytes"]), 3)
            self.assertFalse(m["release_authorized"])
            (sources / "arc0.tar.gz").write_bytes(b"tamper")
            with self.assertRaises(ValueError):
                candidate.manifest(out, ndk, env)

    def test_dispatcher_never_promotes_or_mutates_standalone_names(self):
        root = Path(__file__).resolve().parents[1] / ".github/workflows"
        both = (root.parents[1] / "docs/experiments/workflows/build-runtime-candidate.yml").read_text()
        self.assertIn("uses: ./.github/workflows/windows.yml", both)
        self.assertIn("uses: ./.github/workflows/android.yml", both)
        self.assertEqual(both.count("publish_release: false"), 2)
        self.assertNotIn("contents: write", both)
        self.assertNotIn("secrets: inherit", both)
        android = (root / "android.yml").read_text()
        self.assertIn('name="rillframe-media-android-$GITHUB_SHA"', android)
        self.assertIn("actions/cache/restore@0057852bfaa89a56745cba8c7296529d2fc39830", android)
        self.assertNotIn("restore-keys:", android)
        self.assertIn("rillframe-media-android-source-v1", android)
        self.assertIn('validate-complete', (Path(__file__).with_name("build.sh")).read_text())


if __name__ == "__main__":
    unittest.main()
