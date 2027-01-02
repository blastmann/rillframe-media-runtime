import json
from pathlib import Path
import unittest
import base_image_qualification as v

HERE=Path(__file__).parent
def raw(obj): return json.dumps(obj,separators=(",",":"),sort_keys=True).encode()
def desc(media,b): return {"mediaType":media,"digest":v.identity(b),"size":len(b)}
def fixture():
    config={"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:"+"a"*64]}}
    manifest={"schemaVersion":2,"mediaType":v.MANIFEST,"config":desc(v.CONFIG,raw(config)),
              "layers":[desc(v.LAYER,b"synthetic-compressed-layer")]}
    index={"schemaVersion":2,"mediaType":v.INDEX,"manifests":[{**desc(v.MANIFEST,raw(manifest)),"platform":{"architecture":"amd64","os":"linux"}}]}
    return index,manifest,config

class TestMetadata(unittest.TestCase):
    def setUp(self): self.i,self.m,self.c=fixture()
    def repin(self):
        c=raw(self.c);self.m["config"]=desc(v.CONFIG,c);m=raw(self.m)
        self.i["manifests"][0].update(desc(v.MANIFEST,m))
        i=raw(self.i)
        lock={"schema":"windows-base-oci-candidate-v1","source":v.SOURCE,
              "index":v.identity(i),"manifest":v.identity(m),"config":v.identity(c)}
        return lock,i,m,c
    def test_positive_synthetic(self):
        result=v.verify(*self.repin());self.assertEqual(result["layer_count"],1)
        self.assertEqual(result["status"],"METADATA_IDENTITY_ONLY")
        self.assertFalse(result["distribution_reviewed"] or result["layer_bytes_verified"] or result["toolchain_qualified"])
    def test_raw_drift(self):
        lock,i,m,c=self.repin()
        with self.assertRaisesRegex(ValueError,"raw digest"): v.verify(lock,i,m+b" ",c)
    def test_foreign_url(self):
        self.m["layers"][0]["urls"]=["https://example.invalid"]
        with self.assertRaisesRegex(ValueError,"unexpected descriptor"): v.verify(*self.repin())
    def test_platform(self):
        self.i["manifests"][0]["platform"]["architecture"]="arm64"
        with self.assertRaisesRegex(ValueError,"platform"):v.verify(*self.repin())
    def test_duplicate_child(self):
        self.i["manifests"].append(self.i["manifests"][0].copy())
        with self.assertRaisesRegex(ValueError,"sole reviewed"):v.verify(*self.repin())
    def test_bool_size(self):
        self.m["layers"][0]["size"]=True
        with self.assertRaisesRegex(ValueError,"bounded size"):v.verify(*self.repin())
    def test_missing_diffid(self):
        self.c["rootfs"]["diff_ids"]=[]
        with self.assertRaisesRegex(ValueError,"layer closure"):v.verify(*self.repin())
    def test_wrong_config_platform(self):
        self.c["os"]="windows"
        with self.assertRaisesRegex(ValueError,"config platform"):v.verify(*self.repin())
    def test_duplicate_json_key(self):
        with self.assertRaisesRegex(ValueError,"duplicate JSON key"):v.parse(b'{"n":1,"n":2}')
    def test_base_only_intent(self):
        env={"BASE_QUALIFICATION":"true","VERSION":"base-qualification","SCOPE_SHA":"",
             **{k:"false" for k in ("WHOLE","OFFLINE","OBSERVED","PACKAGE","UPLOAD","PUBLISH")},
             "GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime","GITHUB_EVENT_NAME":"workflow_dispatch",
             "GITHUB_REF":"refs/heads/main","GITHUB_RUN_ATTEMPT":"1",
             "GITHUB_WORKFLOW_REF":"blastmann/rillframe-media-runtime/.github/workflows/windows-whole-fresh-prefix.yml@refs/heads/main",
             "GITHUB_SHA":"a"*40}
        v.qualification_intent(env)
        for key in env:
            with self.subTest(key=key),self.assertRaises(ValueError):v.qualification_intent({**env,key:"invalid"})
        for key in ("WHOLE","OFFLINE","OBSERVED","PACKAGE","UPLOAD","PUBLISH"):
            with self.subTest(key=key),self.assertRaises(ValueError):v.qualification_intent({**env,key:"true"})
    def probe(self):
        prefix=raw({"schema":"fresh-whole-prefix-inventory-v1","files":{},"payload_bytes":0})
        probe=("\n".join(["16.2.0","x86_64-w64-mingw32","#define __MINGW64_VERSION_BUGFIX 0",
                     "#define __MINGW64_VERSION_MAJOR 14","#define __MINGW64_VERSION_MINOR 0"]+
                    [role+" 12 "+"a"*64 for role in v.ROLES])+"\n").encode()
        return v.verify(*self.repin()),prefix,probe
    def test_positive_probe_is_not_release_or_retention(self):
        result=v.probe_result(*self.probe())
        self.assertEqual(result["status"],"BASE_PROBE_OBSERVED_REVIEW_REQUIRED")
        self.assertEqual(len(result["tools"]),5)
        for k in ("retained","native_runtime_built","actual_link_relink_verified","release_authorized","toolchain_qualified"):
            self.assertIs(result[k],False)
    def test_probe_prefix_nonempty_or_bool(self):
        meta,prefix,probe=self.probe()
        for change in ({"files":{"foreign":{"kind":"directory"}}},{"payload_bytes":False}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                v.probe_result(meta,raw({**v.parse(prefix),**change}),probe)
    def test_probe_wrong_version_and_extra_rows(self):
        meta,prefix,probe=self.probe()
        for bad in (probe.replace(b"16.2.0",b"17.0.0"),probe.replace(b"MAJOR 14",b"MAJOR 15"),probe+b"extra\n"):
            with self.assertRaises(ValueError):v.probe_result(meta,prefix,bad)
    def test_workflow_invariant(self):
        root=HERE.parent
        text=(root/".github/workflows/windows-whole-fresh-prefix.yml").read_text()
        self.assertIn("base_image_qualification:\n",text)
        self.assertRegex(text,r"base_image_qualification:\n[^\n]+\n        type: boolean\n        default: false")
        self.assertIn("if: inputs.base_image_qualification == false && (inputs.enable_whole_fresh_prefix || inputs.publish_release)",text)
        q=text.split("\n  base_qualification:\n",1)[1].split("\n  build:\n",1)[0]
        for forbidden in ("permissions:","contents: write","packages: write","GH_TOKEN","upload-artifact","release-runtime.py"):
            self.assertNotIn(forbidden,q)
        self.assertIn("bash windows/qualify_base_image.sh",q)
        self.assertEqual(text.count("contents: write"),1)
        self.assertNotIn("packages: write",text)
    def test_container_probes_fixed_entrypoints_and_private_output(self):
        shell=(HERE/"qualify_base_image.sh").read_text()
        self.assertEqual(shell.count("docker run --rm --pull never --network none --read-only"),2)
        self.assertIn("--entrypoint /usr/bin/python3",shell)
        self.assertIn('--tmpfs /evidence:rw,noexec,nodev,nosuid,size=1m,mode=0700,uid=0,gid=0',shell)
        self.assertIn('--entrypoint /usr/bin/python3 --user 0:0',shell)
        self.assertIn('"$image" -B /qualification.py prefix-container >"$work/base-prefix.json") 2>/dev/null',shell)
        self.assertIn('ulimit -f 1024 && timeout 180',shell)
        self.assertNotIn('src=$work/evidence',shell)
        self.assertIn('--entrypoint /bin/bash -i "$image" -s >"$work/probe.txt" 2>/dev/null',shell)
        self.assertIn('*) echo "BASE_PREFIX_PROBE_FAILED" >&2 ;;',shell)
        self.assertIn('echo "BASE_COMPILER_PROBE_FAILED" >&2; exit 1',shell)
        self.assertNotIn('cat "$work/probe.txt"',shell)
    def test_mocked_failing_container_stderr_is_not_exposed(self):
        import os
        import subprocess
        import tempfile
        bash=Path("/bin/bash") if os.name=="posix" else Path("C:/Program Files/Git/bin/bash.exe")
        if not bash.is_file(): self.skipTest("No fixed Bash, no WSL")
        shell=(HERE/"qualify_base_image.sh").read_text()
        a=shell[shell.index("if (ulimit -f 1024 && timeout 180 docker run"):shell.index('# Fixed public compiler identity only;')]
        b=shell[shell.index("if ! (ulimit -f 64 && timeout 120 docker run"):shell.index('[[ "$(docker image inspect',shell.index("if ! (ulimit -f 64 && timeout 120 docker run"))]
        with tempfile.TemporaryDirectory() as work:
            env={**os.environ,"work":Path(work).as_posix(),"image":"synthetic-image"}
            stub="ulimit() { return 0; }\ntimeout() { printf 'UNTRUSTED_STDOUT_SENTINEL'; printf 'UNTRUSTED_STDERR_SENTINEL' >&2; return 7; }\n"
            for snippet,expected in ((a,"BASE_PREFIX_PROBE_FAILED"),(b,"BASE_COMPILER_PROBE_FAILED")):
                with self.subTest(expected=expected):
                    result=subprocess.run([str(bash),"-c",stub+snippet],env=env,capture_output=True,timeout=10)
                    self.assertEqual(result.returncode,1)
                    self.assertEqual(result.stdout,b"")
                    self.assertEqual(result.stderr.decode().strip(),expected)
            failed_cap="ulimit() { printf 'CAP_RAW_SENTINEL' >&2; return 3; }\ntimeout() { touch \"$work/unexpected-probe\"; return 9; }\n"
            cap_result=subprocess.run([str(bash),"-c",failed_cap+b],env=env,capture_output=True,timeout=10)
            self.assertEqual(cap_result.returncode,1)
            self.assertEqual(cap_result.stdout,b"")
            self.assertEqual(cap_result.stderr.decode().strip(),"BASE_COMPILER_PROBE_FAILED")
            self.assertFalse((Path(work)/"unexpected-probe").exists())
            for rc,expected in ((71,"BASE_PREFIX_PRIVATE_OUTPUT_REFUSED"),(72,"BASE_PREFIX_OBSERVER_NONZERO"),(73,"BASE_PREFIX_EVIDENCE_INVALID")):
                with self.subTest(rc=rc):
                    result=subprocess.run([str(bash),"-c",stub.replace("return 7",f"return {rc}")+a],env=env,capture_output=True,timeout=10)
                    self.assertEqual(result.returncode,1);self.assertEqual(result.stdout,b"")
                    self.assertEqual(result.stderr.decode().strip(),expected)
            cap_result=subprocess.run([str(bash),"-c",failed_cap+a],env=env,capture_output=True,timeout=10)
            self.assertEqual(cap_result.returncode,1);self.assertEqual(cap_result.stdout,b"")
            self.assertEqual(cap_result.stderr.decode().strip(),"BASE_PREFIX_PROBE_FAILED")
            self.assertFalse((Path(work)/"unexpected-probe").exists())
    def test_private_prefix_capture_posix_success_and_finite_failures(self):
        import os,tempfile
        if os.name!="posix":self.skipTest("POSIX private output fixture only")
        with tempfile.TemporaryDirectory() as work:
            root=Path(work).resolve();observer=root/"observer.py";out=root/"evidence"
            expected=raw({"schema":"fresh-whole-prefix-inventory-v1","files":{},"payload_bytes":0})
            def phase(source,mode=0o700):
                observer.write_text(source);out.mkdir(mode=mode);out.chmod(mode)
                try:return v.capture_prefix(observer,out)
                finally:
                    for p in out.iterdir():p.unlink()
                    out.rmdir()
            good="import pathlib,sys\npathlib.Path(sys.argv[3]).write_bytes("+repr(expected)+")\n"
            self.assertEqual(phase(good),expected)
            for source,mode,code in ((good,0o755,71),("raise SystemExit(1)\n",0o700,72),
                                     ("pass\n",0o700,73),("import pathlib,sys\npathlib.Path(sys.argv[3]).symlink_to('/nonexistent')\n",0o700,73),
                                     ("import pathlib,sys\npathlib.Path(sys.argv[3]).write_bytes(b'x'*1048577)\n",0o700,73)):
                with self.subTest(code=code),self.assertRaises(v.PrefixProbeRefused) as caught:phase(source,mode)
                self.assertEqual(caught.exception.phase,code)
            # Exact existing observer, not reconstructed code: this runner has no
            # /opt/ffbuild and the documented allow-empty path produces the same schema.
            if not Path("/opt/ffbuild").exists():
                out.mkdir(mode=0o700)
                result=v.capture_prefix(HERE/"fresh_whole_prefix.py",out)
                self.assertEqual(v.parse(result),v.parse(expected))
if __name__=="__main__": unittest.main()
