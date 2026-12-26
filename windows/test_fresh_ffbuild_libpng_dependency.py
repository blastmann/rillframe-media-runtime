"""Synthetic current-run zlib ZIP and dependent-prefix input, no build."""
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
import warnings
import zipfile
import fresh_ffbuild_libpng_dependency as D
import fresh_ffbuild_prefix_bundle as P
import fresh_ffbuild_zlib_prefix_guest as G
import fresh_ffbuild_zlib_component as C
import zlib_proof_boundary as B
import test_fresh_ffbuild_prefix_bundle as fixture

def zip_bytes(files,extra=None,compression=zipfile.ZIP_STORED):
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w",compression=compression) as z:
        for n,b in files.items():z.writestr(n,b)
        if extra:z.writestr(*extra)
    return out.getvalue()

def sample():
    identity,z,_=fixture.fixture();pin={"id":identity["source_artifact_id"],"digest":identity["source_artifact_sha256"],"name":identity["source_stage_artifact_name"],"manifest_sha256":identity["stage_manifest_sha256"]}
    ident={k:v for k,v in identity.items() if k not in ("source_artifact_id","source_artifact_sha256","stage_manifest_sha256")}
    source={**identity,"source_group":D.intake.stage.LIBPNG_GROUP,"schema":"rillframe-windows-fresh-source-consumer-v1","status":"SOURCE_STAGE_AND_LOCAL_INDEX_VERIFIED_NOT_BUILT",
      "libiconv_authentic_index_reconstruction_verified":True,"libiconv_original_commit_body_and_shallow_available":True,"source_stage_unchanged_after_index":True,
      "source_zip_bytes_verified":True,"source_group_materialized_verified":True,
      "libiconv_index":{"actual_git_index_sha256":"a"*64,"git_tool_sha256":"b"*64,"git_version":"git version 2.0"}}
    stage_witness=D.canonical({"fixture":True})
    with tempfile.TemporaryDirectory() as d:mask=G.mount_witness("12 1 0:1 / /opt/ffbuild ro - ext4 /dev/root rw",identity,Path(d))
    files={n:b"synthetic" for n in B.ZLIB_PREFIX_LIMITS}
    files.update({"libz.a":z["lib/libz.a"],"archive-members.txt":b"a.o\n","archive-architecture.txt":b"a.o: file format pe-x86-64\n",
                  "stage-verification.json":stage_witness,"development-prefix.tar":P.pack("zlib",identity,z,fixture.digests(z),0),"prefix-mask.json":P.canonical(mask)})
    bound={"schema":"zlib-container-boundary-v2","container_id":"c"*64,"image_config":C.CONFIG,"nonroot_user":"1001:1001",
           "network_mode":"none","readonly_root":True,"privileged":False,"cap_drop":["ALL"],"no_new_privileges":True,"log_driver":"none",
           "memory_bytes":2*1024**3,"nano_cpus":2_000_000_000,"pids_limit":128,"tmpfs":B.TMPFS,
           "bind_targets_readonly_rprivate":sorted(("/stage","/evidence","/runner","/opt/ffbuild")),"writable_host_bind_count":0,
           "expected_stage_manifest_sha256":pin["manifest_sha256"],"component_profile":"zlib_prefix"}
    oci=json.dumps({"schemaVersion":2,"config":{"digest":C.CONFIG},"layers":[{"size":1024,"digest":"sha256:"+"f"*64}]}).encode()
    cwd=Path(__file__).resolve().parent.parent
    r=C.build_receipt(ident,pin,source,files,oci,D.sha((cwd/"windows"/C.SCRIPT).read_bytes()),bound,profile="zlib_prefix",group=D.intake.stage.LIBPNG_GROUP)
    r["prefix_runner_files"]=D.runner_digests(cwd)
    files.update({"receipt.json":D.canonical(r),"source-intake.json":D.canonical(source),"container-boundary.json":D.canonical(bound),
                  "oci-manifest.json":oci,"stage-post-verify.json":stage_witness})
    raw=zip_bytes(files);zpin={"id":33,"digest":D.sha(raw),"name":D.artifact_name(ident)}
    return ident,pin,zpin,source,stage_witness,cwd,files,raw,z

class DependencyIntake(unittest.TestCase):
    def test_exact_current_run_and_independent_git_tool_observations(self):
        ident,pin,zpin,source,stage,cwd,files,raw,z=sample()
        current={**source,"libiconv_index":{**source["libiconv_index"],"git_tool_sha256":"d"*64,"git_version":"git version 2.1"}}
        value,receipt=D.verify(raw,ident,pin,zpin,current,stage,cwd)
        self.assertEqual(value[1],z);self.assertTrue(receipt["same_run_dependency_intake_verified"])
        self.assertFalse(receipt["actual_libpng_mount_verified"]);self.assertFalse(receipt["release_authorized"])
        for bad in ({**current,"source_group":"base"},{**current,"source_artifact_id":999},
                    {**current,"libiconv_index":{**current["libiconv_index"],"actual_git_index_sha256":"0"*64}}):
            with self.assertRaises(ValueError):D.verify(raw,ident,pin,zpin,bad,stage,cwd)
    def test_forged_receipt_boundary_artifact_and_prefix_rejected(self):
        ident,pin,zpin,source,stage,cwd,files,raw,z=sample()
        for n,change in (("receipt.json",D.canonical({**D.intake.load(files["receipt.json"]),"release_authorized":True})),
                         ("container-boundary.json",D.canonical({**D.intake.load(files["container-boundary.json"]),"writable_host_bind_count":1})),
                         ("development-prefix.tar",files["development-prefix.tar"]+b"x"),("libz.a",b"unrelated"),
                         ("stage-post-verify.json",b"other")):
            bad=zip_bytes({**files,n:change})
            with self.assertRaises(ValueError):D.verify(bad,ident,pin,{**zpin,"digest":D.sha(bad)},source,stage,cwd)
        with self.assertRaises(ValueError):D.verify(raw,ident,pin,{**zpin,"name":"old"},source,stage,cwd)
        with self.assertRaises(ValueError):D.verify(raw,ident,{**pin,"id":999},zpin,source,stage,cwd)
    def test_zip_duplicate_nul_unknown_compression_cap(self):
        ident,pin,zpin,source,stage,cwd,files,raw,z=sample()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore");duplicate=zip_bytes(files,("receipt.json",b"duplicate"))
        ren=dict(files);ren["receipt.jsonX"]=ren.pop("receipt.json");nul=zip_bytes(ren).replace(b"receipt.jsonX",b"receipt.json"+bytes([0]))
        for bad in (duplicate,nul,zip_bytes(files,compression=zipfile.ZIP_BZIP2)):
            with self.assertRaises(ValueError):D.unzip(bad,ident,{**zpin,"digest":D.sha(bad)})
        with self.assertRaises(ValueError):D.unzip(raw,ident,{**zpin,"digest":"0"*64})
    @unittest.skipUnless(os.name=="posix","Linux owned prefix materialization")
    def test_actual_owned_zlib_prefix_rehash_and_tamper(self):
        ident,pin,zpin,source,stage,cwd,files,raw,z=sample()
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d).resolve()/"zlib-dependency";m,receipt=D.prepare(raw,ident,pin,zpin,source,stage,cwd,dest)
            proof=P.verify_materialized(dest,m)
            self.assertEqual(proof["files_verified"],len(z));self.assertFalse(proof["actual_readonly_mount_verified"])
            self.assertFalse(receipt["libpng_build_performed"])
            (dest/"include/zlib.h").write_bytes(b"changed")
            with self.assertRaises(ValueError):P.verify_materialized(dest,m)
if __name__=="__main__":unittest.main()
