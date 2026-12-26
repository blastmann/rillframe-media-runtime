"""Synthetic boundary/identity fixtures; no component build."""
import tempfile
from pathlib import Path
import unittest
import fresh_ffbuild_zlib_component as C
import fresh_ffbuild_zlib_prefix_guest as G
import fresh_ffbuild_prefix_bundle as P
import zlib_proof_boundary as B
import test_fresh_ffbuild_zlib_component as existing
import test_fresh_ffbuild_prefix_bundle as prefix_fixture

class PrefixWiring(unittest.TestCase):
    def test_exact_extra_empty_readonly_mount_only_for_new_profile(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();row,args=existing.Boundaries().fixture(root)
            empty=root/"empty";empty.mkdir()
            mount=dict(Type="bind",Destination="/opt/ffbuild",Source=str(empty),RW=False,Propagation="rprivate")
            row["Mounts"].append(mount)
            value=B.exact_boundary([row],*args,profile="zlib_prefix",prefix_root=empty)
            self.assertEqual(value["bind_targets_readonly_rprivate"],sorted(("/stage","/runner","/evidence","/opt/ffbuild")))
            with self.assertRaises(ValueError):B.exact_boundary([row],*args)
            for key,bad in (("RW",True),("Source",str(root/"stage")),("Propagation","rshared"),("Destination","/other")):
                old=mount[key];mount[key]=bad
                with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="zlib_prefix",prefix_root=empty)
                mount[key]=old
            (empty/"old.a").write_bytes(b"opaque")
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="zlib_prefix",prefix_root=empty)
    def test_guest_fixed_empty_mount_identity_and_nested_mount(self):
        ident,_,_=prefix_fixture.fixture()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            row="12 1 0:1 / /opt/ffbuild ro,relatime - ext4 /dev/root rw"
            witness=G.mount_witness(row,ident,root)
            self.assertEqual(G.validate_mask(P.canonical(witness),ident),witness)
            for bad in (row.replace(" ro,"," rw,"),"",row+"\n"+row,row+"\n"+row.replace("/opt/ffbuild ","/opt/ffbuild/lib ")):
                with self.assertRaises(ValueError):G.mount_witness(bad,ident,root)
            (root/"old.a").write_bytes(b"x")
            with self.assertRaises(ValueError):G.mount_witness(row,ident,root)
    def test_fixed_failure_diagnostics_no_raw_noise(self):
        phases=b"RF_ZLIB_PREFIX_PHASE pre"+bytes([10])+b"RF_ZLIB_PREFIX_PHASE pre_ok"+bytes([10])+b"RF_ZLIB_PREFIX_PHASE recipe"+bytes([10])
        self.assertEqual(G.parse_failure(b"secret path"+bytes([10])+phases),{"status":"OBSERVED","phase":"recipe","reason":None})
        self.assertEqual(G.parse_failure(phases+b"RF_ZLIB_PREFIX_REFUSED recipe secret"+bytes([10]))["status"],"INVALID")
        self.assertEqual(G.parse_failure(phases+b"RF_ZLIB_PREFIX_REFUSED recipe io_enospc"+bytes([10]))["reason"],"io_enospc")
    def test_same_run_prefix_bundle_receipt_with_raw_hash(self):
        identity,z,_=prefix_fixture.fixture();pin={"id":identity["source_artifact_id"],"digest":identity["source_artifact_sha256"],"manifest_sha256":identity["stage_manifest_sha256"]}
        ident={k:v for k,v in identity.items() if k not in ("source_artifact_id","source_artifact_sha256","stage_manifest_sha256")}
        with tempfile.TemporaryDirectory() as d:
            witness=G.mount_witness("12 1 0:1 / /opt/ffbuild ro - ext4 /dev/root rw",identity,Path(d))
        files={n:b"synthetic" for n in B.ZLIB_PREFIX_LIMITS}
        files.update({"libz.a":z["lib/libz.a"],"archive-members.txt":b"a.o\n","archive-architecture.txt":b"a.o: file format pe-x86-64\n",
                      "development-prefix.tar":P.pack("zlib",identity,z,prefix_fixture.digests(z),0),"prefix-mask.json":P.canonical(witness)})
        host={"component_profile":"zlib_prefix","bind_targets_readonly_rprivate":sorted(("/stage","/runner","/evidence","/opt/ffbuild")),"writable_host_bind_count":0}
        source={**identity,"schema":"rillframe-windows-fresh-source-consumer-v1","status":"SOURCE_STAGE_AND_LOCAL_INDEX_VERIFIED_NOT_BUILT",
                "libiconv_authentic_index_reconstruction_verified":True,"libiconv_original_commit_body_and_shallow_available":True,
                "source_stage_unchanged_after_index":True,"source_zip_bytes_verified":True,"source_group_materialized_verified":True}
        receipt=C.build_receipt(ident,pin,source,files,b"oci","a"*64,host,profile="zlib_prefix")
        extended={**source,"source_group":C.intake.stage.LIBPNG_GROUP}
        ext=C.build_receipt(ident,pin,extended,files,b"oci","a"*64,host,profile="zlib_prefix",group=C.intake.stage.LIBPNG_GROUP)
        self.assertEqual(ext["source_group"],C.intake.stage.LIBPNG_GROUP)
        with self.assertRaisesRegex(ValueError,"source group selection mismatch"):
            C.build_receipt(ident,pin,source,files,b"oci","a"*64,host,profile="zlib_prefix",group=C.intake.stage.LIBPNG_GROUP)
        with self.assertRaisesRegex(ValueError,"source group selection mismatch"):
            C.build_receipt(ident,pin,extended,files,b"oci","a"*64,host,profile="zlib_prefix")
        self.assertTrue(receipt["original_ffbuild_prefix_masked_for_zlib"])
        self.assertFalse(receipt["opaque_ffbuild_inputs_replaced"])
        self.assertFalse(receipt["release_authorized"])
        for bad in ({**host,"writable_host_bind_count":1},{**host,"component_profile":"zlib"}):
            with self.assertRaises(ValueError):C.verify_prefix_receipt(ident,pin,files,bad)
        with self.assertRaises(ValueError):C.verify_prefix_receipt({**ident,"run_id":999},pin,files,host)
        with self.assertRaises(ValueError):C.verify_prefix_receipt(ident,pin,{**files,"libz.a":b"wrong"},host)
        with self.assertRaises(ValueError):C.verify_prefix_receipt(ident,pin,{**files,"prefix-mask.json":P.canonical({**witness,"empty":False})},host)
        raw=existing.Boundaries.stream(limits=B.ZLIB_PREFIX_LIMITS)
        self.assertEqual(set(B.parse_output(raw,profile="zlib_prefix")),set(B.ZLIB_PREFIX_LIMITS))
        with self.assertRaises(ValueError):B.parse_output(raw)
if __name__=="__main__":unittest.main()
