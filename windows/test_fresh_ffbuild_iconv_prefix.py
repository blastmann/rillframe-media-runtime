import json
from pathlib import Path
import tempfile
import unittest
import fresh_ffbuild_prefix_bundle as bundle
import fresh_ffbuild_iconv_component as component
import fresh_ffbuild_zlib_prefix_guest as mask
import zlib_proof_boundary as boundary
from test_fresh_ffbuild_prefix_bundle import fixture,digests

class IconvPrefix(unittest.TestCase):
    def fixture(self):
        identity,_,files=fixture()
        ident={k:v for k,v in identity.items() if k not in ("source_artifact_id","source_artifact_sha256","stage_manifest_sha256")}
        pin={"id":identity["source_artifact_id"],"digest":identity["source_artifact_sha256"],"manifest_sha256":identity["stage_manifest_sha256"]}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            raw=bundle.canonical(mask.mount_witness("4 1 0:1 / /opt/ffbuild ro - ext4 /dev/test ro",identity,root,component="libiconv"))
        out={"development-prefix.tar":bundle.pack("libiconv",identity,files,digests(files),0),
             "prefix-mask.json":raw,**{"raw-"+n:files["lib/"+n] for n in component.recipe.ARCHIVES}}
        container={"component_profile":"libiconv_prefix","bind_targets_readonly_rprivate":sorted(("/stage","/evidence","/runner","/opt/ffbuild")),"writable_host_bind_count":0}
        return ident,pin,identity,files,out,container

    def test_raw_exact_prefix(self):
        ident,pin,_,files,out,container=self.fixture()
        r=component.verify_prefix_receipt(ident,pin,out,container)
        self.assertTrue(r["original_ffbuild_prefix_masked_for_libiconv"])
        self.assertEqual(set(r["development_prefix_manifest"]["files"]),set(files))
        self.assertFalse(r["downstream_link_proof_verified"])
        self.assertFalse(r["postprocess_promotion_authorized"])
        self.assertFalse(r["development_prefix_manifest"]["release_authorized"])

    def test_missing_header_fake_pc_cross_run_and_raw_tamper(self):
        ident,pin,identity,files,out,container=self.fixture()
        for invalid in ({k:v for k,v in files.items() if k!="include/libcharset.h"},{**files,"lib/pkgconfig/libiconv.pc":b"synthetic"}):
            with self.assertRaises(ValueError):bundle.pack("libiconv",identity,invalid,digests(invalid),0)
        for bad_pin,bad_out,bad_container in (
            ({**pin,"id":55},out,container),
            (pin,{**out,"raw-libiconv.a":b"changed"},container),
            (pin,{**out,"prefix-mask.json":out["prefix-mask.json"].replace(b"fresh-libiconv-",b"fresh-zlib-")},container),
            (pin,out,{**container,"component_profile":"libiconv"}),
            (pin,out,{**container,"writable_host_bind_count":1})):
            with self.assertRaises(ValueError):component.verify_prefix_receipt(ident if bad_pin==pin else {**ident,"run_id":9},bad_pin,bad_out,bad_container)

    def test_mask_refuses_writable_nonempty_and_nested(self):
        _,_,identity,_,_,_=self.fixture()
        row="4 1 0:1 / /opt/ffbuild ro - ext4 /dev/test ro"
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for bad in (row.replace(" ro "," rw ",1),row+"\n"+row.replace("/opt/ffbuild","/opt/ffbuild/lib")):
                with self.assertRaises(ValueError):mask.mount_witness(bad,identity,root,component="libiconv")
            (root/"opaque").write_bytes(b"x")
            with self.assertRaises(ValueError):mask.mount_witness(row,identity,root,component="libiconv")

if __name__=="__main__":unittest.main()
