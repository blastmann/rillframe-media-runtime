"""Synthetic exact two-dependency verifier. No network, Docker or build."""
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import warnings
import zipfile
import fresh_ffbuild_xz_dependency as X
import fresh_ffbuild_prefix_bundle as P
import fresh_ffbuild_iconv_component as I
import fresh_ffbuild_zlib_prefix_guest as G
import test_fresh_ffbuild_libpng_dependency as Z
import test_fresh_ffbuild_prefix_bundle as F

class XzDependency(unittest.TestCase):
    def fixture(self):
        ident,pin,zpin,source,witness,cwd,zfiles,_,z=Z.sample()
        source={**source,"source_group":X.GROUP}
        container=X.intake.load(zfiles["container-boundary.json"])
        zfiles["source-intake.json"]=X.canonical(source)
        zfiles.pop("receipt.json")
        zrec=X.zdep.zlib.build_receipt(ident,pin,source,{n:zfiles[n] for n in X.boundary.ZLIB_PREFIX_LIMITS},
                zfiles["oci-manifest.json"],X.sha((cwd/"windows"/X.zdep.zlib.SCRIPT).read_bytes()),container,profile="zlib_prefix",group=X.GROUP)
        zrec["prefix_runner_files"]=X.zdep.runner_digests(cwd);zfiles["receipt.json"]=X.canonical(zrec)
        zraw=Z.zip_bytes(zfiles);zpin={**zpin,"digest":X.sha(zraw)}
        identity,_,i=F.fixture()
        with tempfile.TemporaryDirectory() as d:
            mask=G.mount_witness("12 1 0:1 / /opt/ffbuild ro - ext4 /dev/root rw",identity,Path(d),component="libiconv")
        selected={n:b"synthetic" for n in X.boundary.ICONV_PREFIX_LIMITS}
        selected.update({"development-prefix.tar":P.pack("libiconv",identity,i,F.digests(i),0),"prefix-mask.json":X.canonical(mask),
                         **{"raw-"+n:i["lib/"+n] for n in I.recipe.ARCHIVES}})
        row={**container,"component_profile":"libiconv_prefix_xz"}
        files={**selected,"source-intake.json":X.canonical(source),"container-boundary.json":X.canonical(row),
               "oci-manifest.json":zfiles["oci-manifest.json"],"stage-post-verify.json":witness}
        guest={"archives":{"synthetic":True},"postprocess_observations":{"synthetic":True}}
        tool={n:I.record(X.zdep.read_runner_file(cwd/"windows"/n,512*1024)) for n in I.RUNNER_FILES+("fresh_ffbuild_prefix_bundle.py","fresh_ffbuild_zlib_prefix_guest.py")}
        files["receipt.json"]=X.canonical(I.build_receipt(ident,pin,source,selected,files,guest,row,tool,capture_prefix=True,group=X.GROUP))
        raw=Z.zip_bytes(files);ipin={"id":777,"name":X.iconv_name(ident),"digest":X.sha(raw)}
        return ident,pin,zpin,ipin,source,witness,cwd,zraw,raw,files,z,i,guest

    def test_verified_receipt_and_output_binding(self):
        ident,pin,zpin,ipin,source,witness,cwd,zraw,raw,files,z,i,guest=self.fixture()
        # Actual existing iconv guest validator has its own tests; this
        # fixture isolates same-run archive wrapper, full recomputed receipt
        # and material binding. No assertion of actual guest acceptance.
        with patch.object(I,"validate_guest",return_value=guest):
            value,rec=X.verify_iconv(raw,ident,pin,ipin,source,witness,{},b"tree",{},cwd,cwd)
            self.assertEqual(value[1],i)
            zv,zrec=X.zdep.verify(zraw,ident,pin,zpin,source,witness,cwd,group=X.GROUP)
            merged,actual=P.merge_base([zv,value],value[0]["identity"])
            self.assertEqual(actual,z|i)
            self.assertFalse(merged["release_authorized"])
            self.assertFalse(zrec["xz_build_performed"])
            for key,value in (("receipt.json",X.canonical({**X.intake.load(files["receipt.json"]),"release_authorized":True})),
                              ("raw-libiconv.a",b"raw mismatch"),("stage-post-verify.json",b"changed"),("source-intake.json",X.canonical({**source,"source_group":"base"}))):
                bad=Z.zip_bytes({**files,key:value})
                with self.assertRaises(ValueError):X.verify_iconv(bad,ident,pin,{**ipin,"digest":X.sha(bad)},source,witness,{},b"tree",{},cwd,cwd)
    def test_actual_current_iconv_monitor_is_required_by_xz_consumer(self):
        ident,pin,_,ipin,source,witness,cwd,_,_,files,*_=self.fixture()
        r=object.__new__(I.guest.GuestRunner)
        r.drained_commands=2;r.live_samples=5;r.quiescent_samples=4;r.peak_allocated_bytes=4096
        monitor=r.monitor_receipt()
        self.assertEqual(I.validate_scratch_monitor(monitor),monitor)
        # Unlike the isolated receipt-wrapper fixture above, use the real
        # current iconv validator. It must reject corrupted quota evidence
        # before accepting a base dependency.
        forged={**monitor,"continuous_logical_byte_bound_verified":True}
        bad=Z.zip_bytes({**files,"component-guest.json":X.canonical({"scratch_monitor":forged})})
        with self.assertRaisesRegex(ValueError,"scratch monitor policy mismatch"):
            X.verify_iconv(bad,ident,pin,{**ipin,"digest":X.sha(bad)},source,witness,{},b"tree",{},cwd,cwd)

    def test_duplicate_nul_unknown_compression_and_wrong_pin(self):
        ident,_,_,ipin,_,_,_,_,raw,files,*_=self.fixture()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore");duplicate=Z.zip_bytes(files,("receipt.json",b"duplicate"))
        ren=dict(files);ren["receipt.jsonX"]=ren.pop("receipt.json");nul=Z.zip_bytes(ren).replace(b"receipt.jsonX",b"receipt.json"+bytes([0]))
        for bad in (duplicate,nul,Z.zip_bytes(files,compression=zipfile.ZIP_BZIP2)):
            with self.assertRaises(ValueError):X.unzip_iconv(bad,ident,{**ipin,"digest":X.sha(bad)})
        with self.assertRaises(ValueError):X.unzip_iconv(raw,ident,{**ipin,"name":"previous"})
if __name__=="__main__":unittest.main()
