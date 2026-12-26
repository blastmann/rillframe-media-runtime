"""Offline XZ container and typed failure fixtures."""
import tempfile
import unittest
from pathlib import Path
import fresh_ffbuild_xz_component as X
import fresh_ffbuild_xz_guest as G
import zlib_proof_boundary as B
import test_fresh_ffbuild_zlib_component as ZB

class XzComponent(unittest.TestCase):
    def test_exact_mount_profile_and_role_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);row,args=ZB.Boundaries().fixture(root)
            prefix=root/"prefix";prefix.mkdir();(prefix/"allowed").write_bytes(b"x")
            digest="c"*64;row["Config"].update(Entrypoint=["/usr/bin/python3"],Cmd=["-B","/runner/windows/fresh_ffbuild_xz_guest.py",args[-1],digest])
            row["Mounts"].append(dict(Type="bind",Destination="/opt/ffbuild",Source=str(prefix.resolve()),RW=False,Propagation="rprivate"))
            self.assertEqual(B.exact_boundary([row],*args,profile="xz",prefix_root=prefix,prefix_digest=digest)["component_profile"],"xz")
            self.assertEqual(B.exact_boundary([row],*args,profile="xz",prefix_root=prefix,prefix_digest=digest)["expected_dependency_prefix_manifest_sha256"],digest)
            for role in ("libpng","libiconv_prefix_xz"):
                with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile=role,prefix_root=prefix,prefix_digest=digest)
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="xz",prefix_root=prefix,prefix_digest="d"*64)
            (prefix/"allowed").unlink()
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="xz",prefix_root=prefix,prefix_digest=digest)
        raw=ZB.Boundaries().stream(limits=B.XZ_LIMITS)
        self.assertEqual(set(B.parse_output(raw,profile="xz")),set(G.OUTPUT_LIMITS))
        with self.assertRaises(ValueError):B.parse_output(raw,profile="libpng")
    def test_actual_recomputed_guest_receipt_and_no_link_promotion(self):
        import test_fresh_ffbuild_libpng_component as L
        import test_fresh_ffbuild_prefix_bundle as F
        import test_fresh_ffbuild_xz_guest as Y
        _,old_args,old=L.fixture();ident,pin,_,_,_,_,runner,_=old_args
        identity,z,i=F.fixture()
        pm,content=G.prefix.merge_base([G.prefix.parse(G.prefix.pack(role,identity,data,F.digests(data),0),role,identity,F.digests(data)) for role,data in (("zlib",z),("libiconv",i))],identity)
        pd=X.sha(X.canonical(pm));witness={"manifest_sha256":pd,"files_verified":len(content),"payload_bytes_verified":sum(map(len,content.values())),"actual_readonly_mount_verified":False,"release_authorized":False}
        source_ids={k:identity[k] for k in ("source_artifact_id","source_artifact_sha256","stage_manifest_sha256")}
        dep={"schema":"fresh-xz-base-dependency-intake-v1","source_group":G.GROUP,**source_ids,"materialized_prefix_manifest_sha256":pd,
             "zlib_dependency":{"schema":"fresh-xz-zlib-dependency-intake-v1","source_group":G.GROUP,**source_ids,
                "raw_zlib_archive_sha256":X.sha(z["lib/libz.a"]),"same_run_dependency_intake_verified":True,"actual_xz_mount_verified":False,
                "xz_build_performed":False,"actual_link_closure_verified":False,"release_authorized":False,"zlib_artifact_id":44,
                "zlib_artifact_sha256":"a"*64,"zlib_candidate_receipt_sha256":"b"*64,"zlib_development_prefix_sha256":"c"*64},
             "iconv_dependency":{"iconv_artifact_id":55,"iconv_artifact_sha256":"d"*64,"iconv_candidate_receipt_sha256":"e"*64,
                "iconv_development_prefix_sha256":"f"*64,"raw_iconv_archive_digests":F.digests(i)},
             "same_run_base_dependency_intake_verified":True,"actual_xz_mount_verified":False,"xz_build_performed":False,
             "actual_link_closure_verified":False,"release_authorized":False}
        m={"recipe_revision":ident["producer_revision"],"entries":[{"path":"sources","role":"sources","kind":"directory","mode":493},
             {"path":"sources/xz","role":"sources","kind":"directory","mode":493}]}
        subset=G.common.selected_entries(m,component="xz");subset_bytes=X.canonical(G.stage.manifest.manifest_from_entries(m["recipe_revision"],subset))
        raw=z["lib/libz.a"];data={n:b"header" for n in G.prefix.XZ_DEVELOPMENT if n.endswith(".h")}
        data.update({"lib/liblzma.a":raw,"lib/pkgconfig/liblzma.pc":Y.pc()})
        files={"raw-liblzma.a":raw,"development-prefix.tar":G.prefix.pack("xz",identity,data,F.digests(data),0)}
        monitor_runner=object.__new__(G.existing.GuestRunner)
        monitor_runner.drained_commands=2;monitor_runner.live_samples=5;monitor_runner.quiescent_samples=4;monitor_runner.peak_allocated_bytes=4096
        r={"schema":"fresh-xz-component-guest-v1","identity":identity,"stage_manifest_sha256":pin["manifest_sha256"],"base_dependency":dep,
           "prefix_mount":{"mount_id":42,"mount_target":"/opt/ffbuild","guest_readonly_mount_observed":True,"prefix_witness":witness},
           "copied_source":{"sha256":X.sha(subset_bytes),"entries":len(subset),"complete_copy_verified":True},"original_recipe_sha256":G.RECIPE_SHA,
           "target_context":old["target_context"],"generator_tools":[{"name":n,"path":"/usr/bin/"+n,"sha256":"a"*64,"version":"tool version"} for n in G.TOOLS],
           "original_recipe_log":old["original_recipe_log"],"scratch_monitor":monitor_runner.monitor_receipt(),"raw_archive":{**X.material(raw),"ordered_members":["a.o"],"coff_amd64_count":1},
           "development_prefix_sha256":X.sha(files["development-prefix.tar"]),"files":{n:X.material(b) for n,b in files.items()},
           **{k:True for k in G.TRUE},**{k:False for k in G.NEGATIVE}}
        files["component-guest.json"]=X.canonical(r)
        args=(ident,pin,dep,pm,witness,m,runner)
        self.assertEqual(X.validate_guest(files,*args)[0],r)
        for bad in ({**r,"target_link_probe_observed":True},{**r,"release_authorized":True},
                    {**r,"scratch_monitor":{**r["scratch_monitor"],"continuous_logical_byte_bound_verified":True}},
                    {**r,"raw_archive":{**r["raw_archive"],"ordered_members":["fake.o"]}},
                    {**r,"prefix_mount":{**r["prefix_mount"],"guest_readonly_mount_observed":False}}):
            with self.assertRaises(ValueError):X.validate_guest({**files,"component-guest.json":X.canonical(bad)},*args)

    def test_typed_diagnostics_no_raw_paths(self):
        raw=b"arbitrary untrusted log\n"+b"RF_FRESH_XZ_PHASE preflight\nRF_FRESH_XZ_PHASE source_verify\nRF_FRESH_XZ_REFUSED source_verify other_value_error\n"
        self.assertEqual(X.failure(raw),{"status":"OBSERVED","phase":"source_verify","reason":"other_value_error"})
        self.assertEqual(X.failure(raw.replace(b"other_value_error",b"arbitrary-secret"))["status"],"INVALID")
        self.assertEqual(X.failure(b"RF_FRESH_XZ_PHASE capture\n")["status"],"INVALID")
if __name__=="__main__":unittest.main()
