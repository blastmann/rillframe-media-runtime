"""Synthetic actual-profile host validation, no source/compiler execution."""
import io
from pathlib import Path
import tempfile
import unittest
import fresh_ffbuild_libpng_component as H
import fresh_ffbuild_libpng_guest as G
import fresh_ffbuild_iconv_recipe as T
import fresh_ffbuild_prefix_bundle as P
import zlib_proof_boundary as B
import test_fresh_ffbuild_zlib_component as Z
import test_fresh_ffbuild_prefix_bundle as F
import test_fresh_ffbuild_libpng_guest as GT

def fixture():
    identity,z,_=F.fixture()
    ident={k:v for k,v in identity.items() if k not in ("source_artifact_id","source_artifact_sha256","stage_manifest_sha256")}
    pin={"id":identity["source_artifact_id"],"digest":identity["source_artifact_sha256"],"manifest_sha256":identity["stage_manifest_sha256"]}
    pm={"schema":"fresh-ffbuild-zlib-dependency-prefix-v1","identity":identity,"components":["zlib"],"files":{n:P.record(b) for n,b in z.items()},
        "readonly_mount_verified":False,"downstream_component_link_proof_verified":False,"release_authorized":False}
    dep={"schema":"fresh-libpng-zlib-dependency-intake-v1","source_group":G.stage.LIBPNG_GROUP,"source_artifact_id":pin["id"],
         "source_artifact_sha256":pin["digest"],"stage_manifest_sha256":pin["manifest_sha256"],"same_run_dependency_intake_verified":True,
         "actual_libpng_mount_verified":False,"libpng_build_performed":False,"actual_link_closure_verified":False,"release_authorized":False,
         "zlib_artifact_id":44,"zlib_artifact_sha256":"1"*64,"zlib_candidate_receipt_sha256":"2"*64,
         "zlib_development_prefix_sha256":"3"*64,"raw_zlib_archive_sha256":H.sha(z["lib/libz.a"]),
         "materialized_prefix_manifest_sha256":H.sha(H.canonical(pm))}
    witness={"manifest_sha256":H.sha(H.canonical(pm)),"files_verified":len(z),"payload_bytes_verified":sum(map(len,z.values())),
             "actual_readonly_mount_verified":False,"release_authorized":False}
    png_raw,zraw=GT.GuestContract().archives()
    # Map parser requires the exact selected zlib member name; use a
    # synthetic approved prefix archive with that same actual raw payload.
    z["lib/libz.a"]=zraw;pm["files"]["lib/libz.a"]=P.record(zraw);dep["raw_zlib_archive_sha256"]=H.sha(zraw)
    dep["materialized_prefix_manifest_sha256"]=H.sha(H.canonical(pm))
    witness={"manifest_sha256":dep["materialized_prefix_manifest_sha256"],"files_verified":len(z),"payload_bytes_verified":sum(map(len,z.values())),
             "actual_readonly_mount_verified":False,"release_authorized":False}
    pc=("prefix=/opt/ffbuild\nexec_prefix=${prefix}\nlibdir=${exec_prefix}/lib\nincludedir=${prefix}/include/libpng18\n"
        "Name: libpng\nDescription: Loads and saves PNG files\nVersion: 1.8.0.git\nRequires.private: zlib >= 1.2.8\n"
        "Libs: -L${libdir} -lpng18\nLibs.private: -lm -lz\nCflags: -I${includedir}\n").encode()
    files={"png.h":b"h","pngconf.h":b"c","pnglibconf.h":b"lc","raw-libpng18.a":png_raw,"libpng18.pc":pc,
           "probe-link.map":GT.GuestContract().map(),"probe-link.trace":(G.PNG_ARCHIVE+chr(10)+G.Z_ARCHIVE+chr(10)).encode()}
    m={"recipe_revision":ident["producer_revision"],"entries":[{"path":"sources","role":"sources","kind":"directory","mode":493},
        {"path":"sources/libpng","role":"sources","kind":"directory","mode":493}]}
    subset=H.canonical(G.stage.manifest.manifest_from_entries(m["recipe_revision"],G.selected_entries(m)))
    runner=Path(__file__).resolve().parent.parent
    upstream=(runner/"windows/fresh_ffbuild_iconv_run_stage.sh.txt").read_bytes()
    image={**T.IMAGE_FIELDS,**{k:v for k,v in T.IMAGE_FLAG_SELECTION.items() if v is not None}}
    flags=T.project_flags(image,upstream)
    records=[{"name":T.PREFIX+n,"path":"/opt/ct-ng/bin/"+T.PREFIX+n,"sha256":T.KNOWN_TOOLS.get(n,"a"*64),"version":"tool version"} for n in T.TARGET_TOOLS]
    context={"selected_target_environment":T.fixed_target_env(flags),"target_tool_records":records,"flag_projection":flags,"historical_environment_verified":False}
    generators=[{"name":n,"path":"/usr/bin/"+n,"sha256":"b"*64,"version":"tool version"} for n in G.TOOL_NAMES]
    receipt={"schema":"fresh-libpng-component-guest-v1","identity":identity,"stage_manifest_sha256":pin["manifest_sha256"],
             "zlib_dependency":dep,"prefix_mount":{"mount_id":42,"mount_target":"/opt/ffbuild","guest_readonly_mount_observed":True,"prefix_witness":witness},
             "copied_source":{"sha256":H.sha(subset),"entries":len(G.selected_entries(m)),"complete_copy_verified":True},
             "original_recipe_sha256":G.RECIPE_SHA,"original_recipe_log":{"stdout":{"bytes":0,"sha256":H.sha(b"")},"stderr":{"bytes":0,"sha256":H.sha(b"")},"exit_code":0},
             "target_context":context,"generator_tools":generators,"zlib_pkgconfig_discovery":{"version":"1.4.0.1-motley","pcfiledir":"/opt/ffbuild/lib/pkgconfig",
                 "flags":["-I/opt/ffbuild/include","-L/opt/ffbuild/lib","-lz"],"tool":generators[-1]},
             "installed_development_observation":{"canonical_files":{n:H.material(files[f]) for n,f in G.CANONICAL.items()},
                 "observed_relative_aliases":{"include/png.h":"libpng18/png.h"},"excluded_install_entries":1,"ordinary_amd64_archive_members":1,
                 "alias_promotion_authorized":False},
             "probe_source_sha256":H.sha(G.PROBE),"probe_link_map":G.link_map(files["probe-link.map"],png_raw,zraw),
             "probe_link_trace":H.material(files["probe-link.trace"]),"probe_pe_sha256":"d"*64,"probe_pe_format":"pei-x86-64",
             "files":{n:H.material(b) for n,b in files.items()},**{k:True for k in H.TRUE},**{k:False for k in G.NEGATIVE}}
    files["component-guest.json"]=H.canonical(receipt)
    return files,(ident,pin,dep,pm,witness,m,runner,zraw),receipt

class HostProof(unittest.TestCase):
    def test_exact_nonempty_dependency_mount_profile(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();row,args=Z.Boundaries().fixture(root)
            p=root/"prefix";p.mkdir();(p/"libz.a").write_bytes(b"fixture")
            row["Config"]["Entrypoint"]=["/usr/bin/python3"]
            row["Config"]["Cmd"]=["-B","/runner/windows/fresh_ffbuild_libpng_guest.py",args[-1],"d"*64]
            row["Mounts"].append(dict(Type="bind",Destination="/opt/ffbuild",Source=str(p),RW=False,Propagation="rprivate"))
            result=B.exact_boundary([row],*args,profile="libpng",prefix_root=p,prefix_digest="d"*64)
            self.assertEqual(result["expected_dependency_prefix_manifest_sha256"],"d"*64)
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="zlib_prefix",prefix_root=p)
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="libpng",prefix_root=p,prefix_digest="e"*64)
            row["Mounts"][-1]["RW"]=True
            with self.assertRaises(ValueError):B.exact_boundary([row],*args,profile="libpng",prefix_root=p,prefix_digest="d"*64)
    def test_host_recomputes_actual_link_map_archive_and_guest_fields(self):
        files,args,rec=fixture()
        self.assertEqual(H.validate_guest(files,*args),rec)
        for changed in ({**rec,"release_authorized":True},{**rec,"probe_input_bytes_unchanged":False},
                        {**rec,"probe_link_map":{**rec["probe_link_map"],"zlib_selected_members":["fake.o"]}},
                        {**rec,"installed_development_observation":{**rec["installed_development_observation"],"observed_relative_aliases":{"include/png.h":"../bad"}}}):
            with self.assertRaises(ValueError):H.validate_guest({**files,"component-guest.json":H.canonical(changed)},*args)
        bad={**files,"probe-link.trace":(G.PNG_ARCHIVE+chr(10)).encode()}
        altered={**rec,"probe_link_trace":H.material(bad["probe-link.trace"]),"files":{n:H.material(x) for n,x in bad.items() if n!="component-guest.json"}}
        bad["component-guest.json"]=H.canonical(altered)
        with self.assertRaises(ValueError):H.validate_guest(bad,*args)
    def test_fixed_outputs_and_safe_diagnostic(self):
        self.assertEqual(B.LIBPNG_LIMITS,G.OUTPUT_LIMITS)
        raw=Z.Boundaries.stream(limits=B.LIBPNG_LIMITS)
        self.assertEqual(set(B.parse_output(raw,profile="libpng")),set(G.OUTPUT_LIMITS))
        with self.assertRaises(ValueError):B.parse_output(raw,profile="zlib_prefix")
        data=b"secret"+bytes([10])+b"RF_FRESH_LIBPNG_PHASE preflight"+bytes([10])+b"RF_FRESH_LIBPNG_REFUSED preflight io_enospc"+bytes([10])
        self.assertEqual(H.safe_failure(data)["reason"],"io_enospc")
        self.assertEqual(H.safe_failure(data.replace(b"io_enospc",b"private"))["status"],"INVALID")
if __name__=="__main__":unittest.main()
