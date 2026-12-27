"""Offline structural and material fixtures; no Docker or download."""
import copy
import io
import os
from pathlib import Path
import tempfile
import unittest
import warnings
import zipfile
from unittest.mock import patch

import fresh_ffbuild_foundation as f
import fresh_ffbuild_prefix_bundle as p
import fresh_ffbuild_source_stage as s
from test_fresh_ffbuild_prefix_bundle import fixture,digests
from test_fresh_ffbuild_libpng_dependency import sample,zip_bytes
import test_fresh_ffbuild_zlib_component as boundary_tests

def values():
    ident,z,i=fixture()
    lib=z["lib/libz.a"]
    png={n:b"header" for n in f.png.guest.CANONICAL if n.endswith(".h")}
    png.update({"lib/libpng18.a":lib,"lib/pkgconfig/libpng18.pc":b"""prefix=/opt/ffbuild
libdir=/opt/ffbuild/lib
includedir=/opt/ffbuild/include/libpng18
Name: libpng
Version: 1.8.0.git
Requires.private: zlib >= 1.2.8
Libs: -L/opt/ffbuild/lib -lpng18
Cflags: -I/opt/ffbuild/include/libpng18
"""})
    x={n:b"header" for n in p.XZ_DEVELOPMENT if n.endswith(".h")}
    x.update({"lib/liblzma.a":lib,"lib/pkgconfig/liblzma.pc":b"""prefix=/opt/ffbuild
exec_prefix=/opt/ffbuild
libdir=/opt/ffbuild/lib
includedir=/opt/ffbuild/include
Name: liblzma
Description: General purpose data compression library
License: 0BSD
URL: https://tukaani.org/xz/
Version: 5.8.5
Cflags: -I${includedir}
Cflags.private: -DLZMA_API_STATIC
Libs: -L${libdir} -llzma
Libs.private:
"""})
    records=[(p.manifest(n,ident,data,digests(data),0),data) for n,data in (("zlib",z),("libiconv",i),("libpng",png),("xz",x))]
    return ident,records

class Foundation(unittest.TestCase):
    def test_fixed_profile_and_existing_caps(self):
        profile,components,recipes=s.source_profile(s.FOUNDATION_GROUP)
        self.assertEqual(profile,s.PROFILE+(s.LIBPNG_SPEC,s.XZ_SPEC))
        self.assertEqual(components,s.COMPONENTS+(s.LIBPNG_COMPONENT,s.XZ_COMPONENT))
        self.assertEqual(recipes,s.FIXED_COMPONENT_FILES+("libpng_ffbuild_recipe.sh","xz_ffbuild_recipe.sh"))
        self.assertEqual(s.source_profile(),(s.PROFILE,s.COMPONENTS,s.FIXED_COMPONENT_FILES))
        self.assertEqual(s.RAW_CAP,384*1024**2)
        self.assertEqual(s.ART_CAP,192*1024**2)
        self.assertEqual(s.SCRATCH_CAP,1024**3)
        with self.assertRaises(ValueError):s.source_profile("foundation-v1,anything")

    def test_four_component_deterministic_merge(self):
        ident,rows=values()
        m,data=p.merge_foundation(rows,ident)
        self.assertEqual(m["components"],["libiconv","libpng","xz","zlib"])
        self.assertEqual(len(data),31)
        self.assertNotIn("include/png.h",data)
        self.assertNotIn("lib/libpng.a",data)
        self.assertEqual(f.pack_merged(m,data),f.pack_merged(*p.merge_foundation(reversed(rows),ident)))
        self.assertFalse(m["release_authorized"])
        self.assertFalse(m["readonly_mount_verified"])
        for bad in (rows[:-1],rows+[rows[0]],rows[:-1]+[({**rows[-1][0],"identity":{**ident,"run_id":42}},rows[-1][1])]):
            with self.assertRaises(ValueError):p.merge_foundation(bad,ident)
        bad=copy.deepcopy(rows);bad[1][1]["include/iconv.h"]=b"changed"
        with self.assertRaises(ValueError):p.merge_foundation(bad,ident)
        with self.assertRaises(ValueError):f.pack_merged(m,{**data,"include/extra.h":b"x"})
        with patch.object(p,"MAX_PAYLOAD",1):
            with self.assertRaises(ValueError):p.merge_foundation(rows,ident)

    def test_distinct_roles_and_source_id(self):
        ident,_=values();sp={"id":ident["source_artifact_id"]}
        pins={r:{"id":10+n,"digest":"a"*64,"name":f.artifact_name(ident,r)} for n,r in enumerate(f.ROLES)}
        f.check_pins(ident,sp,pins)
        for changes in ({"xz":pins["libpng"]},{"xz":{**pins["xz"],"id":sp["id"]}},
                        {"xz":{**pins["xz"],"id":pins["zlib"]["id"]}},
                        {"xz":{**pins["xz"],"name":"old-candidate"}},
                        {"xz":{**pins["xz"],"id":True}}):
            with self.assertRaises(ValueError):f.check_pins(ident,sp,{**pins,**changes})

    def test_dependent_zip_exact_set_and_bytes(self):
        for role,mod in (("libpng",f.png),("xz",f.xz)):
            files={n:b"x" for n in {**f.DEPENDENT_META,**mod.guest.OUTPUT_LIMITS}}
            raw=zip_bytes(files);self.assertEqual(f.unzip_dependent(raw,{"digest":f.sha(raw)},role),files)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore");dup=zip_bytes(files,("receipt.json",b"x"))
            for bad in (dup,zip_bytes({**files,"extra":b"x"}),zip_bytes(files,compression=zipfile.ZIP_BZIP2)):
                with self.assertRaises(ValueError):f.unzip_dependent(bad,{"digest":f.sha(bad)},role)
            with self.assertRaises(ValueError):f.unzip_dependent(raw,{"digest":"0"*64},role)

    def test_foundation_zlib_revalidates_for_two_distinct_roles(self):
        ident,sp,zp,source,witness,cwd,files,raw,z=sample()
        source={**source,"source_group":s.FOUNDATION_GROUP}
        c=f.zdep.zlib
        published={n:files[n] for n in f.zdep.boundary.ZLIB_PREFIX_LIMITS}
        expected=c.build_receipt(ident,sp,source,published,files["oci-manifest.json"],
             f.sha((cwd/"windows"/c.SCRIPT).read_bytes()),f.intake.load(files["container-boundary.json"]),profile="zlib_prefix",group=s.FOUNDATION_GROUP)
        expected["prefix_runner_files"]=f.zdep.runner_digests(cwd)
        raw=zip_bytes({**files,"source-intake.json":f.canonical(source),"receipt.json":f.canonical(expected)})
        zp={**zp,"digest":f.sha(raw)}
        for role in ("libpng","xz"):
            value,rec=f.zdep.verify(raw,ident,sp,zp,source,witness,cwd,group=s.FOUNDATION_GROUP,dependent=role)
            self.assertEqual(value[1],z)
            self.assertEqual(rec["schema"],"fresh-"+role+"-zlib-dependency-intake-v1")
            self.assertFalse(rec["release_authorized"])
        with self.assertRaises(ValueError):f.zdep.verify(raw,ident,sp,zp,source,witness,cwd,group=s.FOUNDATION_GROUP,dependent="other")
        with self.assertRaises(ValueError):f.zdep.verify(raw,ident,sp,zp,source,witness,cwd)

    def test_foundation_iconv_exact_mask_profile(self):
        b=f.zdep.boundary
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);row,args=boundary_tests.Boundaries().fixture(root)
            mask=root/"empty";mask.mkdir()
            row["Config"].update(Entrypoint=["/usr/bin/python3"],Cmd=["-B","/runner/windows/fresh_ffbuild_iconv_guest.py",args[-1],"capture-prefix-foundation"])
            row["Mounts"].append(dict(Type="bind",Destination="/opt/ffbuild",Source=str(mask.resolve()),RW=False,Propagation="rprivate"))
            self.assertEqual(b.exact_boundary([row],*args,profile="libiconv_prefix_foundation",prefix_root=mask)["component_profile"],"libiconv_prefix_foundation")
            with self.assertRaises(ValueError):b.exact_boundary([row],*args,profile="libiconv_prefix_xz",prefix_root=mask)

    def test_foundation_dependent_boundary_digest(self):
        _,sp,_,_,_,_,files,_,_=sample()
        row=f.intake.load(files["container-boundary.json"])
        digest="a"*64
        for role in ("libpng","xz"):
            actual={**row,"component_profile":role,"expected_dependency_prefix_manifest_sha256":digest}
            f.zdep.check_boundary(actual,sp,component_profile=role,prefix_digest=digest)
            for bad in ({**actual,"network_mode":"bridge"},{**actual,"expected_dependency_prefix_manifest_sha256":"b"*64},
                        {**actual,"writable_host_bind_count":1}):
                with self.assertRaises(ValueError):f.zdep.check_boundary(bad,sp,component_profile=role,prefix_digest=digest)
            with self.assertRaises(ValueError):f.zdep.check_boundary(actual,sp,component_profile=role)

    def test_workflow_opt_in_dag_and_literal_upload_scope(self):
        workflow=Path(__file__).resolve().parent.parent/"docs/experiments/workflows/fresh-ffbuild-source-stage-proof.yml"
        t=workflow.read_text(encoding="utf8")
        self.assertIn("      foundation:\n",t)
        self.assertIn('[[ "$FOUNDATION" == false || ( "$FOUNDATION" == true',t)
        self.assertIn("    needs: [stage, consume, component, iconv-component, libpng-component, xz-component]",t)
        self.assertIn("    needs: [stage, consume, component]\n",t)
        self.assertIn("    needs: [stage, consume, component, iconv-component]\n",t)
        self.assertIn("    if: inputs.foundation\n",t)
        self.assertIn("            fresh-ffbuild-foundation-out/foundation-prefix.tar",t)
        self.assertIn("            fresh-ffbuild-foundation-out/foundation-manifest.json",t)
        self.assertIn("            fresh-ffbuild-foundation-out/receipt.json",t)
        self.assertNotIn("contents: write",t)
        self.assertNotIn("publish_release:",t)

    @unittest.skipUnless(os.name=="posix","Linux owned prefix only")
    def test_owned_merged_prefix_rehash(self):
        ident,rows=values();m,files=p.merge_foundation(rows,ident)
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d).resolve()/"foundation";p._materialize(m,files,dest)
            self.assertEqual(p.verify_materialized(dest,m)["files_verified"],31)
            (dest/"include/libpng18/png.h").write_bytes(b"changed")
            with self.assertRaises(ValueError):p.verify_materialized(dest,m)

if __name__=="__main__":unittest.main()
