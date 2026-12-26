"""Synthetic libpng guest dependency/map/recipe contract; no compiler."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
import fresh_ffbuild_libpng_guest as G
import fresh_ffbuild_prefix_bundle as P
import test_fresh_ffbuild_prefix_bundle as F
from test_archive_compare import archive,record,coff

class GuestContract(unittest.TestCase):
    def archives(self):
        return archive([record(b"png.o/",coff())]),archive([record(b"zutil.o/",coff())])
    def map(self):
        return ("Archive member included to satisfy reference by file (symbol)"+chr(10)+chr(10)+
                G.PNG_ARCHIVE+"(png.o)"+chr(10)+" "*30+"/work/probe.o (png_create_read_struct)"+chr(10)+
                G.Z_ARCHIVE+"(zutil.o)"+chr(10)+" "*30+"/work/probe.o (zlibVersion)"+chr(10)+
                "Discarded input sections"+chr(10)+"Linker script and memory map"+chr(10)+
                "LOAD /work/probe.o"+chr(10)+"LOAD "+G.PNG_ARCHIVE+chr(10)+"LOAD "+G.Z_ARCHIVE+
                chr(10)+"LOAD /opt/ct-ng/target/lib/libm.a"+chr(10)+"LOAD dll stuff"+chr(10)).encode()
    def test_real_component_paths_required(self):
        png,z=self.archives();raw=self.map();m=G.link_map(raw,png,z)
        self.assertEqual(m["libpng_selected_members"],["png.o"])
        self.assertEqual(m["zlib_selected_members"],["zutil.o"])
        self.assertFalse(m["complete_link_closure_verified"])
        row=(G.PNG_ARCHIVE+"(png.o)"+chr(10)+" "*30+"/work/probe.o (png_create_read_struct)"+chr(10)).encode()
        discarded=raw.replace(row,b"").replace(b"Discarded input sections",b"Discarded input sections"+bytes([10])+row)
        cause_only=raw.replace(row,("/opt/ct-ng/lib/libother.a(other.o)"+chr(10)+" "*30+G.PNG_ARCHIVE+"(png.o) (symbol)"+chr(10)).encode())
        alias=raw.replace(G.PNG_ARCHIVE.encode(),G.PNG_ARCHIVE.replace("/lib/","/lib/../lib/").encode())
        for bad in (raw.replace(G.Z_ARCHIVE.encode(),b"/usr/lib/libz.a"),raw.replace(b"zutil.o",b"fake.o"),
                    raw.replace(row,b""),discarded,cause_only,alias,raw+b"LOAD /opt/ffbuild/lib/opaque.a"+bytes([10]),
                    raw.replace(b"Archive member included to satisfy reference by file (symbol)",b"Other section"),
                    raw.replace(b" "*30+b"/work/probe.o (zlibVersion)",b"bad wrapped cause"),
                    raw+b"Discarded input sections"+bytes([10])+b"LOAD "+G.PNG_ARCHIVE.encode()+bytes([10]),
                    raw+b"Linker script and memory map"+bytes([10])):
            with self.assertRaises(ValueError):G.link_map(bad,png,z)
        duplicate=archive([record(b"png.o/",coff()),record(b"png.o/",coff())])
        with self.assertRaises(ValueError):G.link_map(raw,duplicate,z)
    def test_probe_raw_archive_byte_binding(self):
        png,z=self.archives();self.assertEqual(G.bind_probe_inputs(png,png,z,G.sha(z))["libpng18.a"],G.sha(png))
        with self.assertRaises(ValueError):G.bind_probe_inputs(png,png+b"x",z,G.sha(z))
        with self.assertRaises(ValueError):G.bind_probe_inputs(png,png,z+b"x",G.sha(z))
    def test_exact_zlib_discovery(self):
        r=Mock();tool={"name":"pkg-config","path":"/usr/bin/pkgconf","sha256":"a"*64,"version":"1"}
        values=[b"1.4.0.1-motley\n",b"/opt/ffbuild/lib/pkgconfig\n",b"-I/opt/ffbuild/include -L/opt/ffbuild/lib -lz\n"]
        r.run.side_effect=values
        self.assertEqual(G.pkg_probe(r,Path("synthetic"),tool)["version"],"1.4.0.1-motley")
        for bad in (b"/usr/lib/pkgconfig",b"/opt/ffbuild/lib/pkgconfig/other"):
            r.run.side_effect=[values[0],bad,values[2]]
            with self.assertRaises(ValueError):G.pkg_probe(r,Path("synthetic"),tool)
        r.run.side_effect=[values[0],values[1],values[2]+b" -L/usr/lib"]
        with self.assertRaises(ValueError):G.pkg_probe(r,Path("synthetic"),tool)
    def test_exact_dependency_identity(self):
        ident,z,_=F.fixture();m={"schema":"fresh-ffbuild-zlib-dependency-prefix-v1","identity":ident,"components":["zlib"],"files":{"lib/libz.a":P.record(z["lib/libz.a"])},
            "readonly_mount_verified":False,"downstream_component_link_proof_verified":False,"release_authorized":False}
        digest=G.sha(G.canonical(m))
        d={"schema":"fresh-libpng-zlib-dependency-intake-v1","source_group":G.stage.LIBPNG_GROUP,"same_run_dependency_intake_verified":True,
           "actual_libpng_mount_verified":False,"libpng_build_performed":False,"actual_link_closure_verified":False,"release_authorized":False,
           "source_artifact_id":ident["source_artifact_id"],"source_artifact_sha256":ident["source_artifact_sha256"],
           "stage_manifest_sha256":ident["stage_manifest_sha256"],"materialized_prefix_manifest_sha256":digest,
           "raw_zlib_archive_sha256":P.sha(z["lib/libz.a"]),"zlib_artifact_id":44,
           "zlib_artifact_sha256":"a"*64,"zlib_candidate_receipt_sha256":"b"*64,"zlib_development_prefix_sha256":"c"*64}
        self.assertEqual(G.dependency_identity(d,m,digest,ident["stage_manifest_sha256"],ident["producer_revision"]),ident)
        for bad in ({**d,"source_group":"base"},{**d,"source_artifact_id":999},{**d,"raw_zlib_archive_sha256":"0"*64},{**d,"actual_link_closure_verified":True}):
            with self.assertRaises(ValueError):G.dependency_identity(bad,m,digest,ident["stage_manifest_sha256"],ident["producer_revision"])
    def test_recipe_trace_only_fixed_category(self):
        self.assertEqual(G.recipe_step(b"+ ./autogen.sh"+bytes([10])+b"+ ./configure --secret"+bytes([10])),"CONFIGURE")
        self.assertEqual(G.recipe_step(b"+ make -j2"+bytes([10])+b"+ make install DESTDIR=/private"+bytes([10])),"INSTALL")
        self.assertEqual(G.recipe_step(b"arbitrary secret path"),"NOT_OBSERVED")
    def test_generator_version_perl_blank_first_line_and_strict_bounds(self):
        raw=b"\nThis is perl 5, version 42, subversion 3 (v5.42.3) built for x86_64-linux-gnu-thread-multi\n\nCopyright\n"
        self.assertEqual(raw.decode().splitlines()[0],"")  # old gate RED
        self.assertTrue(G.generator_version(raw,"perl").startswith("This is perl 5"))
        self.assertEqual(G.generator_version(b"GNU Make 4.4.1\n","make"),"GNU Make 4.4.1")
        for bad in (b"",b"\n \t\r\n",b"\n\x01bad\n",b"\n\xff",b"\n"+b"x"*513):
            with self.assertRaisesRegex(ValueError,"generator version perl") as cm:G.generator_version(bad,"perl")
            self.assertEqual(G.reason(cm.exception),"generator_version_perl")
        with self.assertRaises(ValueError):G.generator_version(raw,"unreviewed")

    def test_exact_recipe_pin(self):
        p=Path(__file__).parent/"libpng_ffbuild_recipe.sh"
        self.assertEqual(G.sha(p.read_bytes()),G.RECIPE_SHA)
        self.assertIn(b"./autogen.sh",p.read_bytes())
        self.assertIn(b'export CPPFLAGS="$CPPFLAGS -I$FFBUILD_PREFIX/include"',p.read_bytes())
        self.assertIn(b"make install DESTDIR=",p.read_bytes())
if __name__=="__main__":unittest.main()
