import io
import os
from pathlib import Path
import tempfile
import unittest
import tarfile
from test_archive_compare import archive,record,coff
import fresh_ffbuild_prefix_bundle as bundle

def fixture():
    h="a"*40
    ident={"producer_revision":h,"producer_ref":bundle.stage.PRODUCER_REF,"candidate_version":"0.3.0",
           "run_id":1,"run_attempt":1,"source_stage_artifact_name":"rillframe-media-windows-source-stage-0.3.0-"+h,
           "source_artifact_id":2,"source_artifact_sha256":"b"*64,"stage_manifest_sha256":"c"*64}
    lib=archive([record(b"a.o/",coff())])
    pc="""prefix=/opt/ffbuild
exec_prefix=${prefix}
libdir=${exec_prefix}/lib
sharedlibdir=${libdir}
includedir=${prefix}/include
Name: zlib
Description: zlib compression library
Version: 1.4.0.1-motley
License: Zlib

Requires:
Libs: -L${libdir} -L${sharedlibdir} -lz
Cflags: -I${includedir}
""".encode()
    z={"include/zlib.h":b"header","include/zconf.h":b"config","lib/libz.a":lib,"lib/pkgconfig/zlib.pc":pc}
    i={"include/iconv.h":b"header","include/libcharset.h":b"charset","include/localcharset.h":b"local","lib/libiconv.a":lib,"lib/libcharset.a":lib}
    return ident,z,i
def digests(data):return {k:bundle.sha(v) for k,v in data.items() if k.endswith(".a")}
class PrefixProof(unittest.TestCase):
    def test_deterministic_same_run_prefix(self):
        ident,z,i=fixture()
        verified=[]
        for n,data in (("zlib",z),("libiconv",i)):
            p=bundle.pack(n,ident,data,digests(data),2)
            self.assertEqual(p,bundle.pack(n,ident,data,digests(data),2))
            m,f=bundle.parse(p,n,ident,digests(data));self.assertEqual(f,data)
            self.assertFalse(m["release_authorized"]);verified.append((m,f))
        merged,files=bundle.merge_base(verified,ident)
        self.assertEqual(files,z|i);self.assertFalse(merged["readonly_mount_verified"])
    def test_exact_path_archive_identity_refused(self):
        ident,z,_=fixture()
        for data in ({**z,"../evil":b"x"},{**z,"include/extra.h":b"x"},{**z,"bin/z.exe":b"x"},
                     {k:v for k,v in z.items() if k!="include/zconf.h"}):
            with self.assertRaises(ValueError):bundle.pack("zlib",ident,data,digests(data),0)
        with self.assertRaises(ValueError):bundle.pack("zlib",ident,z,{"lib/libz.a":"0"*64},0)
    def test_pkg_config_refuses_escape_unknown_flag_and_duplicates(self):
        _,z,_=fixture();p=z["lib/pkgconfig/zlib.pc"]
        self.assertTrue(bundle.pc_metadata(p,component="zlib"))
        for bad in (p.replace(b"/opt/ffbuild",b"/opt/ffbuild/../hidden"),p+b"\nLibs: -lx\n",
                    p.replace(b"-lz",b"-L/usr/lib -lz"),p.replace(b"-lz",b"-include /etc/passwd"),
                    p.replace(b"${prefix}/include",b"${missing}"),p.replace(b"-lz",b"$(echo)")):
            with self.assertRaises(ValueError):bundle.pc_metadata(bad,component="zlib")
    def test_pinned_zlib_license_field_only_exact_component_template(self):
        ident,z,_=fixture();pc=z["lib/pkgconfig/zlib.pc"]
        # Previous generic field allowlist rejects the real pinned template.
        with self.assertRaisesRegex(ValueError,"unknown or duplicate pkg-config field"):
            bundle.pc_metadata(pc)
        self.assertTrue(bundle.pc_metadata(pc,component="zlib"))
        raw=bundle.pack("zlib",ident,z,digests(z),0)
        self.assertEqual(bundle.parse(raw,"zlib",ident,digests(z))[1],z)
        for bad in (pc.replace(b"License: Zlib",b"License: other"),pc.replace(b"License: Zlib",b""),
                    pc.replace(b"1.4.0.1-motley",b"1.3.1"),pc.replace(b"Name: zlib",b"Name: other"),
                    pc.replace(b"License: Zlib",b"License: Zlib"+bytes([10])+b"URL: https://example.invalid"),
                    pc.replace(b"/include",b"/different"),pc.replace(b"-lz",b"-lother")):
            with self.assertRaises(ValueError):bundle.pc_metadata(bad,component="zlib")
        with self.assertRaises(ValueError):bundle.pc_metadata(pc,component="libiconv")
    def test_same_run_and_archive_tamper_refused(self):
        ident,z,_=fixture();raw=bundle.pack("zlib",ident,z,digests(z),0)
        wrong={**ident,"run_id":99}
        with self.assertRaises(ValueError):bundle.parse(raw,"zlib",wrong,digests(z))
        with self.assertRaises(ValueError):bundle.parse(raw+b"X"*512,"zlib",ident,digests(z))
        # Bounded canonical parser must refuse archive member byte change.
        changed=bytearray(raw);pos=raw.find(b"header");changed[pos]=ord("H")
        with self.assertRaises(ValueError):bundle.parse(bytes(changed),"zlib",ident,digests(z))
    def test_unapproved_post_roles_and_duplicate_components_refused(self):
        ident,z,i=fixture()
        zs=bundle.parse(bundle.pack("zlib",ident,z,digests(z),0),"zlib",ident,digests(z))
        iv=bundle.parse(bundle.pack("libiconv",ident,i,digests(i),0),"libiconv",ident,digests(i))
        with self.assertRaises(ValueError):bundle.merge_base([zs,zs],ident)
        with self.assertRaises(ValueError):bundle.merge_base([zs,({**iv[0],"archive_role":"observed_postprocess"},iv[1])],ident)
@unittest.skipUnless(os.name=="posix","Linux owned-prefix runtime only")
class PrefixLinux(unittest.TestCase):
    def write_tree(self,root,files):
        root.mkdir()
        for n,b in files.items():
            p=root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b);p.chmod(0o644)
    def test_real_capture_merge_materialize_rehash(self):
        ident,z,i=fixture()
        with tempfile.TemporaryDirectory(prefix="fresh-prefix-test-") as d:
            root=Path(d).resolve();validated=[]
            for name,files in (("zlib",z),("libiconv",i)):
                prefix=root/name;self.write_tree(prefix,files)
                (prefix/"bin").mkdir();(prefix/"bin/tool.exe").write_bytes(b"excluded");(prefix/"bin/tool.exe").chmod(0o755)
                got,excluded=bundle.capture(prefix,name)
                self.assertEqual(got,files);self.assertEqual(excluded,1)
                validated.append(bundle.parse(bundle.pack(name,ident,got,digests(files),excluded),name,ident,digests(files)))
            dst=root/"merged";m=bundle.materialize_base(validated,ident,dst)
            checked=bundle.verify_materialized_base(dst,m)
            self.assertEqual(checked["files_verified"],len(z|i))
            self.assertEqual(checked["payload_bytes_verified"],sum(map(len,(z|i).values())))
            self.assertFalse(checked["actual_readonly_mount_verified"])
            (dst/"include/zlib.h").write_bytes(b"Header")
            with self.assertRaises(ValueError):bundle.verify_materialized_base(dst,m)
    def test_capture_refuses_symlink_hardlink_extra_and_mode(self):
        _,z,_=fixture()
        with tempfile.TemporaryDirectory(prefix="fresh-prefix-test-") as d:
            root=Path(d).resolve()
            for kind in ("symlink","hardlink","extra","mode"):
                prefix=root/kind;self.write_tree(prefix,z);p=prefix/"include/zlib.h"
                if kind=="symlink":
                    p.unlink();p.symlink_to("zconf.h")
                elif kind=="hardlink":
                    p.unlink();os.link(prefix/"include/zconf.h",p)
                elif kind=="extra":
                    (prefix/"include/unknown.h").write_bytes(b"extra")
                else:p.chmod(0o755)
                with self.assertRaises((ValueError,OSError)):bundle.capture(prefix,"zlib")
    def test_merge_reverify_refuses_extra_link_and_existing_destination(self):
        ident,z,i=fixture()
        validated=[bundle.parse(bundle.pack(n,ident,f,digests(f),0),n,ident,digests(f)) for n,f in (("zlib",z),("libiconv",i))]
        with tempfile.TemporaryDirectory(prefix="fresh-prefix-test-") as d:
            root=Path(d).resolve()
            for kind in ("extra","symlink","hardlink"):
                dst=root/kind;m=bundle.materialize_base(validated,ident,dst)
                with self.assertRaises(ValueError):bundle.materialize_base(validated,ident,dst)
                p=dst/"include/zlib.h"
                if kind=="extra":(dst/"include/unknown.h").write_bytes(b"extra")
                elif kind=="symlink":p.unlink();p.symlink_to("zconf.h")
                else:p.unlink();os.link(dst/"include/zconf.h",p)
                with self.assertRaises((ValueError,OSError)):bundle.verify_materialized_base(dst,m)
if __name__=="__main__":unittest.main()
