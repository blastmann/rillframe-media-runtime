import unittest
from pathlib import Path
from unittest.mock import patch
import fresh_ffbuild_xz_guest as G
import fresh_ffbuild_prefix_bundle as P
import test_fresh_ffbuild_prefix_bundle as F

def pc():
    return b"""prefix=/opt/ffbuild
exec_prefix=${prefix}
libdir=${exec_prefix}/lib
includedir=${prefix}/include
Name: liblzma
Description: General purpose data compression library
License: 0BSD
URL: https://tukaani.org/xz/
Version: 5.8.5
Cflags: -I${includedir}
Cflags.private: -DLZMA_API_STATIC
Libs: -L${libdir} -llzma
Libs.private:
"""
class XzGuest(unittest.TestCase):
    def test_exact_pc_and_17_dev_paths(self):
        ident,z,i=F.fixture()
        data={n:b"header" for n in P.XZ_DEVELOPMENT if n.endswith(".h")}
        data.update({"lib/liblzma.a":z["lib/libz.a"],"lib/pkgconfig/liblzma.pc":pc()})
        self.assertEqual(len(data),17)
        raw=P.pack("xz",ident,data,F.digests(data),0)
        self.assertEqual(P.parse(raw,"xz",ident,F.digests(data))[1],data)
        for bad in (pc().replace(b"0BSD",b"other"),pc().replace(b"-DLZMA_API_STATIC",b"-DOTHER"),pc()+b"Libs: -lbad\n",
                    pc().replace(b"Libs.private:",b"Libs.private: -L/usr/lib"),pc().replace(b"/opt/ffbuild",b"/usr")):
            with self.assertRaises(ValueError):P.pc_metadata(bad,component="xz")
        with self.assertRaises(ValueError):P.pack("xz",ident,{k:v for k,v in data.items() if k!="include/lzma/vli.h"},F.digests(data),0)

    def test_merged_base_mount_same_existing_profile(self):
        ident,z,i=F.fixture();validated=[]
        for c,data in (("zlib",z),("libiconv",i)):
            validated.append(P.parse(P.pack(c,ident,data,F.digests(data),0),c,ident,F.digests(data)))
        m,_=P.merge_base(validated,ident)
        witness={"manifest_sha256":P.sha(P.canonical(m)),"files_verified":len(z|i),"payload_bytes_verified":sum(map(len,(z|i).values())),"actual_readonly_mount_verified":False,"release_authorized":False}
        row="12 1 0:1 / /opt/ffbuild ro - ext4 /dev/root ro"
        with patch.object(P,"verify_materialized",return_value=witness):
            self.assertTrue(G.common.prefix_mount(row,Path("synthetic"),m,base=True)["guest_readonly_mount_observed"])
            with self.assertRaises(ValueError):G.common.prefix_mount(row,Path("synthetic"),m)
            with self.assertRaises(ValueError):G.common.prefix_mount(row.replace(" ro "," rw ",1),Path("synthetic"),m,base=True)
    def test_exact_recipe_version_and_negative_link_claim(self):
        self.assertEqual(G.sha((Path(__file__).parent/"xz_ffbuild_recipe.sh").read_bytes()),G.RECIPE_SHA)
        self.assertFalse("actual_link_closure_verified" in G.TRUE)
        self.assertIn("target_link_probe_observed",G.NEGATIVE)
        self.assertIn("xz_archive_iconv_dependency_linked_verified",G.NEGATIVE)
if __name__=="__main__":unittest.main()
