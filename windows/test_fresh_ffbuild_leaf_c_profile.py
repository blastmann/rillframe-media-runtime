"""Disconnected exact leaf-C source/install profile, no build/dispatch."""
import unittest
import fresh_ffbuild_source_stage as stage
import fresh_ffbuild_prefix_bundle as prefix

def pc(name):
    common="prefix=/opt/ffbuild\nlibdir=${prefix}/lib\nincludedir=${prefix}/include\n"
    if name=="lcms2":
        return (common+"Name: lcms2\nDescription: LCMS Color Management Library\nVersion: 2.20\nLibs: -L${libdir} -llcms2 -llcms2_fast_float -llcms2_threaded -lm\nCflags: -I${includedir}\n").encode()
    return (common+"exec_prefix=${prefix}\nmodules=1\nName: libXML\nDescription: libXML library version2.\nVersion: 2.16.0\nRequires:\nLibs: -L${libdir} -lxml2 -liconv -lbcrypt -lm\nCflags: -I${includedir}/libxml2 -DLIBXML_STATIC\n").encode()

class LeafC(unittest.TestCase):
    def test_exact_profiles_include_all_enabled_plugins_and_xml_headers(self):
        req,optional,archives=prefix.PROFILES["lcms2"]
        self.assertEqual(archives,{"lib/liblcms2.a","lib/liblcms2_fast_float.a","lib/liblcms2_threaded.a"})
        self.assertEqual(len(req),8);self.assertFalse(optional)
        self.assertEqual(prefix.profile("lcms2",dict.fromkeys(req)),archives)
        for p in archives|{"include/lcms2_fast_float.h","include/lcms2_threaded.h"}:
            with self.assertRaises(ValueError):prefix.profile("lcms2",dict.fromkeys(req-{p}))
        req,optional,archives=prefix.PROFILES["libxml2"]
        self.assertEqual(len(req),48);self.assertFalse(optional)
        self.assertEqual(prefix.profile("libxml2",dict.fromkeys(req)),{"lib/libxml2.a"})
        with self.assertRaises(ValueError):prefix.profile("libxml2",dict.fromkeys(req|{"lib/liblzma.a"}))

    def test_strict_pinned_pkg_config_fields_and_required_plugins(self):
        for name in ("lcms2","libxml2"):
            raw=pc(name);self.assertTrue(prefix.pc_metadata(raw,component=name))
            for bad in (raw.replace(b"Version: ",b"Version: 99."),raw.replace(b"Name: ",b"Name: forged "),raw.replace(b"Description: ",b"Description: forged "),raw.replace(b"Cflags: ",b"Cflags: -I/other "),raw.replace(b"Libs: ",b"Libs: -lopaque "),raw+b"Requires.private: unknown\n"):
                with self.assertRaises(ValueError):prefix.pc_metadata(bad,component=name)
        for flag in (b" -llcms2_fast_float",b" -llcms2_threaded"):
            with self.assertRaises(ValueError):prefix.pc_metadata(pc("lcms2").replace(flag,b""),component="lcms2")
        for flag in (b"-liconv",b"-lbcrypt",b"-DLIBXML_STATIC"):
            with self.assertRaises(ValueError):prefix.pc_metadata(pc("libxml2").replace(flag,b""),component="libxml2")
        for flag in (b" -lz",b" -llzma",b" -licuuc",b" -lws2_32"):
            with self.assertRaises(ValueError):prefix.pc_metadata(pc("libxml2").replace(b" -lm",b" -lm"+flag),component="libxml2")
        with self.assertRaises(ValueError):prefix.pc_metadata(pc("libxml2").replace(b"modules=1",b"modules=0"),component="libxml2")

    def test_no_legacy_or_foundation_profile_expansion(self):
        self.assertNotIn("lcms2",prefix.FOUNDATION_COMPONENTS)
        self.assertNotIn("libxml2",prefix.BASE_COMPONENTS)
        self.assertEqual(stage.source_profile(stage.LEAF_C_GROUP)[1][-1]["required_development_prefix"],["libiconv","zlib"])
        self.assertNotIn("xz",stage.source_profile(stage.LEAF_C_GROUP)[1][-1]["required_development_prefix"])

if __name__=="__main__":unittest.main()
