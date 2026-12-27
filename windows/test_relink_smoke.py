import unittest
import relink_smoke as r
import fresh_whole_prefix as whole

class RelinkTest(unittest.TestCase):
    def test_exact_modified_source_and_smoke_parser(self):
        raw=b"return FFMPEG_CONFIGURATION;\nreturn FFMPEG_VERSION;"
        self.assertEqual(r.modified_source(raw).count(r.MARKER.encode()),2)
        with self.assertRaises(ValueError):r.modified_source(r.modified_source(raw))
        base=r.parse_smoke(b"api=131074 marker=0 decode=1 eof=1\n",0)
        self.assertFalse(base["modified_marker"])
        self.assertEqual(r.parse_smoke(b"api=131074 marker=1 decode=1 eof=1\n",1)["api_version"],base["api_version"])
        for bad in (b"api=131074 marker=0 decode=1 eof=1",b"api=0 marker=1 decode=1 eof=1",b"api=131074 marker=1 decode=0 eof=1"):
            with self.assertRaises(ValueError):r.parse_smoke(bad,1)
    def test_actual_archive_selection_exact_and_bounded(self):
        materials=[];rows={}
        for i,name in enumerate(sorted(r.FFMPEG_ARCHIVES|{"libgmp.a","libzlib.a"})):
            sha=str(i)*64;role="relink-inputs/opaque_ffbuild_prefix/lib/"+name
            rows[role]={"bytes":1,"sha256":sha};materials.append({"path":"/opt/ffbuild/lib/"+name,"domain":"opaque_ffbuild_prefix","bytes":1,"sha256":sha})
        chosen=r.selected_lgpl_archives({"materials":materials},rows)
        self.assertEqual(set(chosen),r.FFMPEG_ARCHIVES|{"libgmp.a"})
        with self.assertRaises(ValueError):r.selected_lgpl_archives({"materials":materials+materials[:1]},rows)
    def test_gme_positive_and_gpl_negative(self):
        b={"files":{r.GME_ARCHIVE:{"kind":"file","sha256":"a"*64}}}
        self.assertTrue(r.gme_proof(b"Ym2612_Nuked.cpp.obj\n",b,b)["gpl_mame_member_absent"])
        for raw in (b"Ym2612_MAME.cpp.obj\n",b"Ym2612_Nuked.cpp.obj\nYm2612_MAME.cpp.obj\n",b"other.o\n"):
            with self.assertRaises(ValueError):r.gme_proof(raw,b,b)

if __name__=="__main__":unittest.main()
