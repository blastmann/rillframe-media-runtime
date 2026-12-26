import hashlib
import io
from pathlib import Path
import tempfile
import tarfile
import unittest
import copy
from test_archive_compare import archive,record,coff
import libiconv_recipe_segments as segment
import libiconv_recipe_result as result
import libiconv_recipe_boundary as boundary

class RecipeProofTests(unittest.TestCase):
    def test_exact_suffix_and_outer_block(self):
        here=Path(__file__).parent
        raw=(here/"libiconv_ffbuild_recipe.sh").read_bytes()
        suffix,wrapper=segment.recipe_suffix(raw)
        self.assertIn(b'./configure "${myconf[@]}"',suffix)
        self.assertIn(b'make install DESTDIR="$FFBUILD_DESTDIR"',suffix)
        self.assertNotIn(b"autogen",wrapper)
        with self.assertRaises(ValueError):segment.recipe_suffix(raw+b"\n")
        outer=(here/"zlib_ffbuild_run_stage.sh.txt").read_bytes()
        block=segment.postprocess_projection(outer)
        self.assertEqual(hashlib.sha256(block).hexdigest(),segment.BLOCK_SHA)
        self.assertNotIn(b"rm -rf",block)
        with self.assertRaises(ValueError):segment.postprocess_projection(outer+b"x")
    def test_install_exact_two_archive_scope(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);lib=p/"opt/ffbuild/lib";lib.mkdir(parents=True)
            for n in segment.ARCHIVES:(lib/n).write_bytes(b"dummy")
            segment.validate_install(p)
            (lib/"unexpected.a").write_bytes(b"extra")
            with self.assertRaises(ValueError):segment.validate_install(p)
            (lib/"unexpected.a").unlink();(lib/"unexpected.dll.a").write_bytes(b"import")
            with self.assertRaises(ValueError):segment.validate_install(p)
    def test_ar_metadata_and_non_amd64_rejected(self):
        valid=record(b"a.o/",coff())
        self.assertEqual(result.members(archive([valid])),["a.o"])
        index0=record(b"/",b"\0"*4)
        table=record(b"//",b"long_member_name.o/\n",None,None,None,None)
        malformed=[
            archive([record(b"a.o/",coff(machine=0x14c))]),
            archive([record(b"a.o/",b"\x64\x86"+b"\0"*18)]),
            archive([record(b"a.o/",b"\0\0\xff\xff\0\0\x64\x86"+b"\0"*48)]),
            archive([record(b"a.o/",coff(),mode=0o120777)]),
            b"!<arch>\n"+index0+index0+valid,
            b"!<arch>\n"+table+index0+valid,
            b"!<arch>\n"+valid+index0,
        ]
        for raw in malformed:
            with self.subTest(raw=raw[:50]),self.assertRaises(ValueError):result.members(raw)
    def test_target_context_exact(self):
        env={**segment.TARGET_FIXED_ENV,"CXXFLAGS":""}
        rows=[{"name":segment.PREFIX+t,"path":"/opt/ct-ng/bin/"+segment.PREFIX+t,
               "sha256":segment.KNOWN_TOOLS.get(t,"a"*64),"version":"version fixture"}
              for t in segment.TARGET_TOOLS]
        ctx={"historical_environment_verified":False,"selected_target_environment":env,"target_tool_records":rows}
        self.assertEqual(segment.validate_target_context(ctx),ctx)
        for k in segment.TARGET_FIXED_ENV:
            bad=copy.deepcopy(ctx);bad["selected_target_environment"][k]="unexpected"
            with self.subTest(field=k),self.assertRaises(ValueError):segment.validate_target_context(bad)
        for key,value in (("CXXFLAGS","x"*4097),("CXXFLAGS","x\ny"),("unknown","x")):
            bad=copy.deepcopy(ctx);bad["selected_target_environment"][key]=value
            with self.subTest(field=key),self.assertRaises(ValueError):segment.validate_target_context(bad)
        for kind in ("duplicate","missing","reorder","bad_path","bad_digest","bad_version","extra_field"):
            bad=copy.deepcopy(ctx);r=bad["target_tool_records"]
            if kind=="duplicate":r[1]=r[0]
            elif kind=="missing":r.pop()
            elif kind=="reorder":r[0],r[1]=r[1],r[0]
            elif kind=="bad_path":r[0]["path"]="/tmp/gcc"
            elif kind=="bad_digest":r[0]["sha256"]="f"*64
            elif kind=="bad_version":r[0]["version"]="bad\nversion"
            elif kind=="extra_field":r[0]["unexpected"]=True
            with self.subTest(kind=kind),self.assertRaises(ValueError):segment.validate_target_context(bad)
    def test_groff_record_exact_for_both_outcomes(self):
        rec={"name":"groff","path":"/usr/bin/groff","sha256":"a"*64,"version":"GNU groff version 1.23.0","prior_inventory_omitted":True}
        self.assertEqual(segment.validate_groff(rec),rec)
        for key,value in (("name","other"),("path","/tmp/groff"),("sha256","not_sha"),("version",""),("prior_inventory_omitted",False),("unexpected","x")):
            bad={**rec,key:value}
            with self.subTest(field=key),self.assertRaises(ValueError):segment.validate_groff(bad)
        for key in rec:
            bad=dict(rec);del bad[key]
            with self.subTest(missing=key),self.assertRaises(ValueError):segment.validate_groff(bad)
    def test_mismatch_output_cannot_include_archives(self):
        def tar(names):
            out=io.BytesIO()
            with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as t:
                for n in names:
                    item=tarfile.TarInfo(n);item.size=1;t.addfile(item,io.BytesIO(b"x"))
            return out.getvalue()
        self.assertEqual(set(boundary.parse_output(tar(boundary.MISMATCH_NAMES))),boundary.MISMATCH_NAMES)
        self.assertEqual(set(boundary.parse_output(tar(boundary.COMPLETE_NAMES))),boundary.COMPLETE_NAMES)
        with self.assertRaises(ValueError):boundary.parse_output(tar(boundary.MISMATCH_NAMES|{"raw-libiconv.a"}))
if __name__=="__main__":unittest.main()
