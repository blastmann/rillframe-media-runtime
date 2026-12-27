import copy
from pathlib import Path
import unittest
import toolchain_notices as t

def fixture():
    rows=[{"domain":"cross_toolchain","path":"/opt/ct-ng/lib/"+name,"sha256":str(i)*64,"bytes":i+1,
           "selected_member_records":1,"load_records":1} for i,name in enumerate(("libgcc.a","libmingw32.a","libmingwex.a"),1)]
    material={"materials":rows}
    ordered=t.linked_rows(material)
    raw=("\n".join([t.GCC_VERSION,t.TARGET,"#define __MINGW64_VERSION_BUGFIX 0",
       "#define __MINGW64_VERSION_MAJOR 14","#define __MINGW64_VERSION_MINOR 0",
       *[f'{row["bytes"]} {row["sha256"]}' for row in ordered]])+"\n").encode()
    return raw,material

class ToolchainNoticeTest(unittest.TestCase):
    def test_pinned_public_license_texts(self):
        rows=t.notice_rows(Path(__file__).parent/"toolchain-notices")
        self.assertEqual(set(rows),set(t.PINS))
        self.assertEqual(len(rows),7)
        self.assertEqual(rows["gcc/COPYING.RUNTIME"]["git_blob"],"e1b3c69c179dfaff5744ea4bf853e6b0d90c9ef9")

    def test_exact_same_image_version_target_and_material(self):
        raw,material=fixture()
        witness=t.verify_probe(raw,material)
        self.assertEqual(len(witness["linked_toolchain_inputs"]),3)
        self.assertNotIn("/opt/ct-ng",str(witness))
        self.assertIs(witness["exact_base_build_source_verified"],False)
        self.assertIs(witness["runtime_exception_eligibility_verified"],False)
        for bad in (raw.replace(b"16.2.0",b"16.1.0"),raw.replace(b"__MINGW64_VERSION_MAJOR 14",b"__MINGW64_VERSION_MAJOR 13"),raw.replace(t.TARGET.encode(),b"i686-w64-mingw32"),raw+b"extra\n"):
            with self.assertRaises(ValueError):t.verify_probe(bad,material)
        other=copy.deepcopy(material);other["materials"][0]["sha256"]="a"*64
        with self.assertRaises(ValueError):t.verify_probe(raw,other)

    def test_wrong_material_root_or_count(self):
        raw,material=fixture()
        for path in ("/tmp/libgcc.a","/opt/ct-ng/../outside/libgcc.a","/opt/ct-ng/lib/evil name.a"):
            other=copy.deepcopy(material);other["materials"][0]["path"]=path
            with self.assertRaises(ValueError):t.verify_probe(raw,other)
        missing=copy.deepcopy(material);missing["materials"].pop()
        with self.assertRaises(ValueError):t.verify_probe(raw,missing)

if __name__=="__main__":unittest.main()
