import copy
import json
from pathlib import Path
import unittest
import toolchain_notices as t

def fixture():
    rows=[{"domain":"cross_toolchain","path":"/opt/ct-ng/lib/"+name,"sha256":str(i)*64,"bytes":i+1,
           "selected_member_records":1,"load_records":1} for i,name in enumerate(("libgcc.a","libmingw32.a","libmingwex.a"),1)]
    material={"materials":rows}
    ordered=t.linked_rows(material)
    raw=("\n".join([t.GCC_VERSION,t.TARGET,"#define __MINGW64_VERSION_BUGFIX 0",
       "#define __MINGW64_VERSION_MAJOR 15","#define __MINGW64_VERSION_MINOR 0",
       *[f'{row["bytes"]} {row["sha256"]}' for row in ordered]])+"\n").encode()
    return raw,material

class ToolchainNoticeTest(unittest.TestCase):
    def test_pinned_public_license_texts(self):
        rows=t.notice_rows(Path(__file__).parent/"toolchain-notices")
        self.assertEqual(set(rows),set(t.PINS))
        self.assertEqual(len(rows),7)
        self.assertEqual(rows["gcc/COPYING.RUNTIME"]["git_blob"],"e1b3c69c179dfaff5744ea4bf853e6b0d90c9ef9")
        self.assertNotIn("base_profile_source",rows["gcc/COPYING.RUNTIME"])
        for name,(repo,commit,path,oid) in t.PINS.items():
            if name.startswith("mingw/"):
                self.assertEqual(commit,"fa932e4a585d459b0bb63ffae29fd74b8a67a24a")
                self.assertEqual(rows[name]["source"],repo+"/blob/fa932e4a585d459b0bb63ffae29fd74b8a67a24a/"+path)
                self.assertEqual(rows[name]["base_profile_source"],repo+"/blob/9b3dd0125792fe94d16cacdc596dbd42fca1b369/"+path)
                self.assertEqual(rows[name]["git_blob"],oid)

    def test_overlay_commit_matches_reviewed_graph_source_policy(self):
        policy=json.loads((Path(__file__).parent/"public-source-origin-pins.json").read_bytes())
        overlay=policy["custom_git"]["10-mingw"]
        self.assertEqual(overlay["git_repositories"][0]["commit"],t.MINGW_COMMIT)
        self.assertEqual(overlay["git_repositories"][0]["tree"],"8a64f3075ae172d37d6fb7f6a434308e824c7478")
        self.assertEqual(overlay["root_origins"]["mingw"]["actual_commit"],t.MINGW_COMMIT)
        self.assertEqual(overlay["recipe_git_blob"],"78c54643b7a1a2da229992d58e7e388baaececb0")

    def test_exact_same_image_version_target_and_material(self):
        raw,material=fixture()
        witness=t.verify_probe(raw,material)
        self.assertEqual(len(witness["linked_toolchain_inputs"]),3)
        self.assertEqual(witness["mingw_version"],"15.0.0")
        self.assertEqual(witness["mingw_base_profile_version"],"14.0.0")
        self.assertEqual(witness["public_release_source_locators"],[
            {"name":"GCC","source":t.GCC_REPO+"/tree/"+t.GCC_COMMIT},
            {"name":"MinGW-w64 overlay","source":t.MINGW_REPO+"/tree/fa932e4a585d459b0bb63ffae29fd74b8a67a24a"},
            {"name":"MinGW-w64 base profile","source":t.MINGW_REPO+"/tree/9b3dd0125792fe94d16cacdc596dbd42fca1b369"}])
        self.assertNotIn("/opt/ct-ng",str(witness))
        self.assertIs(witness["exact_base_build_source_verified"],False)
        self.assertIs(witness["runtime_exception_eligibility_verified"],False)
        for bad in (raw.replace(b"16.2.0",b"16.1.0"),raw.replace(b"__MINGW64_VERSION_MAJOR 15",b"__MINGW64_VERSION_MAJOR 14"),raw.replace(b"__MINGW64_VERSION_MAJOR 15",b"__MINGW64_VERSION_MAJOR 16"),raw.replace(b"__MINGW64_VERSION_BUGFIX 0",b"__MINGW64_VERSION_BUGFIX 1"),raw.replace(b"__MINGW64_VERSION_MINOR 0",b"__MINGW64_VERSION_MINOR 1"),raw.replace(t.TARGET.encode(),b"i686-w64-mingw32"),raw+b"extra\n"):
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
