import hashlib
import unittest
from unittest.mock import patch
from pathlib import Path
import fresh_ffbuild_iconv_guest as guest
import fresh_ffbuild_iconv_bootstrap as boot
import fresh_ffbuild_iconv_recipe as recipe

def row(name,kind,**kw):
    return {"path":"sources/iconv/"+name,"role":"sources","kind":kind,**kw}
class GuestSeam(unittest.TestCase):
    def fixture(self):
        d=hashlib.sha256(b"abc").hexdigest()
        return {"entries":[row("gnulib","directory",mode=0o755),row("gnulib/a","file",mode=0o644,bytes=3,sha256=d),row("a","file",mode=0o644,bytes=3,sha256=d)]}
    def test_copied_gnulib_mutation_refused(self):
        m=self.fixture();expected=guest.expected_copy(m)
        with patch.object(boot,"snapshots",return_value=expected):self.assertTrue(guest.compare_copy(Path("unused"),m)["complete_manifest_path_mode_hash_match"])
        expected["gnulib/a"]["sha256"]="0"*64
        with patch.object(boot,"snapshots",return_value=expected),self.assertRaises(ValueError):guest.compare_copy(Path("unused"),m)
    def test_copy_rejects_missing_nested_and_git(self):
        for rows in ([row("a","file")],[row("gnulib","directory"),row("gnulib/.git","directory")]):
            with self.assertRaises(ValueError):guest.expected_copy({"entries":rows})
    def test_symlink_resolution_refuses_nested_escape(self):
        rows={"x":{"kind":"directory"},"x/y":{"kind":"directory"},"z":{"kind":"directory"},
              "x/y/l":{"kind":"symlink","target":"../../z"},"x/l":{"kind":"symlink","target":"y/l/../.."}}
        with self.assertRaises(ValueError):boot.validate_generated_links(rows)
    def test_recipe_exact_and_flag_projection(self):
        p=Path(__file__).parent/"fresh_ffbuild_iconv_run_stage.sh.txt"
        data=p.read_bytes();image={**recipe.IMAGE_FIELDS,**{k:v for k,v in recipe.IMAGE_FLAG_SELECTION.items() if v is not None}}
        r=recipe.project_flags(image,data)
        self.assertTrue(r["effective_flags"]["CFLAGS"].endswith(" -fno-semantic-interposition"))
        image["STAGE_CFLAGS"]="unexpected"
        with self.assertRaises(ValueError):recipe.project_flags(image,data)
        with self.assertRaises(ValueError):recipe.postprocess_projection(data+b"x")
if __name__=="__main__":unittest.main()
