import pathlib,tempfile,subprocess,unittest
from unittest.mock import patch
import android_link_private_recipe as R
import android_link_capture_v2 as C
import android_link_owner as O

class RecipeTests(unittest.TestCase):
    def test_real_git_parent_ceiling_and_deterministic_new_recipe(self):
        with tempfile.TemporaryDirectory() as temp:
            p=pathlib.Path(temp).resolve()
            subprocess.run(["git","init","-q",str(p)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            work=p/"work";work.mkdir(mode=0o700);private=p/"private";private.mkdir(mode=0o700)
            host=work/"mpv-android";mpv=host/"buildscripts/deps/mpv/common";mpv.mkdir(parents=True)
            old=b"first\n";new=b"second\n";(host/"x").write_bytes(old)
            meson=b"original vcs tag\n";header=b'#define VERSION "@VERSION@"\n#define BUILDDATE __DATE__ " " __TIME__\n'
            (mpv/"meson.build").write_bytes(meson);(mpv/"version.h.in").write_bytes(header)
            patchfile=p/"test.patch";patchfile.write_bytes(b"diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-first\n+second\n")
            C.write_json(private/"materialization.json",{"schema":"android-private-gpl-source-materialization-v1",
                "seedMetadataSha256":O.GPL_SEED["seedMetadataSha256"],"archiveBytesReverified":True,
                "extractionVerified":True,"newGitCheckoutVerified":False})
            with patch.multiple(R,JNI={"x":(R.sha(old),R.sha(new))},PATCH_SHA=R.sha(patchfile.read_bytes()),
                                MESON_SHA=R.sha(meson),HEADER_SHA=R.sha(header)):
                result=R.prepare(work,patchfile,private)
                self.assertEqual((host/"x").read_bytes(),new)
                self.assertIn(R.ARCHIVE_VERSION.encode(),(mpv/"meson.build").read_bytes())
                self.assertIn(R.BUILD_DATE.encode(),(mpv/"version.h.in").read_bytes())
                self.assertTrue(result["newRecipeNotOriginalBinary"]);self.assertFalse(result["releaseAuthorized"])
                self.assertFalse((host/".git").exists())
                with self.assertRaises(ValueError):R.prepare(work,patchfile,private)
    def test_wrong_version_preimage_refused(self):
        with self.assertRaisesRegex(ValueError,"RECIPE_MPV_PREIMAGE"):R.version_transform(b"x",b"y")

if __name__=="__main__":unittest.main()
