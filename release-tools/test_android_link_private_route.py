import pathlib,tempfile,unittest
import android_link_private_route as R

def mount(path,mode,number):
    return f"{number} 1 0:1 / {path} {mode},nosuid - tmpfs tmpfs {mode}"

class RouteTests(unittest.TestCase):
    def setUp(self):
        self.paths=tuple(pathlib.PurePosixPath("/private/"+x) for x in ("work","evidence","overlay","source"))
        self.mounts="\n".join(mount(p,m,i+1) for i,(p,m) in enumerate(zip(("/",*self.paths),("ro","rw","rw","ro","ro"))))
    def test_exact_mounts_no_other_rw(self):
        R.validate_mounts(self.mounts,*self.paths)
        for bad in (self.mounts.replace(" / ro,"," / rw,"),
                    self.mounts+"\n"+mount("/tmp","rw",9),
                    self.mounts.replace("/private/overlay ro,","/private/overlay rw,"),
                    self.mounts+"\n"+mount("/private/work","ro",9)):
            with self.subTest(bad=bad),self.assertRaises(ValueError):R.validate_mounts(bad,*self.paths)
    def test_cgroup_limits_and_membership(self):
        self.assertEqual(R.validate_cgroup("0::/evidence/private\n","4294967296","256","400000 100000","42\n",42),"/evidence/private")
        cases=[("0::/","4294967296","256","400000 100000","42\n"),
               ("0::/evidence","max","256","400000 100000","42\n"),
               ("0::/evidence","4294967296","max","400000 100000","42\n"),
               ("0::/evidence","4294967296","256","max 100000","42\n"),
               ("0::/evidence","4294967296","256","400000 100000","99\n")]
        for c in cases:
            with self.subTest(c=c),self.assertRaises(ValueError):R.validate_cgroup(*c,42)
    def test_two_exact_overlay_seams_and_three_abis(self):
        work,_,overlay,_=self.paths
        plan=R.seam_plan(work,overlay)
        self.assertEqual(plan["sdkLink"],work/"mpv-android/buildscripts/sdk/android-ndk-r30")
        self.assertEqual(plan["sdkTarget"],overlay)
        self.assertEqual([a[2] for a in plan["buildCommands"]],["arm64","armv7l","x86_64"])
        self.assertEqual(plan["ndkCommand"][0],str(overlay/"ndk-build"))
        self.assertEqual(set(plan["prefix"]),{"PREFIX64","PREFIX32","PREFIX_X64"})
        self.assertTrue(all("ANDROID_HOME" not in x for a in plan["buildCommands"] for x in a))
    def test_no_real_outer_on_non_linux(self):
        import sys
        if sys.platform!="linux":
            with self.assertRaisesRegex(ValueError,"OUTER_LINUX_ONLY"):R.verify_outer(pathlib.Path("x"),"a"*64,pathlib.Path("y"),"b"*64)

if __name__=="__main__":unittest.main()
