import pathlib,tempfile,unittest
from unittest.mock import patch,Mock
import android_link_owner_preflight as P

class PreflightTests(unittest.TestCase):
    def env(self):
        return {"RILLFRAME_ANDROID_LINK_PREFLIGHT":"true","RILLFRAME_ANDROID_LINK_EVIDENCE":"off",
                "RILLFRAME_ANDROID_PROFILE":"gpl","RILLFRAME_ANDROID_EVIDENCE_PUBLISH":"false",
                "RILLFRAME_CANDIDATE_VERSION":"","GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime",
                "GITHUB_REF":"refs/heads/main","GITHUB_RUN_ATTEMPT":"1","GITHUB_EVENT_NAME":"workflow_dispatch",
                "GITHUB_WORKFLOW_REF":"blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main",
                "GITHUB_SHA":"a"*40,"GITHUB_RUN_ID":"123"}
    def test_exact_exclusive_preflight_request(self):
        P.request(self.env())
        for k in self.env():
            bad=self.env();bad[k]="other"
            with self.subTest(k=k),self.assertRaises(P.Nonpass):P.request(bad)
    def test_no_mount_before_distinct_namespace(self):
        with tempfile.TemporaryDirectory() as temp:
            root=pathlib.Path(temp).resolve();ids={n:n+"1" for n in ("mnt","pid","net","user")}
            with patch.object(P,"namespace_ids",return_value=ids),patch.object(P,"exec_fixed") as command:
                with self.assertRaises(P.Nonpass) as e:P.mount_worker(root,ids,"/g","python","script")
                self.assertEqual(e.exception.phase,"UNSHARE");command.assert_not_called()
    def test_delegation_and_exact_new_child_path(self):
        self.assertEqual(P.cgroup_parent("0::/user.slice/private\n"),"/user.slice/private")
        for raw in ("0::/","0::/a/../b","0::/a//b","2:cpu:/a"):
            with self.assertRaises(P.Nonpass):P.cgroup_parent(raw)
        with tempfile.TemporaryDirectory() as temp:
            base=pathlib.Path(temp).resolve();name="rillframe-evidence-preflight-"+"a"*16
            self.assertEqual(P.exact_group(base,name),base/name)
            for bad in ("../alien","other",name+"/x"):
                with self.assertRaises(P.Nonpass):P.exact_group(base,bad)
            (base/name).mkdir()
            with self.assertRaises(P.Nonpass):P.exact_group(base,name)
    def test_exact_finite_group_controls_and_owned_cleanup(self):
        group=pathlib.PurePosixPath("/sys/fs/cgroup/own")
        writes=[]
        with patch.object(P,"write_control",side_effect=lambda p,v:writes.append((p,v))),patch.object(P,"read",side_effect=[str(P.MEMORY),str(P.PIDS),P.CPU]):
            P.set_limits(group)
        self.assertEqual(writes,[(group/"memory.max",str(P.MEMORY)),(group/"pids.max",str(P.PIDS)),(group/"cpu.max",P.CPU)])
        foreign=Mock()
        self.assertTrue(P.cleanup_group(foreign,False));foreign.assert_not_called()
        # Simulate cgroupfs pseudo-files: only exact created child can be killed
        # and removed; no other group or ancestor operations.
        own=Mock();own.__truediv__=Mock(side_effect=lambda n: pathlib.Path("/unused")/n)
        with patch.object(P,"read",return_value=""),patch.object(P,"write_control") as write:
            own.exists.return_value=False
            self.assertTrue(P.cleanup_group(own,True));own.rmdir.assert_called_once();write.assert_not_called()
    def test_platform_no_actual_linux_invocation(self):
        import sys
        if sys.platform!="linux":
            with self.assertRaises(P.Nonpass) as e:P.run_parent(self.env())
            self.assertEqual(e.exception.phase,"PLATFORM")

if __name__=="__main__":unittest.main()
