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
    def test_direct_old_forged_cli_never_mounts(self):
        import subprocess,sys
        with tempfile.TemporaryDirectory() as temp:
            root=pathlib.Path(temp).resolve();ids={n:n+"1" for n in ("mnt","pid","net","user")}
            script=pathlib.Path(P.__file__).resolve()
            result=subprocess.run([sys.executable,"-I","-B",str(script),"mount",str(root),__import__("json").dumps(ids),"/g","python","script"],capture_output=True,timeout=5)
            self.assertEqual(result.returncode,125)
            self.assertEqual(result.stdout.strip(),b"ANDROID_PRIVATE_EVIDENCE_NONPASS:REQUEST")
            self.assertEqual(list(root.iterdir()),[])
    def test_initial_or_forged_map_never_reaches_mount(self):
        # Even a purported sealed plan cannot bypass actual rootless mapping.
        fake={"uid":1000,"gid":1000}
        with patch.object(P.sys,"platform","linux"),patch.object(P,"read_plan",return_value=fake), \
             patch.object(P.os,"getuid",return_value=0,create=True),patch.object(P.os,"geteuid",return_value=0,create=True), \
             patch.object(P.os,"getgid",return_value=0,create=True),patch.object(P.os,"getegid",return_value=0,create=True), \
             patch.object(P,"read",return_value="0 0 4294967295\n"),patch.object(P,"exec_fixed") as command:
            with self.assertRaises(P.Nonpass) as e:P.mount_worker(7)
            self.assertEqual(e.exception.phase,"UNSHARE");command.assert_not_called()
        for raw in ("0 0 1","0 1000 2","0 1000 1\n1 2000 1","1 1000 1"):
            with self.assertRaises(P.Nonpass):P.map_one(raw,1000)
        P.map_one("0 1000 1\n",1000)
    def test_privileged_parent_refused(self):
        for uid,cap in ((0,"0"),(1000,"200000")):
            with patch.object(P,"status_fields",return_value={"CapEff":cap,"Uid":f"{uid} "*4,"Gid":"1000 "*4}), \
                 patch.object(P.os,"getuid",return_value=uid,create=True),patch.object(P.os,"geteuid",return_value=uid,create=True), \
                 patch.object(P.os,"getgid",return_value=1000,create=True),patch.object(P.os,"getegid",return_value=1000,create=True):
                with self.assertRaises(P.Nonpass) as e:P.parent_credentials()
                self.assertEqual(e.exception.phase,"PLATFORM")
    def test_worker_requires_parent_cgroup_shape_and_single_permit_before_mount(self):
        for gate in ("child_scope","initial_shape","consume_permit"):
            with self.subTest(gate=gate):
                with patch.object(P,"child_scope",return_value=({},pathlib.Path("."),pathlib.Path("."))) as scope, \
                     patch.object(P,"initial_shape") as shape,patch.object(P,"consume_permit") as permit, \
                     patch.object(P,"exec_fixed") as command:
                    {"child_scope":scope,"initial_shape":shape,"consume_permit":permit}[gate].side_effect=P.Nonpass("UNSHARE")
                    with self.assertRaises(P.Nonpass):P.mount_worker(7)
                    command.assert_not_called()
    def test_actual_parent_status_nonroot_and_kernel_peer(self):
        import struct
        plan={"parentStatusFd":7,"parentStatusId":[1,2],"parentPid":123,
              "uid":1000,"gid":1000,"peerFd":8,"peerId":[1,3]}
        status=b"Pid:\t123\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\n"
        class St:
            def __init__(self,ino):self.st_dev=1;self.st_ino=ino
        conn=Mock();conn.__enter__=Mock(return_value=conn);conn.__exit__=Mock(return_value=False)
        with patch.object(P.os,"fstat",side_effect=lambda fd:St(2 if fd==7 else 3)), \
             patch.object(P.os,"readlink",return_value="/proc/123/status"), \
             patch.object(P.os,"pread",return_value=status,create=True) as pread, \
             patch.object(P.os,"dup",return_value=9),patch.object(P.socket,"socket",return_value=conn), \
             patch.object(P.socket,"SO_PEERCRED",17,create=True):
            conn.getsockopt.return_value=struct.pack("3i",0,0,0)
            P.actual_parent(plan)
            pread.return_value=status.replace(b"0000000000000000",b"0000000000200000")
            with self.assertRaises(P.Nonpass):P.actual_parent(plan)
            pread.return_value=status
            conn.getsockopt.return_value=struct.pack("3i",0,65534,65534)
            with self.assertRaises(P.Nonpass):P.actual_parent(plan)
    def test_permit_is_consumed_exactly_once(self):
        import os,select
        r,w=os.pipe()
        try:
            os.write(w,b"M");os.close(w);w=None
            plan={"permitFd":r,"permitId":P.physical(os.fstat(r))}
            # Windows select does not accept pipes; actual pipe bytes and
            # one-use EOF still exercised, only readiness check substituted.
            with patch.object(select,"select",return_value=([r],[],[])):
                P.consume_permit(plan)
                with self.assertRaises(P.Nonpass):P.consume_permit(plan)
        finally:
            os.close(r)
            if w is not None:os.close(w)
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
