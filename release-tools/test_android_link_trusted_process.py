import os,pathlib,tempfile,unittest,sys
from unittest.mock import patch,Mock
import android_link_trusted_process as T
import android_link_trusted_preflight as P

def record(pid,ppid,group,start):
    return {"pid":pid,"ppid":ppid,"pgrp":group,"sid":group,"start":start}

class TrustedTests(unittest.TestCase):
    def test_exact_request_exclusive(self):
        env={"RILLFRAME_ANDROID_TRUSTED_PREFLIGHT":"true","RILLFRAME_ANDROID_LINK_PREFLIGHT":"false",
             "RILLFRAME_ANDROID_LINK_EVIDENCE":"off","RILLFRAME_ANDROID_TRUSTED_EVIDENCE":"off",
             "RILLFRAME_ANDROID_PROFILE":"gpl","RILLFRAME_ANDROID_EVIDENCE_PUBLISH":"false",
             "RILLFRAME_CANDIDATE_VERSION":"","RILLFRAME_RELEASE_VERSION":"",
             "GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime","GITHUB_EVENT_NAME":"workflow_dispatch",
             "GITHUB_REF":"refs/heads/main","GITHUB_WORKFLOW_REF":"blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main",
             "GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40,"GITHUB_RUN_ID":"123"}
        P.request(env)
        for k in env:
            bad=dict(env);bad[k]="other"
            with self.subTest(k=k),self.assertRaises(T.Refused):P.request(bad)
    def test_owned_descendant_probe_pins_only_exact_pair(self):
        from types import SimpleNamespace
        root=record(123,5,123,10);desc=record(124,123,123,11);uid=1000
        ordinary=SimpleNamespace(st_uid=uid,st_dev=7,st_ino=8)
        raw=("124 (probe) S 123 123 123 "+"0 "*15+"11").encode("ascii")
        with (patch.object(P.time,"monotonic",return_value=1),
              patch.object(P.os,"open",side_effect=[90,91]) as opened,
              patch.object(P.os,"fstat",return_value=ordinary),patch.object(P.Path,"stat",return_value=ordinary),
              patch.object(P.os,"read",side_effect=[raw,b""]) as read,
              patch.object(P.os,"close") as closed,patch.object(P.os,"pidfd_open",create=True) as pidfd):
            self.assertEqual(P.pin_owned_descendant(uid,root,desc,2),(90,pathlib.Path("/proc/124"),(7,8)))
        self.assertEqual(opened.call_args_list[0].args[0],pathlib.Path("/proc/124"))
        self.assertEqual(opened.call_args_list[1].args[0],"stat")
        self.assertEqual(opened.call_args_list[1].kwargs,{"dir_fd":90})
        self.assertEqual(read.call_count,2);closed.assert_called_once_with(91)
        pidfd.assert_not_called()

    def test_owned_descendant_probe_rejects_mismatch_or_deadline(self):
        from types import SimpleNamespace
        root=record(123,5,123,10);desc=record(124,123,123,11);uid=1000
        ordinary=SimpleNamespace(st_uid=uid,st_dev=7,st_ino=8)
        foreign=SimpleNamespace(st_uid=0,st_dev=7,st_ino=8)
        different=SimpleNamespace(st_uid=uid,st_dev=7,st_ino=9)
        for pinned,visible in ((foreign,ordinary),(ordinary,foreign),(ordinary,different)):
            with (patch.object(P.time,"monotonic",return_value=1),
                  patch.object(P.os,"open",return_value=90) as opened,
                  patch.object(P.os,"fstat",return_value=pinned),patch.object(P.Path,"stat",return_value=visible),
                  patch.object(P.os,"read") as read,patch.object(P.os,"close") as closed,
                  patch.object(P.os,"pidfd_open",create=True) as pidfd):
                self.assertIsNone(P.pin_owned_descendant(uid,root,desc,2))
            self.assertEqual(opened.call_count,1);read.assert_not_called();pidfd.assert_not_called()
            closed.assert_called_once_with(90)
        for actual_row in (record(124,123,123,99),record(124,4,123,11)):
            raw=(f"124 (probe) S {actual_row['ppid']} 123 123 "+"0 "*15+str(actual_row["start"])).encode("ascii")
            with (patch.object(P.time,"monotonic",return_value=1),
                  patch.object(P.os,"open",side_effect=[90,91]),patch.object(P.os,"fstat",return_value=ordinary),
                  patch.object(P.Path,"stat",return_value=ordinary),patch.object(P.os,"read",side_effect=[raw,b""]),
                  patch.object(P.os,"close") as closed):
                self.assertIsNone(P.pin_owned_descendant(uid,root,desc,2))
            self.assertEqual([x.args[0] for x in closed.call_args_list],[91,90])
        with patch.object(P.time,"monotonic",return_value=2),patch.object(P.os,"open") as opened:
            self.assertIsNone(P.pin_owned_descendant(uid,root,desc,2))
        opened.assert_not_called()
        with patch.object(P.time,"monotonic",return_value=1),patch.object(P.os,"open") as opened:
            self.assertIsNone(P.pin_owned_descendant(uid,root,record(124,4,123,11),2))
        opened.assert_not_called()

    def test_owned_descendant_reap_probe_finite_non_authority(self):
        from types import SimpleNamespace
        pin=(90,pathlib.Path("/proc/124"),(7,8));uid=1000
        missing=dict(presence="MISSING",inode="UNOBSERVED",owner="UNOBSERVED")
        for uid_after,owner in ((0,"ROOT"),(65534,"OTHER"),(uid,"EXPECTED")):
            with (patch.object(P.time,"monotonic",return_value=1),
                  patch.object(P.os,"fstat",return_value=SimpleNamespace(st_uid=uid_after,st_dev=7,st_ino=8)),
                  patch.object(P.S,"first_seen_visible",return_value=missing),
                  patch.object(P.os,"open") as opened,patch.object(P.os,"pidfd_open",create=True) as pidfd,
                  patch.object(P.os,"read") as read):
                self.assertEqual(P.observe_reaped_descendant(pin,uid,2),
                     dict(outcome="OBSERVED",ownerAfter=owner,inodeAfter="SAME",visible=missing))
            opened.assert_not_called();pidfd.assert_not_called();read.assert_not_called()
        with (patch.object(P.time,"monotonic",return_value=1),
              patch.object(P.os,"fstat",return_value=SimpleNamespace(st_uid=0,st_dev=7,st_ino=8)),
              patch.object(P.S,"first_seen_visible",return_value=dict(missing,pid=124))):
            self.assertEqual(P.observe_reaped_descendant(pin,uid,2),P.reap_probe_unobserved("SAMPLE_UNAVAILABLE"))
        with patch.object(P.time,"monotonic",return_value=2),patch.object(P.os,"fstat") as stat:
            self.assertEqual(P.observe_reaped_descendant(pin,uid,2),P.reap_probe_unobserved("DEADLINE"))
        stat.assert_not_called()

    def test_reap_probe_direct_preflight_only_default_unchanged(self):
        import inspect,contextlib,io
        self.assertIs(inspect.signature(P.run_parent).parameters["observe_procfd_reap"].default,False)
        with (patch.object(P.sys,"argv",["preflight.py"]),
              patch.object(P,"run_parent",return_value={"qualified":True}) as run,
              contextlib.redirect_stdout(io.StringIO())):
            self.assertEqual(P.main(),0)
        run.assert_called_once_with(P.os.environ,observe_procfd_reap=True)

    def test_first_seen_qualification_probe_finite_synthetic_boundaries(self):
        from types import SimpleNamespace
        from contextlib import ExitStack
        root=record(123,1,123,10); desc=record(124,123,123,11)
        key=(123,10);uid=1000
        lease=SimpleNamespace(uid=uid,row=desc,parent_key=key,primary_key=key,
                              parent_fd=90,primary_fd=90,procfd=91,pidfd=92,inode=(7,8))
        missing=dict(presence="MISSING",inode="UNOBSERVED",owner="UNOBSERVED")
        good=SimpleNamespace(st_uid=0,st_dev=7,st_ino=8)
        strict=T.ProcOwnerRefused("PINNED_FSTAT","ROOT","PRIOR_HELD","READABLE")
        # Synthetic policy checks only: never a hosted kernel observation.
        def run(*,pin=(90,lease),owner=good,visible=missing,exit_ok=True,
                live=True,actual=None,deadline=2,strict_error=strict):
            if actual is None:actual=P.S.FIRST_SEEN_REAP
            with ExitStack() as stack:
                stack.enter_context(patch.object(P.time,"monotonic",return_value=1))
                stack.enter_context(patch.object(P.os,"fstat",return_value=owner))
                stack.enter_context(patch.object(P.S,"first_seen_visible",return_value=visible))
                stack.enter_context(patch.object(P.S,"exited_pidfd",return_value=exit_ok))
                stack.enter_context(patch.object(P.S,"live_pidfd",return_value=live))
                stack.enter_context(patch.object(T,"proc_record",return_value=root))
                native=stack.enter_context(patch.object(P.S,"native_proc_record",side_effect=[actual,strict_error]))
                result=P.observe_first_seen_probe(pin,uid,root,desc,deadline)
                return result,native.call_args_list
        result,calls=run()
        self.assertEqual(result,P.first_seen_probe("OBSERVED","EXACT_PRIMITIVE_AND_STRICT_REFUSAL"))
        self.assertEqual([c.kwargs["permit_pinned_reap"] for c in calls],[True,False])
        self.assertTrue(all(c.kwargs["first_seen"] is lease and c.args==(124,uid,desc,92) for c in calls))
        self.assertEqual(set(result),{"outcome","reason"})
        for kwargs in (dict(pin=None),dict(owner=SimpleNamespace(st_uid=1,st_dev=7,st_ino=8)),
                       dict(owner=SimpleNamespace(st_uid=0,st_dev=7,st_ino=9)),dict(visible=dict(missing,presence="UNKNOWN")),
                       dict(deadline=1)):
            result,calls=run(**kwargs)
            self.assertEqual(result["outcome"],"NOT_OBSERVED");self.assertEqual(calls,[])
        for kwargs in (dict(exit_ok=False),dict(live=False),dict(actual=False),
                       dict(strict_error=T.ProcOwnerRefused("PINNED_FSTAT","OTHER","PRIOR_HELD","READABLE")),
                       dict(strict_error=False)):
            result,_=run(**kwargs)
            self.assertEqual(result["outcome"],"REFUSED")

    def test_first_seen_qualification_bind_fails_closed_and_default_worker_is_unchanged(self):
        from contextlib import ExitStack
        root=record(123,1,123,10);desc=record(124,123,123,11);uid=1000
        with ExitStack() as stack:
            stack.enter_context(patch.object(P.time,"monotonic",return_value=1))
            stack.enter_context(patch.object(P.os,"pidfd_open",return_value=90,create=True))
            stack.enter_context(patch.object(P.S,"live_pidfd",return_value=True))
            stack.enter_context(patch.object(T,"proc_record",return_value=root))
            stack.enter_context(patch.object(P.S,"pin_first_seen_native",return_value=None))
            closed=stack.enter_context(patch.object(P.os,"close"))
            self.assertIsNone(P.bind_first_seen_probe(uid,root,desc,2))
            closed.assert_called_once_with(90)
        for row in ({"natural":1},{"natural":"true"},{"natural":False},{"natural":True,"extra":0},None):
            self.assertFalse(P.exact_barrier(row,"natural"))
        self.assertTrue(P.exact_barrier({"natural":True},"natural"))
        import inspect
        self.assertIs(inspect.signature(P.worker).parameters["report_first_seen_reap"].default,False)

    def test_proc_parse_comm_parentheses(self):
        # Fields3..22, starttime at index19. Embedded ) cannot split earlier.
        raw="123 (a ) b) S 5 123 123 "+ "0 "*15+"987"
        self.assertEqual(T.parse_proc_stat(raw),record(123,5,123,987))
    def test_exact_owned_pair_unknown_or_escape_rejected(self):
        root=record(123,5,123,10);desc=record(124,123,123,11)
        T.verify_owned_pair([desc,root],root,desc)
        for rows,child in [([root],desc),([root,desc,record(125,123,123,12)],desc),
                           ([root,desc],record(124,123,124,11)),([root,desc],record(124,4,123,11))]:
            with self.assertRaises(T.Refused):T.verify_owned_pair(rows,root,child)
    def test_hard_limits_exact_and_unbounded_refused(self):
        raw="\n".join(label+"  "+str(T.LIMITS[k])+" "+str(T.LIMITS[k])+" units" for k,label in T.PROC_LIMIT_NAMES.items())
        self.assertEqual(T.parse_proc_limits(raw),{k:[v,v] for k,v in T.LIMITS.items()})
        for bad in (raw.replace("Max core file size  0 0","Max core file size  unlimited 0"),raw+"\nMax processes  512 512",raw.replace("Max address space  8589934592 8589934592","Max address space  999 999")):
            with self.assertRaises(T.Refused):T.parse_proc_limits(bad)
    def test_private_tree_bound_hardlink_and_env(self):
        with tempfile.TemporaryDirectory() as temp:
            p=pathlib.Path(temp).resolve();h=p/"home";h.mkdir(mode=0o700);t=p/"tmp";t.mkdir(mode=0o700)
            (p/"x").write_bytes(b"abc")
            self.assertEqual(T.bounded_tree(p,16,8)["bytes"],3)
            with self.assertRaises(T.Refused):T.bounded_tree(p,2,8)
            with self.assertRaises(T.Refused):T.bounded_tree(p,16,2)
            os.link(p/"x",p/"alias")
            with self.assertRaises(T.Refused):T.bounded_tree(p)
            with patch.dict(os.environ,{"GH_TOKEN":"secret","LD_PRELOAD":"alien","ACTIONS_ID_TOKEN_REQUEST_TOKEN":"secret"}):
                self.assertEqual(set(T.trusted_env(h,t)),{"PATH","HOME","TMPDIR","LANG","LC_ALL","LC_CTYPE","TZ"})
    def test_live_ledger_atomic_publication(self):
        with tempfile.TemporaryDirectory() as temp:
            root=pathlib.Path(temp).resolve()/"ledger";root.mkdir(mode=0o700)
            state=root/"owner-state.json";state.write_bytes(b"old")
            pending=root/"owner-state.next";pending.write_bytes(b"new")
            original=pathlib.Path.lstat
            def publish(path,*args,**kwargs):
                if path==pending and pending.exists():
                    os.replace(pending,state)
                return original(path,*args,**kwargs)
            with patch.object(pathlib.Path,"lstat",publish):
                # Actual atomic rename between directory enumeration and lstat.
                self.assertEqual(T.bounded_tree(root,32,8,ledger_state_cap=8),
                                 {"entries":2,"bytes":16})
            self.assertEqual(state.read_bytes(),b"new")
            self.assertFalse(pending.exists())
            self.assertEqual(T.bounded_tree(root,32,8),{"entries":1,"bytes":3})
            other=root/"other";other.write_bytes(b"x")
            def disappear(path,*args,**kwargs):
                if path==other and other.exists():other.unlink()
                return original(path,*args,**kwargs)
            with patch.object(pathlib.Path,"lstat",disappear),self.assertRaises(FileNotFoundError):
                T.bounded_tree(root,32,8,ledger_state_cap=8)
            with self.assertRaises(T.Refused):T.bounded_tree(root,15,8,ledger_state_cap=8)
            with self.assertRaises(T.Refused):T.bounded_tree(root,32,1,ledger_state_cap=8)
            pending.write_bytes(b"x"*9)
            with self.assertRaises(T.Refused):T.bounded_tree(root,32,8,ledger_state_cap=8)
            pending.unlink()
            os.symlink(state,pending)
            with self.assertRaises(T.Refused):T.bounded_tree(root,32,8,ledger_state_cap=8)
            pending.unlink()
            state.unlink()
            with self.assertRaises(FileNotFoundError):T.bounded_tree(root,32,8,ledger_state_cap=8)

    def test_no_unrelated_group_kill(self):
        child=Mock();child.pid=123;child.poll.return_value=0
        unknown=record(124,99,123,11)
        with patch.object(T,"owned_census",return_value=[unknown]),patch.object(T.os,"killpg",create=True) as kill:
            self.assertFalse(T.cleanup_owned_group(child,1000,[]));kill.assert_not_called()
    def test_no_actual_linux_execution_on_windows(self):
        if sys.platform!="linux":
            with self.assertRaises(T.Refused):T.nonroot_runner()

if __name__=="__main__":unittest.main()
