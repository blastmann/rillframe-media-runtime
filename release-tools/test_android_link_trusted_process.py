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
