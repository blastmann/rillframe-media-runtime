import hashlib,json
from pathlib import Path
import tempfile
import unittest
import android_link_capture_v2 as C


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.work=self.root/"work"; self.work.mkdir()
        self.evidence=self.root/"private"; self.evidence.mkdir()
        self.tool=self.root/"ld.lld"; self.tool.write_bytes(b"fake pinned ld")
        self.tool_sha=C.digest(self.tool)["sha256"]
        self.seed_sha="a"*64
        self.roles=C.exact_roles(self.work)
        self.out=next(iter(self.roles))
        self.out.parent.mkdir(parents=True)
        self.calls=[]
    def run_fake(self, argv,cwd,trace):
        self.calls.append((argv,cwd,trace))
        if trace is not None:
            self.out.write_bytes(b"ELF test")
            for name in ("reproduce.tar","link.map","why.txt","trace.txt"):
                (trace.parent/name).write_bytes(name.encode())
        return 0
    def call(self, argv,runner=None):
        return C.observe(self.tool,self.tool_sha,self.work,self.evidence,
                         self.seed_sha,argv,self.out.parent,runner or self.run_fake)
    def test_complete_exact_role_private_observation(self):
        self.assertEqual(len(self.roles),27)
        args=["-shared","-o",self.out.name,"x.o"]
        self.assertEqual(self.call(args),0)
        command,cwd,trace=self.calls[0]
        self.assertEqual(command[:5],[str(self.tool),*args])
        self.assertEqual(len(command),9)
        result=json.loads((trace.parent/"terminal.json").read_bytes())
        self.assertFalse(any(result[k] for k in C.AUTHORITY))
        self.assertEqual(result["output"],C.digest(self.out))
        self.assertEqual(len(result["materials"]),4)
        with self.assertRaisesRegex(ValueError,"OUTPUT_PREEXISTS"):self.call(args)
        self.assertEqual(len(self.calls),1)
    def test_pass_through_without_claim(self):
        self.call(["-o","probe","probe.o"])
        self.assertEqual(self.calls[0][2],None)
        self.assertEqual(list(self.evidence.iterdir()),[])
    def test_unknown_selected_named_output_rejected(self):
        with self.assertRaisesRegex(ValueError,"UNEXPECTED_ROLE_OUTPUT"):
            self.call(["-o","libmpv.so"])
        self.assertFalse(self.calls)
    def test_duplicate_and_colliding_diagnostics(self):
        for args,reason in [
            (["-o",self.out.name,"-o","other"],"OUTPUT_DUPLICATE"),
            (["-o",self.out.name,"--trace"],"DIAGNOSTIC_COLLISION"),
            (["-o",self.out.name,"--reproduce=alien"],"DIAGNOSTIC_COLLISION")]:
            with self.subTest(args=args),self.assertRaisesRegex(ValueError,reason):
                self.call(args)
        self.assertFalse(self.calls)
    def test_rsp_raw_retained_no_expansion_in_actual_argv(self):
        p=self.out.parent/"link.rsp"
        raw=('-shared -o "'+self.out.name+'" x.o\n').encode()
        p.write_bytes(raw)
        self.call(["@link.rsp"])
        command,cwd,trace=self.calls[0]
        self.assertEqual(command[1],"@link.rsp")
        self.assertEqual((trace.parent/"input-rsp-0.bin").read_bytes(),raw)
    def test_rsp_unknown_grammar_or_external_never_exec(self):
        for raw in (b'@nested',b'--output="unterminated',b"'quoted'",b"x\\ y"):
            p=self.out.parent/"link.rsp";p.write_bytes(raw)
            with self.assertRaises(ValueError):self.call(["@link.rsp"])
        with self.assertRaisesRegex(ValueError,"RSP_SCOPE"):
            self.call(["@"+str(self.tool)])
        self.assertFalse(self.calls)
    def test_response_aggregate_and_expanded_bounds(self):
        from unittest.mock import patch
        a=self.out.parent/"a.rsp";b=self.out.parent/"b.rsp"
        a.write_bytes(b"a "*9);b.write_bytes(b"b "*9)
        with patch.object(C,"MAX_RESPONSE",30):
            with self.assertRaisesRegex(ValueError,"RSP_AGGREGATE_LIMIT"):
                self.call(["@a.rsp","@b.rsp"])
        with patch.object(C,"MAX_EXPANDED_ARGS",10):
            with self.assertRaisesRegex(ValueError,"EXPANDED_ARG_LIMIT"):
                self.call(["@a.rsp","@b.rsp"])
        self.assertFalse(self.calls)
    def test_rsp_growth_after_digest_bounded_read(self):
        from unittest.mock import patch
        p=self.out.parent/"link.rsp"; p.write_bytes(b"-o output")
        real_digest=C.digest; real_open=Path.open; requested=[]
        def mutate(path,cap=C.MAX_FILE):
            result=real_digest(path,cap)
            if path==p:
                with real_open(p,"ab") as f:f.write(b"x"*1024)
            return result
        class Watch:
            def __init__(self,stream):self.stream=stream
            def __enter__(self):return self
            def __exit__(self,*args):self.stream.close()
            def fileno(self):return self.stream.fileno()
            def read(self,n):
                requested.append(n)
                return self.stream.read(n)
        def open_watch(path,*args,**kwargs):
            stream=real_open(path,*args,**kwargs)
            return Watch(stream) if path==p and args==("rb",) else stream
        with patch.object(C,"digest",mutate),patch.object(Path,"open",open_watch):
            with self.assertRaisesRegex(ValueError,"RSP_CHANGED"):
                self.call(["@link.rsp"])
        self.assertEqual(requested[-1],len(b"-o output")+1)
        self.assertFalse(self.calls)
    def test_digest_growth_during_stream_bounded_and_rejected(self):
        from unittest.mock import patch
        p=self.root/"grow.bin";p.write_bytes(b"12345678")
        real_open=Path.open; requested=[]
        class Grow:
            def __init__(self,stream):self.stream=stream;self.first=True
            def __enter__(self):return self
            def __exit__(self,*args):self.stream.close()
            def fileno(self):return self.stream.fileno()
            def read(self,n):
                requested.append(n)
                if self.first:
                    self.first=False
                    with real_open(p,"ab") as f:f.write(b"x"*1024)
                return self.stream.read(n)
        def open_grow(path,*args,**kwargs):
            stream=real_open(path,*args,**kwargs)
            return Grow(stream) if path==p and args==("rb",) else stream
        with patch.object(Path,"open",open_grow):
            with self.assertRaisesRegex(ValueError,"FILE_SIZE_CHANGED"):
                C.digest(p,16)
        self.assertEqual(requested,[17])
    def test_bad_tool_or_link_fail_no_terminal(self):
        self.tool.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"TOOL_PIN"):
            self.call(["-o",self.out.name])
        self.tool_sha=C.digest(self.tool)["sha256"]
        with self.assertRaisesRegex(ValueError,"LINK_NONPASS"):
            self.call(["-o",self.out.name],lambda *a: 7)
        slot=next(self.evidence.iterdir())
        self.assertTrue((slot/"start.json").exists())
        self.assertFalse((slot/"terminal.json").exists())
    def test_rsp_changed_after_link_refuses_terminal(self):
        p=self.out.parent/"link.rsp"
        p.write_bytes(("-o "+self.out.name).encode())
        def mutate(*args):
            rc=self.run_fake(*args);p.write_bytes(b"changed");return rc
        with self.assertRaisesRegex(ValueError,"RSP_CHANGED"):
            self.call(["@link.rsp"],mutate)
        self.assertFalse((next(self.evidence.iterdir())/"terminal.json").exists())


if __name__=="__main__": unittest.main()
