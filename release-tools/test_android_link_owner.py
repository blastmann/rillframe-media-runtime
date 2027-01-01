import hashlib,json,pathlib,subprocess,tempfile,unittest
from unittest.mock import patch
import android_link_owner as O
C=O.C

class OwnerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=pathlib.Path(self.temp.name).resolve();self.work=self.root/"work";self.work.mkdir(mode=0o700)
        self.ev=self.root/"private";self.ev.mkdir(mode=0o700);self.tool=self.root/"ld.lld";self.tool.write_bytes(b"fake pinned linker")
        self.config="a"*64;self.now=1000000000
        O.initial_state(self.ev,self.config,self.now)
        self.d={"toolSha256":C.digest(self.tool)["sha256"],"seedMetadataSha256":"b"*64}
        self.out=next(iter(C.exact_roles(self.work)));self.out.parent.mkdir(parents=True)
        self.calls=[]
    def fake(self,cmd,cwd,trace,slot,cap,seconds):
        self.calls.append((cmd,trace,cap,seconds))
        (slot/"stderr.bin").write_bytes(b"e")
        if trace is not None:
            self.out.write_bytes(b"fake ELF")
            for n in ("reproduce.tar","link.map","why.txt","trace.txt"):(trace.parent/n).write_bytes(n.encode())
        else:(slot/"stdout.bin").write_bytes(b"")
        return 0
    def call(self,argv,runner=None):
        return O.run_one(self.d,self.config,self.work,self.ev,self.tool,argv,self.out.parent,
                         runner or self.fake,lambda:self.now)
    def test_atomic_state_publish_cap_before_creation(self):
        old=O.state_path(self.ev).read_bytes()
        next_path=self.ev/"owner-state.next"
        with self.assertRaisesRegex(ValueError,"OWNER_JSON_SIZE"):
            O.save_state(self.ev,{"x":"x"*O.MAX_STATE_BYTES})
        self.assertEqual(O.state_path(self.ev).read_bytes(),old)
        self.assertFalse(next_path.exists())
        data=O.load_state(self.ev,self.config)
        O.save_state(self.ev,data)
        self.assertEqual(O.state_path(self.ev).read_bytes(),old)
        self.assertFalse(next_path.exists())

    def test_selected_exactly_once(self):
        self.call(["-shared","-o",self.out.name,"x.o"])
        state=O.load_state(self.ev,self.config)
        self.assertEqual(state["calls"],1);self.assertEqual(len(state["completedRoles"]),1)
        self.assertGreater(state["bytes"],0);self.assertFalse(any(state[k] for k in C.AUTHORITY))
        self.assertEqual(self.calls[0][0][0],str(self.tool))
        with self.assertRaisesRegex(ValueError,"OWNER_ROLE_DUPLICATE"):self.call(["-o",self.out.name])
        self.assertEqual(len(self.calls),1)
    def test_census_exact27_private_only_and_tamper(self):
        with self.assertRaisesRegex(ValueError,"OWNER_INCOMPLETE_ROLES"):
            O.summarize(self.ev,self.config,self.d,self.now)
        for path in C.exact_roles(self.work):
            self.out=path;path.parent.mkdir(parents=True,exist_ok=True)
            self.call(["-o",path.name])
        summary=O.summarize(self.ev,self.config,self.d,self.now)
        self.assertEqual(summary["selectedCaptureSlots"],27)
        self.assertTrue(summary["allExpectedCaptureSlotsObserved"])
        self.assertFalse(any(summary[k] for k in C.AUTHORITY))
        slot=next((self.ev/"captures").iterdir())
        (slot/"link.map").write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError,"OWNER_SLOT_CHANGED"):
            O.summarize(self.ev,self.config,self.d,self.now)
    def test_full_slot_pins_detect_start_rsp_stream_and_repinned_terminal(self):
        first=None
        for path in C.exact_roles(self.work):
            self.out=path;path.parent.mkdir(parents=True,exist_ok=True)
            if first is None:
                first="-".join(C.exact_roles(self.work)[path])
                (path.parent/"link.rsp").write_bytes(("-o "+path.name+" a.o").encode())
                self.call(["@link.rsp"])
            else:self.call(["-o",path.name,"a.o"])
        self.assertEqual(O.summarize(self.ev,self.config,self.d,self.now)["selectedCaptureSlots"],27)
        slot=self.ev/"captures"/first;call=self.ev/"calls"/"0001"
        for p,old,new in [(slot/"start.json",b"link.rsp",b"else.rsp"),
                          (slot/"input-rsp-0.bin",b"a.o",b"b.o"),
                          (call/"stderr.bin",b"e",b"x")]:
            raw=p.read_bytes();changed=raw.replace(old,new)
            self.assertNotEqual(raw,changed);self.assertEqual(len(raw),len(changed))
            p.write_bytes(changed)
            with self.subTest(file=p.name),self.assertRaisesRegex(ValueError,"OWNER_SLOT_CHANGED"):
                O.summarize(self.ev,self.config,self.d,self.now)
            p.write_bytes(raw)
        p=slot/"link.map";term=slot/"terminal.json";before=p.read_bytes();original=term.read_bytes()
        p.write_bytes(b"x"*len(before));r=json.loads(original);r["materials"]["link.map"]=C.digest(p)
        term.write_bytes((json.dumps(r,sort_keys=True,separators=(",",":"))+"\n").encode())
        with self.assertRaisesRegex(ValueError,"OWNER_SLOT_CHANGED"):
            O.summarize(self.ev,self.config,self.d,self.now)
        p.write_bytes(before);term.write_bytes(original)
        (slot/"extra.bin").write_bytes(b"x")
        with self.assertRaisesRegex(ValueError,"OWNER_SLOT_CHANGED"):
            O.summarize(self.ev,self.config,self.d,self.now)
        (slot/"extra.bin").unlink()
        raw=p.read_bytes();p.unlink()
        with self.assertRaisesRegex(ValueError,"OWNER_SLOT_CHANGED"):
            O.summarize(self.ev,self.config,self.d,self.now)
        p.write_bytes(raw)
        self.assertEqual(O.summarize(self.ev,self.config,self.d,self.now)["selectedCaptureSlots"],27)
    def test_owned_nonshared_not_coverage(self):
        self.call(["-o","conftest","x.o"])
        self.assertEqual(O.load_state(self.ev,self.config)["completedRoles"],[])
        self.assertIsNone(self.calls[0][1])
    def test_unknown_never_exec(self):
        for a in (["-o","libunknown.so"],["-o",str(self.root/"outside")],
                  ["-o","../outside"],["-o","conftest","--reproduce=alien"],["--help"],["-o"]):
            with self.subTest(a=a),self.assertRaises(ValueError):self.call(a)
        self.assertFalse(self.calls)
    def test_side_channel_refusal_before_selected_and_nonselected(self):
        vectors=[["--dependency-file=/outside/leak.d"],["--out-implib=/outside/lib.a"],
                 ["--thinlto-cache-dir=/outside/cache"],["--save-temps"],
                 ["--plugin=/outside/plugin.so"],["-plugin-opt", "stats-file=/outside/stats"],
                 ["--load-pass-plugin=/outside/pass.so"],["--error-handling-script","/outside/script"],
                 ["--print-archive-stats=/outside/stats"],["--print-symbol-order","/outside/order"],
                 ["--time-trace=/outside/time"],["--opt-remarks-filename","/outside/remarks"],
                 ["--lto-obj-path=/outside/object"],["--thinlto-distributor=/outside/bin"],
                 ["-mllvm","-stats-file=/outside/stats"],["-Map=/outside/map"],["-M"],
                 ["--reproduce=/outside/repro"],["--why-extract=/outside/why"],["-t"],
                 ["-T/outside/linker-script"],["-dT","/outside/default"],["-ysymbol"],
                 ["--remap-inputs-file=/outside/remap"],["--chroot","/outside"],["--"]]
        # Test before any selection return, for direct and raw response forms.
        for role in (self.out.name,"conftest"):
            for extra in vectors:
                args=["-o",role,*extra]
                with self.subTest(role=role,extra=extra),self.assertRaisesRegex(ValueError,"OWNER_UNKNOWN_OPTION"):
                    O.classify(args,self.out.parent,self.work)
                rsp=self.out.parent/"side.rsp";rsp.write_bytes((" ".join(args)).encode())
                with self.subTest(role=role,response=extra),self.assertRaisesRegex(ValueError,"OWNER_UNKNOWN_OPTION"):
                    O.classify(["@side.rsp"],self.out.parent,self.work)
        # Real owner entry must poison without ever invoking runner.
        with self.assertRaisesRegex(ValueError,"OWNER_UNKNOWN_OPTION"):
            self.call(["-o",self.out.name,"--dependency-file=/outside/leak.d"])
        self.assertFalse(self.calls)
        with self.assertRaisesRegex(ValueError,"OWNER_STATE_REFUSED"):
            self.call(["-o",self.out.name])
    def test_response_changed_between_classify_and_capture_never_exec(self):
        rsp=self.out.parent/"link.rsp";rsp.write_bytes(("-o "+self.out.name+" a.o").encode())
        observe=C.observe
        def mutate(*args):
            rsp.write_bytes(("-o "+self.out.name+" b.o").encode())
            return observe(*args)
        with patch.object(C,"observe",mutate):
            with self.assertRaisesRegex(ValueError,"OWNER_RSP_BINDING_CHANGED"):
                self.call(["@link.rsp"])
        self.assertFalse(self.calls)
        with self.assertRaisesRegex(ValueError,"OWNER_STATE_REFUSED"):
            self.call(["@link.rsp"])
    def test_unknown_poison_even_if_caller_ignores(self):
        with self.assertRaisesRegex(ValueError,"OWNER_UNKNOWN_SHARED"):
            self.call(["-o","libunknown.so"])
        with self.assertRaisesRegex(ValueError,"OWNER_STATE_REFUSED"):
            self.call(["-o",self.out.name])
        self.assertFalse(self.calls)
    def test_exact_metadata_query_no_role(self):
        self.call(["--version"])
        self.assertEqual(O.load_state(self.ev,self.config)["completedRoles"],[])
        self.assertIsNone(self.calls[0][1])
    def test_persistent_pending_refusal(self):
        d=O.load_state(self.ev,self.config);d["pending"]={"ordinal":1};O.save_state(self.ev,d)
        with self.assertRaisesRegex(ValueError,"OWNER_STATE_REFUSED"):self.call(["-o","conftest"])
        self.assertFalse(self.calls)
    def test_failure_state_no_retry(self):
        def fail(*args):raise ValueError("fake")
        with self.assertRaisesRegex(ValueError,"fake"):self.call(["-o",self.out.name],fail)
        with self.assertRaisesRegex(ValueError,"OWNER_STATE_REFUSED"):self.call(["-o",self.out.name])
    def test_global_caps_and_clock(self):
        d=O.load_state(self.ev,self.config);d["calls"]=O.MAX_CALLS;d["slotPins"]={f"{n:04d}":{"call":"a"*64,"capture":None} for n in range(1,O.MAX_CALLS+1)};O.save_state(self.ev,d)
        with self.assertRaisesRegex(ValueError,"OWNER_CALL_LIMIT"):self.call(["-o","conftest"])
        d["failed"]=False;d["calls"]=0;d["slotPins"]={};d["bytes"]=O.MAX_TOTAL;O.save_state(self.ev,d)
        with self.assertRaisesRegex(ValueError,"OWNER_BYTE_BUDGET"):self.call(["-o","conftest"])
        d["failed"]=False;d["bytes"]=0;O.save_state(self.ev,d);self.now+=O.MAX_WALL_NS
        with self.assertRaisesRegex(ValueError,"OWNER_DEADLINE"):self.call(["-o","conftest"])
        self.assertFalse(self.calls)
    def test_slot_cap_and_unknown_subtree(self):
        slot=self.ev/"calls"/"0001";slot.mkdir(mode=0o700)
        (slot/"raw").write_bytes(b"x"*17)
        with self.assertRaisesRegex(ValueError,"OWNER_SLOT_FILE_CAP"):O.account_tree(slot,16)
        (slot/"raw").write_bytes(b"x");(slot/"alien").mkdir()
        with self.assertRaises(ValueError):O.account_tree(slot,16)
    def test_config_exclusive_mode_and_launcher_no_path_lookup(self):
        d={"schema":"android-private-link-owner-v1","mode":O.MODE,"profile":"gpl","publish":False,
           "candidateVersion":"0.2.1","work":str(self.work),"evidence":str(self.ev),"overlay":str(self.root/"overlay"),
           "realTool":str(self.tool),"toolSha256":O.GPL_LINKER_SHA,"seedMetadataSha256":"c"*64,
           "python":str(self.root/"python"),"pythonSha256":"d"*64,"ownerSha256":"e"*64,"captureSha256":"f"*64,
           "recipeRevision":"1"*40,"runId":123,"runAttempt":1,"sourceDateEpoch":O.GPL_SOURCE_DATE_EPOCH,**O.GPL_SEED}
        raw=json.dumps(d).encode();pin=O.sha(raw)
        self.assertEqual(O.config_view(raw,pin),d)
        launch=O.launcher_bytes(self.root/"config",pin,self.root/"python",self.root/"owner.py")
        self.assertIn(str(self.root/"python").encode(),launch);self.assertIn(pin.encode(),launch)
        self.assertIn(b'-- "$@"',launch)
        for k,v in (("publish",True),("profile","lgpl-experimental"),("mode","other"),("seedRunId",53133513178),("seedMetadataSha256","0"*64),("candidateVersion","0.2.0"),("toolSha256","b"*64),("sourceDateEpoch",1780000000)):
            modified=dict(d);modified[k]=v;bad=json.dumps(modified).encode()
            with self.assertRaises(ValueError):O.config_view(bad,O.sha(bad))
    def test_exact_workflow_request_scope(self):
        d={"candidateVersion":"0.2.1","recipeRevision":"1"*40,"runId":123}
        env={"RILLFRAME_ANDROID_LINK_EVIDENCE":O.MODE,"RILLFRAME_ANDROID_PROFILE":"gpl",
             "RILLFRAME_ANDROID_EVIDENCE_PUBLISH":"false","RILLFRAME_CANDIDATE_VERSION":"0.2.1",
             "GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime","GITHUB_EVENT_NAME":"workflow_dispatch",
             "GITHUB_REF":"refs/heads/main","GITHUB_WORKFLOW_REF":"blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main",
             "GITHUB_SHA":"1"*40,"GITHUB_RUN_ID":"123","GITHUB_RUN_ATTEMPT":"1"}
        O.request_scope(env,d)
        for k in env:
            bad=dict(env);bad[k]="other"
            with self.subTest(k=k),self.assertRaisesRegex(ValueError,"OWNER_OPT_IN"):O.request_scope(bad,d)
    def test_link_env_exact_whitelist(self):
        overlay=self.root/"overlay";overlay.mkdir(mode=0o700);b=overlay/"toolchains/llvm/prebuilt/linux-x86_64/bin";b.mkdir(parents=True)
        (self.work/".link-tmp").mkdir(mode=0o700)
        d={"overlay":str(overlay),"sourceDateEpoch":1780000000}
        with patch.dict(__import__("os").environ,{"SECRET_TOKEN":"do not pass","LD_PRELOAD":"alien"}):
            env=O.link_environment(d,self.work)
        self.assertEqual(set(env),{"PATH","TMPDIR","LANG","LC_ALL","TZ","SOURCE_DATE_EPOCH"})
        self.assertEqual(env["SOURCE_DATE_EPOCH"],"1780000000")
        self.assertNotIn("SECRET_TOKEN",env)
    def test_isolated_entry_no_ambient_activation(self):
        path=pathlib.Path(O.__file__).resolve()
        p=subprocess.run([__import__("sys").executable,"-I","-B",str(path)],capture_output=True)
        self.assertEqual(p.returncode,125);self.assertEqual(p.stdout,b"")
        self.assertEqual(p.stderr.strip(),b"ANDROID_PRIVATE_LINK_OWNER_NONPASS")



class LibassQueryTests(unittest.TestCase):
    def setUp(self):
        o=self.o=OwnerTests()
        o.setUp()
        self.addCleanup(o.doCleanups)
        o.d.update(work=str(o.work), mode=O.TRUSTED_MODE)
        sdk=o.work/"mpv-android/buildscripts/sdk/android-ndk-r30"
        sdk.parent.mkdir(parents=True)
        (o.root/"ndk").mkdir()
        sdk.symlink_to(o.root/"ndk")
        for arch in C.ARCH:
            O.libass_dir(o.work,arch).mkdir(parents=True)
        self.source=O.libass_dir(o.work,"arm64").parent/"configure.ac"
        self.source.write_bytes(b"LT_INIT")
        self.enterContext(patch.object(O,"LIBASS_CONFIGURE_AC",C.digest(self.source)["sha256"]))
        self.enterContext(patch.object(O,"GPL_LINKER_SHA",o.d["toolSha256"]))

    def test_scoped_direct_queries_only(self):
        o=self.o
        for arch in C.ARCH:
            cwd=O.libass_dir(o.work,arch)
            for query in O.LIBASS_QUERY_ARGS:
                self.assertEqual(O.classify([query],cwd,o.work)[:2],("LIBASS_QUERY",None))
                (cwd/"args.rsp").write_text(query)
                for args in (["@args.rsp"],[query,"-o"],[query,"input.o"],["-V"],["-plugin","probe"]):
                    with self.assertRaises(ValueError):
                        O.classify(args,cwd,o.work)
                with self.assertRaises(O.OutputRefused):
                    O.classify([query],o.out.parent,o.work)
        self.source.write_bytes(b"altered")
        with self.assertRaisesRegex(ValueError,"SOURCE_CHANGED"):
            O.classify(["-v"],O.libass_dir(o.work,"arm64"),o.work)

    def test_private_queries_revalidate_and_never_selected(self):
        o=self.o
        cwd=O.libass_dir(o.work,"arm64")
        for query in O.LIBASS_QUERY_ARGS:
            O.run_one(o.d,o.config,o.work,o.ev,o.tool,[query],cwd,o.fake,lambda:o.now)
        self.assertEqual(O.load_state(o.ev,o.config)["completedRoles"],[])
        self.assertEqual([x[0][1:] for x in o.calls],[["-v"],["--help"]])
        self.assertTrue(all(x[1] is None for x in o.calls))
        for path in C.exact_roles(o.work):
            o.out=path;path.parent.mkdir(parents=True,exist_ok=True)
            o.call(["-o",path.name])
        summary=O.summarize(o.ev,o.config,o.d,o.now)
        self.assertEqual((summary["nonselectedCalls"],summary["selectedCaptureSlots"]),(2,27))
        self.source.write_bytes(b"altered")
        with self.assertRaises(ValueError):
            O.summarize(o.ev,o.config,o.d,o.now)

    def test_metadata_direct_exact_scope_and_ordinary_isolation(self):
        o=self.o
        cwd=o.work/"query";cwd.mkdir()
        for query in O.LIBASS_QUERY_ARGS:
            with self.assertRaises(O.OutputRefused):O.classify([query],cwd,o.work)
            self.assertEqual(O.classify([query],cwd,o.work,trusted_metadata=True),
                             ("METADATA_QUERY",None,O.metadata_binding(query,"query")))
            (cwd/"args.rsp").write_text(query)
            for args in (["@args.rsp"],[query,"x.o"],[query,"--help"],["-V"],["--help=all"]):
                with self.assertRaises(ValueError):O.classify(args,cwd,o.work,trusted_metadata=True)
            # Ordinary existing link with an output is never the new role.
            self.assertEqual(O.classify([query,"-o",str(o.out)],cwd,o.work,trusted_metadata=True)[0],
                             "SELECTED")
            for outside in (o.root,o.ev):
                with self.assertRaises(ValueError):O.classify([query],outside,o.work,trusted_metadata=True)
        alias=o.work/"alias";alias.symlink_to(cwd)
        with self.assertRaises(ValueError):O.classify(["-v"],alias,o.work,trusted_metadata=True)
        for relative in ("../escape","/absolute","a//b","a/../b","a\\b","a/./b","x"*513):
            with self.assertRaises(ValueError):O.metadata_binding("-v",relative)
        self.assertEqual(O.classify(["--version"],cwd,o.work,trusted_metadata=True)[0],"QUERY")
        self.assertEqual(O.classify(["-v"],O.libass_dir(o.work,"arm64"),o.work,trusted_metadata=True)[0],"LIBASS_QUERY")
        self.source.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"SOURCE_CHANGED"):
            O.classify(["-v"],O.libass_dir(o.work,"arm64"),o.work,trusted_metadata=True)

    def test_metadata_held_query_receipt_cap_and_final_nonselected(self):
        o=self.o
        cwd=o.work/"query";cwd.mkdir()
        seen=[]
        def runner(command,where,trace,slot,cap,seconds):
            self.assertEqual(where,cwd)
            self.assertIsNone(trace)
            self.assertEqual(cap,O.METADATA_QUERY_CAP)
            seen.append(command[1:])
            (slot/"stdout.bin").write_bytes(b"metadata")
            (slot/"stderr.bin").write_bytes(b"")
            return 0
        for query in O.LIBASS_QUERY_ARGS:
            O.run_one(o.d,o.config,o.work,o.ev,o.tool,[query],cwd,runner,lambda:o.now)
        self.assertEqual(seen,[["-v"],["--help"]])
        self.assertEqual(O.load_state(o.ev,o.config)["completedRoles"],[])
        self.assertFalse(any(cwd.iterdir()))
        cwd.rmdir() # private non-link metadata must not become a replay input
        for path in C.exact_roles(o.work):
            o.out=path;path.parent.mkdir(parents=True,exist_ok=True)
            o.call(["-o",path.name])
        summary=O.summarize(o.ev,o.config,o.d,o.now)
        self.assertEqual((summary["nonselectedCalls"],summary["selectedCaptureSlots"]),(2,27))
        call=o.ev/"calls/0001/call.json"
        record=json.loads(call.read_bytes())
        self.assertEqual(record["metadataQuery"],dict(query="-v",cwd="query",binding=O.metadata_binding("-v","query")))
        record["metadataQuery"]["cwd"]="../outside"
        call.write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError,"OWNER_SLOT_CHANGED"):
            O.summarize(o.ev,o.config,o.d,o.now)
        state=O.load_state(o.ev,o.config)
        state["slotPins"]["0001"]["call"]=O.slot_manifest(call.parent,O.FILE_CAP)[2]
        O.save_state(o.ev,state)
        with self.assertRaisesRegex(ValueError,"OWNER_METADATA_SCOPE"):
            O.summarize(o.ev,o.config,o.d,o.now)

    def test_metadata_wrong_mode_refuses_before_execution(self):
        o=self.o;o.d["mode"]=O.MODE
        with self.assertRaises(O.OutputRefused):
            O.run_one(o.d,o.config,o.work,o.ev,o.tool,["-v"],o.work,o.fake,lambda:o.now)
        self.assertFalse(o.calls)

    def test_metadata_wrong_tool_refuses_before_execution(self):
        o=self.o;o.tool.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"OWNER_METADATA_SCOPE"):
            O.run_one(o.d,o.config,o.work,o.ev,o.tool,["-v"],o.work,o.fake,lambda:o.now)
        self.assertFalse(o.calls)

    def test_metadata_wrong_overlay_refuses_before_execution(self):
        o=self.o
        (o.work/"mpv-android/buildscripts/sdk/android-ndk-r30").unlink()
        with self.assertRaisesRegex(ValueError,"OWNER_METADATA_SCOPE"):
            O.run_one(o.d,o.config,o.work,o.ev,o.tool,["--help"],o.work,o.fake,lambda:o.now)
        self.assertFalse(o.calls)

    def test_metadata_cwd_identity_change_refuses(self):
        o=self.o
        cwd=o.work/"query";cwd.mkdir(mode=0o700)
        def runner(command,where,trace,slot,cap,seconds):
            cwd.rename(o.work/"old-query");cwd.mkdir(mode=0o700)
            (slot/"stdout.bin").write_bytes(b"metadata")
            (slot/"stderr.bin").write_bytes(b"")
            return 0
        with self.assertRaisesRegex(ValueError,"OWNER_METADATA_SCOPE"):
            O.run_one(o.d,o.config,o.work,o.ev,o.tool,["-v"],cwd,runner,lambda:o.now)
        self.assertTrue(O.bounded_json(O.state_path(o.ev))[0]["failed"])

    def test_metadata_nonempty_stderr_refuses_and_never_selected(self):
        o=self.o
        def runner(command,where,trace,slot,cap,seconds):
            (slot/"stdout.bin").write_bytes(b"metadata")
            (slot/"stderr.bin").write_bytes(b"unexpected")
            return 0
        with self.assertRaisesRegex(ValueError,"OWNER_METADATA_SCOPE"):
            O.run_one(o.d,o.config,o.work,o.ev,o.tool,["-v"],o.work,runner,lambda:o.now)
        state=O.bounded_json(O.state_path(o.ev))[0]
        self.assertTrue(state["failed"])
        self.assertEqual(state["completedRoles"],[])

    def test_dormant_mode_denies_and_no_raw_diagnostic(self):
        o=self.o
        cwd=O.libass_dir(o.work,"arm64")
        o.d["mode"]=O.MODE
        with self.assertRaisesRegex(ValueError,"OWNER_OUTPUT_SCOPE"):
            O.run_one(o.d,o.config,o.work,o.ev,o.tool,["-v"],cwd,o.fake,lambda:o.now)
        self.assertFalse(o.calls)
        with self.assertRaises(O.OutputRefused) as failure:
            O.classify(["-o",str(o.root/"private-name")],cwd,o.work)
        row=O.public_output(failure.exception.detail)
        self.assertEqual(row,dict(scope="OUTSIDE_WORK",arch="arm64",form="DIRECT",argCount=2,query="OTHER"))
        self.assertNotIn("private-name",str(row))
        with self.assertRaises(ValueError):
            O.public_output(dict(row,scope="private-name"))


class XmlModuleTests(unittest.TestCase):
    def setUp(self):
        o = self.o = OwnerTests()
        o.setUp()
        self.addCleanup(o.doCleanups)
        o.d["work"] = str(o.work)
        sdk = o.work/"mpv-android/buildscripts/sdk/android-ndk-r30"
        sdk.parent.mkdir(parents=True)
        (o.root/"ndk").mkdir()
        sdk.symlink_to(o.root/"ndk")
        self.args = {}
        for arch in C.ARCH:
            cwd = O.xml_dir(o.work,arch)
            (cwd/O.XML_OBJECT).parent.mkdir(parents=True)
            (cwd/O.XML_OBJECT).write_bytes(b"test object")
            info = cwd/"meson-info"
            info.mkdir()
            (info/"intro-installed.json").write_text("{}")
            (info/"intro-targets.json").write_text(json.dumps([
                dict(name="testdso",type="shared module",installed=False,build_by_default=True,
                     filename=[str(cwd/"testdso.so")])]))
            self.args[arch] = O.xml_args(o.work,arch)
        for name in O.XML_SOURCES:
            (cwd.parent/name).write_bytes(name.encode())
        pins = {n:C.digest(cwd.parent/n)["sha256"] for n in O.XML_SOURCES}
        self.enterContext(patch.object(O,"XML_SOURCES",pins))
        self.enterContext(patch.object(O,"GPL_LINKER_SHA",o.d["toolSha256"]))

    def test_exact_noninstalled_test_only(self):
        for arch,args in self.args.items():
            cwd = O.xml_dir(self.o.work,arch)
            self.assertEqual(O.classify(args,cwd,self.o.work)[:2], ("XML_TEST_MODULE",None))
            (cwd/"args.rsp").write_text(" ".join(args))
            for other in (["@args.rsp"], args+["-soname","testdso.so"], args+["other.o"],
                          args+["-plugin","secret"], args+["-rpath","lib"], args+["-lxml2"],
                          *[v for a,v in self.args.items() if a!=arch]):
                with self.assertRaises(ValueError):
                    O.classify(other,cwd,self.o.work)
            for old,new in ((O.XML_OBJECT,"other.o"),("testdso.so","libxml2.so.16"),
                            ("testdso.so","./testdso.so"),("lib","/other"),("-shared","-pie"),
                            ("--allow-shlib-undefined","--no-undefined"),("-O1","-O2")):
                with self.assertRaises(O.SharedRefused):
                    O.classify([new if a==old else a for a in args],cwd,self.o.work)
            with self.assertRaises(O.SharedRefused):
                O.classify(args,cwd.parent,self.o.work)
            (cwd/"meson-info/intro-installed.json").write_text('{"testdso.so":"here"}')
            with self.assertRaises(O.SharedRefused):
                O.classify(args,cwd,self.o.work)

    def test_census_rechecks_inputs_and_output_without_selected_credit(self):
        o=self.o
        for path in C.exact_roles(o.work):
            o.out=path
            path.parent.mkdir(parents=True,exist_ok=True)
            o.call(["-o",path.name])
        def fake(cmd,where,trace,slot,cap,seconds):
            self.assertIsNone(trace)
            self.assertEqual(cmd[1:],args)
            (where/"testdso.so").write_bytes(b"test output")
            return o.fake(cmd,where,trace,slot,cap,seconds)
        for arch,args in self.args.items():
            cwd = O.xml_dir(o.work,arch)
            O.run_one(o.d,o.config,o.work,o.ev,o.tool,args,cwd,fake,lambda:o.now)
        summary=O.summarize(o.ev,o.config,o.d,o.now)
        self.assertEqual((summary["nonselectedCalls"],summary["selectedCaptureSlots"]),(3,27))
        for path in (cwd/"testdso.so",cwd/O.XML_OBJECT,cwd.parent/"testdso.c",cwd.parent/"meson.build"):
            raw=path.read_bytes()
            path.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                O.summarize(o.ev,o.config,o.d,o.now)
            path.write_bytes(raw)

    def test_selected_reuse_and_alias_denied(self):
        o=self.o
        cwd=O.xml_dir(o.work,"arm64")
        for token in (str(cwd/"testdso.so"),"-l:testdso.so",str(cwd/O.XML_OBJECT)):
            (cwd/"reuse.rsp").write_text(token)
            for arg in (token,"@reuse.rsp"):
                with self.assertRaisesRegex(ValueError,"OWNER_UNKNOWN_SHARED"):
                    O.classify(["-o",str(o.out),arg],cwd,o.work)
        (cwd/O.XML_OBJECT).unlink()
        (cwd/O.XML_OBJECT).symlink_to(cwd.parent/"testdso.c")
        with self.assertRaises(O.SharedRefused):
            O.classify(self.args["arm64"],cwd,o.work)

    def test_finite_refusal_only(self):
        import android_link_trusted_capture as A
        cwd=O.xml_dir(self.o.work,"arm64")
        with self.assertRaises(O.SharedRefused) as refused:
            O.classify(["-shared","-o","libxml2-hidden.so.123"],cwd,self.o.work)
        detail=refused.exception.detail
        path=self.o.ev/"launcher-refusal.json"
        path.write_text(json.dumps(dict(reason="OWNER_UNKNOWN_SHARED",shared=detail)))
        self.assertEqual(A.refusal_marker(self.o.ev)["shared"],dict(output="OTHER",prefix="libxml2",
                         arch="arm64",phase="XML_BUILD",ordinal=2,role="SHARED",form="DIRECT",shape="VERSIONED"))
        for bad in ({"ordinal":True},{"prefix":"hidden"},{"raw":"secret"},{"phase":"OTHER"}):
            with self.assertRaises(ValueError):
                O.public_shared({**detail,**bad})


class Dav1dDiagnosticTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = pathlib.Path(temp.name).resolve()
        self.root = self.work / "mpv-android/buildscripts/deps/dav1d"

    def fixture(self, arch):
        machine, loader, _ = O.DAV1D_TARGETS[arch]
        cwd = self.root / ("_build_" + arch)
        (cwd / "tools/dav1d.p").mkdir(parents=True, exist_ok=True)
        for obj in ("dav1d.c.o", "dav1d_cli_parse.c.o"):
            (cwd / "tools/dav1d.p" / obj).write_bytes(b"fixture")
        (cwd / "src").mkdir(exist_ok=True)
        archives = ["src/libdav1d.a", "tools/libdav1d_input.a", "tools/libdav1d_output.a"]
        for path in archives:
            (cwd / path).write_bytes(b"archive")
        head = {"arm64": ["-EL", "--fix-cortex-a53-843419"], "armv7l": ["-EL"], "x86_64": []}[arch]
        head += ["-z", "now", "-z", "relro", "-z", "max-page-size=" + ("4096" if arch=="armv7l" else "16384"),
                 "--no-rosegment"]
        if arch == "armv7l":
            head.append("-X")
        sdk = cwd.parents[2] / "sdk/android-ndk-r30"
        ndk = self.work / "ndk"
        sdk.parent.mkdir(exist_ok=True)
        if not sdk.is_symlink():
            sdk.symlink_to(ndk)
        base = ndk.resolve() / "toolchains/llvm/prebuilt/linux-x86_64"
        cpu = {"arm64":"aarch64", "armv7l":"arm", "x86_64":"x86_64"}[arch]
        triple = cpu + ("-linux-androideabi" if arch=="armv7l" else "-linux-android")
        lib, resource = base/"sysroot/usr/lib", base/"lib/clang/21/lib/linux"
        api = lib/triple/"23"
        api.mkdir(parents=True,exist_ok=True)
        (resource/cpu).mkdir(parents=True,exist_ok=True)
        paths = [resource/cpu, api, lib/triple, lib] + ([lib] if arch=="armv7l" else [])
        builtins = resource/("libclang_rt.builtins-"+cpu+"-android.a")
        for path in (builtins,api/"crtbegin_dynamic.o", api/"crtend_android.o"):
            path.touch()
        search = [str(api/"crtbegin_dynamic.o")] + ["-L"+str(path) for path in paths]
        runtime = [str(builtins), "-l:libunwind.a", "-ldl"]
        return cwd, head + ["--hash-style=gnu", "--eh-frame-hdr", "-m", machine, "-pie", "-dynamic-linker", loader, "-o", "tools/dav1d",
                     *search, *O.dav1d_options(arch), "tools/dav1d.p/dav1d.c.o", "tools/dav1d.p/dav1d_cli_parse.c.o",
                     "--as-needed", "--no-undefined", "-O1", "-O1", "--icf=safe", "-z", "max-page-size=16384",
                     "--start-group", *archives, "--end-group", *runtime, "-lc", *runtime, str(api/"crtend_android.o")]

    def refusal(self, cwd, args):
        with self.assertRaises(O.OptionRefused) as denied:
            O.classify(args, cwd, self.work)
        self.assertEqual(str(denied.exception), "OWNER_UNKNOWN_OPTION")
        return O.public_option(denied.exception.detail)

    def test_proved_r30_combinations_are_not_generic_lto(self):
        for arch in O.DAV1D_TARGETS:
            cwd, args = self.fixture(arch)
            self.assertEqual(O.classify(args, cwd, self.work)[:2], ("OWNED_NONSHARED", None))
            info = self.refusal(cwd, args + ["--unknown"])
            self.assertEqual((info["family"], info["combination"], info["role"], info["ordinal"]),
                             ("plugin", arch, "DAV1D_CLI", args.index(O.dav1d_options(arch)[0])+1))
            self.assertEqual(info["knownTokenSha256"], hashlib.sha256(O.dav1d_options(arch)[0].encode()).hexdigest())
            self.assertEqual(info["operand"], "CPU_X86_64" if arch == "x86_64" else "CPU_GENERIC")

    def test_untrusted_combination_does_not_match(self):
        cwd, args = self.fixture("arm64")
        i = args.index("-plugin-opt=mcpu=generic")
        out = args.index("tools/dav1d")
        for vector in (args[:i] + args[i+1:], args[:i+1] + args[i+2:],
                       args[:i+1] + args[i+1:i+3][::-1] + args[i+3:],
                       args + [args[i]], args + ["-plugin-opt=O3"], args + ["-shared"],
                       args[:out] + ["tools/other"] + args[out+1:], args + ["--thinlto-cache-dir=/private"],
                       args + ["-plugin=/private/lib.so"], args + ["--opt-remarks-filename=/private"],
                       args + ["-plugin-opt=save-temps"], args + ["-plugin-opt=-load=/private"]):
            self.assertEqual(self.refusal(cwd, vector)["combination"], "OTHER")
        (cwd / "args.rsp").write_text(" ".join(args))
        self.assertEqual(self.refusal(cwd, ["@args.rsp"])["combination"], "OTHER")
        self.assertEqual(self.refusal(self.root, args)["combination"], "OTHER")
        selected = next(iter(C.exact_roles(self.work)))
        self.assertEqual(self.refusal(cwd, args[:out] + [str(selected)] + args[out+1:])["role"], "SELECTED")

    def test_exact_private_argv_no_selected_credit(self):
        ev = self.work/"ledger"
        ev.mkdir(mode=0o700)
        O.initial_state(ev, "a"*64, 100)
        d = dict(work=str(self.work), toolSha256=O.GPL_LINKER_SHA)
        def runner(command, where, trace, slot, cap, seconds):
            self.assertIsNone(trace)
            self.assertEqual(command[1:], args)
            for name in ("stdout.bin", "stderr.bin"):
                (slot/name).write_bytes(b"")
            return 0
        for n, arch in enumerate(O.DAV1D_TARGETS, 1):
            cwd,args = self.fixture(arch)
            self.assertEqual(O.run_one(d,"a"*64,self.work,ev,"ld.lld",args,cwd,runner,lambda:100),0)
            call = json.loads((ev/"calls"/f"{n:04d}"/"call.json").read_bytes())
            self.assertEqual(call["dav1d"],dict(arch=arch, argv=args, binding=O.classify(args,cwd,self.work)[2]))
            self.assertEqual(O.load_state(ev,"a"*64)["completedRoles"],[])
            self.assertFalse(list((ev/"captures").iterdir()))
            for j,a in enumerate(args):
                if a.startswith(("-L/", "/")):
                    self.refusal(cwd, args[:j] + ["/wrong/"+a.split("/")[-1]] + args[j+1:])

    def test_private_cli_census_rechecks_original_operands(self):
        owner = OwnerTests()
        owner.setUp()
        self.addCleanup(owner.doCleanups)
        for path in C.exact_roles(owner.work):
            owner.out = path
            path.parent.mkdir(parents=True, exist_ok=True)
            owner.call(["-o", path.name])
        self.work = owner.work
        self.root = self.work / "mpv-android/buildscripts/deps/dav1d"
        (owner.root/"ndk").mkdir()
        (self.work/"ndk").symlink_to(owner.root/"ndk")
        cwd,args = self.fixture("arm64")
        owner.d["work"] = str(self.work)
        with patch.object(O, "GPL_LINKER_SHA", owner.d["toolSha256"]):
            O.run_one(owner.d,owner.config,self.work,owner.ev,owner.tool,args,cwd,owner.fake,lambda:owner.now)
            summary = O.summarize(owner.ev,owner.config,owner.d,owner.now)
            self.assertEqual((summary["nonselectedCalls"],summary["selectedCaptureSlots"]),(1,27))
            self.assertNotIn(str(self.work),str(summary))
            (cwd/"src/libdav1d.a").unlink()
            with self.assertRaises(O.OptionRefused):
                O.summarize(owner.ev,owner.config,owner.d,owner.now)

    def test_wrong_abi_order_object_and_unknown_options(self):
        for arch in O.DAV1D_TARGETS:
            cwd, args = self.fixture(arch)
            start = args.index(O.dav1d_options(arch)[0])
            for i in range(start, start + len(O.dav1d_options(arch))):
                for replacement in ([], [args[i], args[i]], [args[i].upper()], ["-" + args[i]],
                                    ["-plugin-opt", args[i].split("=", 1)[1]], [args[i] + "/path"]):
                    self.refusal(cwd, args[:i] + replacement + args[i+1:])
            for other in O.DAV1D_TARGETS:
                if other != arch:
                    self.refusal(cwd, self.fixture(other)[1])
            for extra in ("--plugin-opt=O1", "-plugin-opt=O1", "-plugin-opt=O3", "-plugin-opt=mcpu=other",
                          "--lto-O3", "--load-pass-plugin=/private", "--emulation=elf_x86_64", "--dynamic-linker=x",
                          "-mllvm", "--no-pie", "--dependency-file=x", "--unknown", "--script=x"):
                self.refusal(cwd, args + [extra])
            pos = args.index("tools/dav1d.p/dav1d.c.o")
            self.refusal(cwd, args[:pos] + ["-O1"] + args[pos:])
            for path in ("src/libdav1d.a", "tools/libdav1d_input.a", "tools/libdav1d_output.a"):
                i = args.index(path)
                for replacement in ([], [path, path], ["../"+path], ["libdav1d.a"], ["extra.so"]):
                    self.refusal(cwd, args[:i] + replacement + args[i+1:])
            for extra in ("other.o", "other.a", "other.so", "tools/dav1d", "-O1"):
                self.refusal(cwd, args + [extra])
            obj = cwd / args[pos]
            obj.unlink()
            self.refusal(cwd, args)
            obj.symlink_to("dav1d_cli_parse.c.o")
            self.refusal(cwd, args)
            obj.unlink()

    def test_split_plugin_is_always_denied_and_never_exports_operand(self):
        cwd, args = self.fixture("arm64")
        for token, label in (("-plugin","PLUGIN_SINGLE"), ("--plugin","PLUGIN_DOUBLE"),
                             ("-plugin-opt","PLUGIN_OPT_SINGLE"), ("--plugin-opt","PLUGIN_OPT_DOUBLE")):
            detail = self.refusal(cwd, [token,"/private/secret","--version"])
            self.assertEqual((detail["operand"], detail["form"], detail["role"]), (label,"TOKEN","OTHER"))
            self.assertEqual(detail["knownTokenSha256"],hashlib.sha256(token.encode()).hexdigest())
            self.assertNotIn("secret",str(detail))
            self.refusal(cwd, [token, "x", *args])
        for directory in ("lib","libexec"):
            vector = ["-plugin", f"/usr/{directory}/gcc/x86_64-linux-gnu/13/liblto_plugin.so", "--version"]
            detail = self.refusal(cwd,vector)
            self.assertEqual(detail["role"],"GCC_VERSION_SHAPE")
            self.assertNotIn("liblto",str(detail))
            self.assertEqual(self.refusal(cwd,vector[:-1])["role"],"OTHER")
            self.assertEqual(self.refusal(cwd,vector+["-shared"])["role"],"OTHER")
            del detail["knownTokenSha256"]
            for bad in ({"operand":"OTHER"},{"form":"INLINE"},{"ordinal":2}):
                with self.assertRaises(ValueError):
                    O.public_option({**detail,**bad})

    def test_private_operand_and_modified_projection_rejected(self):
        import android_link_trusted_capture as A
        cwd, _ = self.fixture("arm64")
        with self.assertRaises(O.OptionRefused) as denied:
            O.classify(["-o", "a.out", "-plugin-opt=/private/secret"], cwd, self.work)
        detail = denied.exception.detail
        receipt = self.work / "launcher-refusal.json"
        receipt.write_text(json.dumps(dict(reason="OWNER_UNKNOWN_OPTION", option=detail)))
        public = A.refusal_marker(self.work)
        self.assertNotIn("private", str(public))
        self.assertIsNone(public["option"]["knownTokenSha256"])
        for patch in (dict(family="secret"), dict(ordinal=True), dict(ordinal=0), dict(role="secret"),
                      dict(knownTokenSha256="a"*64), dict(operand="secret"), dict(combination="secret")):
            receipt.write_text(json.dumps(dict(reason="OWNER_UNKNOWN_OPTION", option={**detail, **patch})))
            with self.assertRaises(ValueError):
                A.refusal_marker(self.work)

if __name__=="__main__":unittest.main()
