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

if __name__=="__main__":unittest.main()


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
        return cwd, ["-m", machine, "-pie", "-dynamic-linker", loader, "-o", "tools/dav1d",
                     *O.dav1d_options(arch), "tools/dav1d.p/dav1d.c.o", "tools/dav1d.p/dav1d_cli_parse.c.o",
                     "--as-needed", "--no-undefined", "-O1", "-O1", "--icf=safe", "-z", "max-page-size=16384"]

    def refusal(self, cwd, args):
        with self.assertRaises(O.OptionRefused) as denied:
            O.classify(args, cwd, self.work)
        self.assertEqual(str(denied.exception), "OWNER_UNKNOWN_OPTION")
        return O.public_option(denied.exception.detail)

    def test_proved_r30_combinations_are_not_generic_lto(self):
        for arch in O.DAV1D_TARGETS:
            cwd, args = self.fixture(arch)
            info = self.refusal(cwd, args)
            self.assertEqual((info["family"], info["combination"], info["role"], info["ordinal"]),
                             ("plugin", arch, "DAV1D_CLI", 8))
            self.assertEqual(info["knownTokenSha256"], hashlib.sha256(args[7].encode()).hexdigest())
            self.assertEqual(info["operand"], "CPU_X86_64" if arch == "x86_64" else "CPU_GENERIC")

    def test_untrusted_combination_does_not_match(self):
        cwd, args = self.fixture("arm64")
        for vector in (args[:7] + args[8:], args[:8] + args[9:], args[:8] + args[8:10][::-1] + args[10:],
                       args + [args[7]], args + ["-plugin-opt=O3"], args + ["-shared"],
                       args[:6] + ["tools/other"] + args[7:], args + ["--thinlto-cache-dir=/private"],
                       args + ["-plugin=/private/lib.so"], args + ["--opt-remarks-filename=/private"],
                       args + ["-plugin-opt=save-temps"], args + ["-plugin-opt=-load=/private"]):
            self.assertEqual(self.refusal(cwd, vector)["combination"], "OTHER")
        (cwd / "args.rsp").write_text(" ".join(args))
        self.assertEqual(self.refusal(cwd, ["@args.rsp"])["combination"], "OTHER")
        self.assertEqual(self.refusal(self.root, args)["combination"], "OTHER")
        selected = next(iter(C.exact_roles(self.work)))
        self.assertEqual(self.refusal(cwd, args[:6] + [str(selected)] + args[7:])["role"], "SELECTED")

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
