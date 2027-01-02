import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

import windows_promotion as w

HEAD="a"*40
RUN={"id":42,"head_sha":HEAD,"run_attempt":1}
VERSION="0.6.0"
BASE=f"rillframe-media-windows-x64-{VERSION}"
IMAGE="sha256:"+"b"*64


def raw_zip(files):
    out=io.BytesIO()
    with ZipFile(out,"w") as z:
        for name,raw in files.items():z.writestr(name,raw)
    return out.getvalue()


def sums(files):
    return "".join(f"{w.whole.sha(raw)}  ./{name}\n" for name,raw in sorted(files.items())).encode("ascii")


def identity(raw):return {"bytes":len(raw),"sha256":w.whole.sha(raw)}


def build_files(*, source_drift=False, runtime_drift=False, complete=False, bad_smoke=False, case_collision=False):
    run=w.handoff.same_run(w.identity_env(RUN,VERSION),IMAGE)
    src_files={"rebuild/relink-smoke.json":b"{}\n","sources/fixture.tar.xz":b"source"}

    config=b"#define CONFIG_GPL 0\n#define CONFIG_NONFREE 0\n#define CONFIG_VERSION3 1\n#define CONFIG_LCMS2 1\n#define CONFIG_VULKAN 1\n"
    dll=bytearray(70);dll[:2]=b"MZ";struct.pack_into("<I",dll,60,64);dll[64:]=b"PE\0\0\x64\x86"
    files={n:n.encode() for n in w.package.RUNTIME_ALLOWED}
    files.update({"build/recipe.txt":(HEAD+"\n").encode(),"build/config.h":config,"runtime/libmpv-2.dll":bytes(dll)})
    digest=w.whole.sha(bytes(dll))
    extra_index={}
    if complete:
        # Synthetic exact receipt shape exercises the real composite consumer
        # validator; this is not native build/playback evidence.
        import relink_smoke as relink
        stages=[f"{i:02d}-fixture" for i in range(89)]+["50-libopus"]
        selected={};notices={}
        locator={"origin":"https://example.invalid/fixture","kind":"git","revision":"c"*40}
        for stage in stages:
            name=f"source-cache/{stage}_"+"d"*64+".tar.xz";src_files[name]=b"synthetic selected source"
            selected[name]={"unknown_payload_member_count":0,"omission_dispositions":[],
                **({"unused_model_profile":{"omitted_member_count":30}} if stage=="50-libopus" else {})}
            notice=f"licenses/third-party/{stage}/0001-LICENSE";raw=b"synthetic fixture license"
            files[notice]=src_files[notice]=raw
            notices[stage]={"source_roots":{".":locator},"notices":[{"source_root":".","source":locator,"path":notice,"source_path":"LICENSE","relative_path":"LICENSE",**identity(raw)}]}
        notice_index=w.whole.canonical({**run,"stages":notices,"complete_notices_verified":False})
        files["licenses/third-party/index.json"]=src_files["licenses/third-party/index.json"]=notice_index
        files["licenses/toolchain/same-image.json"]=w.whole.canonical({**run,"verified":{"linked_toolchain_inputs":[]}})
        libs={};plan_inputs={}
        for lib in sorted(relink.FFMPEG_ARCHIVES):
            key="inputs/prefix/lib/"+lib;name="rebuild/sdk/"+key;raw=("synthetic archive "+lib).encode()
            src_files[name]=raw;plan_inputs[key]=identity(raw);libs[lib]={"path":name,**identity(raw)}
        sdk_plan={**run,"inputs":plan_inputs,"toolchain":{}};sdk_index={**run,"members":{}}
        src_files["rebuild/sdk/relink-plan.json"]=w.whole.canonical(sdk_plan)
        src_files["rebuild/sdk/sdk-index.json"]=w.whole.canonical(sdk_index)
        common={"api_version":2,"synthetic_pcm_decoded":True,"eof":True}
        smoke={**run,"schema":"windows-libavutil-relink-smoke-v1","original_runtime_sha256":digest,
            "baseline":{**common,"modified_marker":False},"replacement":{**common,"modified_marker":not bad_smoke},
            "served_source_member_verified":True,"full_companion_only_rebuild_verified":False,"test_dll_uploaded":False,
            "original_archive_sha256":libs["libavutil.a"]["sha256"],"sdk_plan_sha256":w.whole.sha(w.whole.canonical(sdk_plan)),
            "sdk_export_index_sha256":w.whole.sha(w.whole.canonical(sdk_index)),"clean_sdk_relink_verified":True,
            "original_prefix_and_work_hidden_during_link":True,"served_source_archive_sha256":w.whole.sha(files["sources/ffmpeg.tar.gz"])}
        src_files["rebuild/relink-smoke.json"]=w.whole.canonical(smoke)
        src_files["rebuild/uncombined/index.json"]=w.whole.canonical({**run,"libraries":libs})
        src_files["rebuild/gme-lgpl-profile.json"]=w.whole.canonical({**run,"verified":{"gpl_mame_member_absent":True}})
        extra_index={"source_cache_selection":selected,"unresolved_source_policy":[],
            "actual_linked_component_roles":[{"role_id":"e"*64,"source_role":"stage:00-fixture","required_source_status":"observed_stage_public_source_selection_review_required"}]}
    if case_collision:src_files["sources/Fixture.tar.xz"]=b"aliased separate part source"
    idx={"schema":"windows-source-companion-candidate-v1",**run,**w.handoff.NEGATIVE,**extra_index,
         "members":{n:identity(b) for n,b in src_files.items()}}
    index=w.whole.canonical(idx)
    if source_drift:src_files["sources/fixture.tar.xz"]=b"changed"
    src_files["source-companion-index.json"]=index
    if runtime_drift:files["runtime/libmpv-2.dll"]=bytes(dll)+b"tamper"
    receipt={"schema":"windows-consumer-package-candidate-v1",**run,**w.handoff.NEGATIVE,"status":"LOCAL_CONSUMER_LAYOUT_ONLY",
             "runtime_binary_sha256":digest,"source_companion_index_sha256":w.whole.sha(index)}
    files["build/consumer-candidate.json"]=w.whole.canonical(receipt)
    def asset(name,contents):
        manifest=sums(contents);zip_raw=raw_zip({**contents,"SHA256SUMS":manifest})
        return {"name":name,**identity(zip_raw),"checksums_sha256":w.whole.sha(manifest)},zip_raw
    runtime,rt=asset(BASE+".zip",files);runtime["runtime_binary_sha256"]=digest
    extra_parts=[];extra_files={}
    if case_collision:
        part,part_raw=asset(BASE+"-source-02.zip",{"sources/Fixture.tar.xz":src_files.pop("sources/Fixture.tar.xz")})
        extra_parts.append(part);extra_files[part["name"]]=part_raw
    source,st=asset(BASE+"-source-01.zip",src_files)
    doc={"schema":"windows-consumer-candidate-package-set-v1",**run,**w.handoff.NEGATIVE,"status":"LOCAL_CONSUMER_LAYOUT_AND_FILTERED_SOURCE_ONLY",
         "runtime":runtime,"source":{"index_sha256":w.whole.sha(index),"parts":[source,*extra_parts]},"bytes_uploaded":False,
         "base_toolchain_full_source_verified":False,"public_source_policy_complete":False}
    return {runtime["name"]:rt,source["name"]:st,**extra_files,"package-set.json":w.whole.canonical(doc)}


class WindowsOrdinaryPromotion(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name).resolve()

    def write_outer(self,files,name="outer.zip"):
        path=self.root/name;path.write_bytes(raw_zip(files));return path

    def args(self,**overrides):
        return argparse.Namespace(expected_head=HEAD,artifact_id="123",artifact_sha256="a"*64,
              package_set_sha256="b"*64,reviewed_scope_sha256="c"*64,version=VERSION,run_id="42",publish=False,**overrides)

    def test_missing_ticket_rejected_before_network(self):
        for key in ("expected_head","artifact_id","artifact_sha256","package_set_sha256","reviewed_scope_sha256"):
            a=self.args();setattr(a,key,"")
            with self.subTest(key=key),patch.object(w,"hosted_run") as run,patch.object(w.p,"release") as release:
                with self.assertRaisesRegex(ValueError,"exact reviewed ordinary candidate ticket"):w.promote(a)
                run.assert_not_called();release.assert_not_called()
        a=self.args();a.publish=True
        with patch.object(w,"hosted_run") as run,patch.dict(w.os.environ,{},clear=True):
            with self.assertRaisesRegex(ValueError,"exact main first-attempt promoter"):w.promote(a)
            run.assert_not_called()

    def test_exact_run_requires_successful_actual_gate_steps(self):
        job={"name":"build","run_id":42,"head_sha":HEAD,"run_attempt":1,"status":"completed","conclusion":"success",
             "steps":[{"name":n,"status":"completed","conclusion":"success"} for n in sorted(w.REQUIRED_STEPS)]}
        with patch.object(w.p,"run_metadata",return_value=RUN) as metadata,patch.object(w.p,"api",return_value={"total_count":1,"jobs":[job]}):
            self.assertEqual(w.hosted_run("42",w.ticket(self.args())),RUN)
            metadata.assert_called_once_with(w.REPO,"42",w.WORKFLOW,"main","workflow_dispatch",469218305)
        for name in sorted(w.REQUIRED_STEPS):
            altered={**job,"steps":[{**r,"conclusion":"skipped"} if r["name"]==name else r for r in job["steps"]]}
            with patch.object(w.p,"run_metadata",return_value=RUN),patch.object(w.p,"api",return_value={"total_count":1,"jobs":[altered]}):
                with self.assertRaisesRegex(ValueError,"required actual gate steps"):w.hosted_run("42",w.ticket(self.args()))
        with patch.object(w.p,"run_metadata",return_value={**RUN,"run_attempt":2}):
            with self.assertRaisesRegex(ValueError,"head/attempt"):w.hosted_run("42",w.ticket(self.args()))

    def test_original_artifact_id_digest_and_exact_run_binding(self):
        content=raw_zip(build_files());a=self.args();a.artifact_sha256=w.whole.sha(content);t=w.ticket(a)
        row={"id":123,"name":f"windows-reviewed-consumer-candidate-{VERSION}-{HEAD}","digest":"sha256:"+a.artifact_sha256,
             "expired":False,"size_in_bytes":len(content)}
        listing={"total_count":1,"artifacts":[row]};detail={**row,"workflow_run":{"id":42,"head_sha":HEAD}}
        def transfer(*args,stdout,**kwargs):stdout.write(content)
        with patch.object(w.p,"api",side_effect=[listing,detail]),patch.object(w.subprocess,"run",side_effect=transfer) as fetch:
            target=self.root/"hosted.zip";w.download(RUN,VERSION,t,target);self.assertEqual(target.read_bytes(),content)
            fetch.assert_called_once()
        for changed in ({**row,"id":999},{**row,"digest":"sha256:"+"0"*64},{**row,"expired":True}):
            with patch.object(w.p,"api",return_value={"total_count":1,"artifacts":[changed]}),patch.object(w.subprocess,"run") as fetch:
                with self.assertRaisesRegex(ValueError,"artifact differs from reviewed ticket"):w.download(RUN,VERSION,t,self.root/"wrong.zip")
                fetch.assert_not_called()
        with patch.object(w.p,"api",side_effect=[listing,{**detail,"workflow_run":{"id":43,"head_sha":HEAD}}]),patch.object(w.subprocess,"run") as fetch:
            with self.assertRaisesRegex(ValueError,"original artifact/run identity"):w.download(RUN,VERSION,t,self.root/"wrong-run.zip")
            fetch.assert_not_called()

    def test_historical_scope_exact_commit_not_current_checkout(self):
        root=self.root/"git";root.mkdir()
        def git(*args):return subprocess.check_output(["git","-C",str(root),*args],stderr=subprocess.DEVNULL).decode().strip()
        git("init","-q");git("config","user.name","Fixture");git("config","user.email","fixture@example.invalid")
        pin=root/w.review.PINS_PATH;pin.parent.mkdir();pin.write_bytes(b"{}")
        (root/"producer.py").write_bytes(b"reviewed exact code")
        git("add",".");git("commit","-qm","producer")
        first=git("rev-parse","HEAD");tree=w.review.reviewed_tree_sha(root,first)
        scope={"schema":w.review.SCHEMA,"candidate_version":VERSION,"source_pins_sha256":w.whole.sha(pin.read_bytes()),
                "reviewed_producer_tree_sha256":tree,"review_status":"INDEPENDENT_SCOPE_REVIEWED",
                "source_and_notice_scope_reviewed":True,"required_corresponding_source_reviewed":True,"replacement_or_relink_route_reviewed":True,
                "source_replacement_route":"fixture exact reviewed required public source and relink route",
                "reviewed_omission_categories":{},"reviewed_exact_omissions":{},"reviewed_notice_absence_roots":[],
                "reviewed_linked_source_roles":["stage:fixture"]}
        path=root/w.review.SCOPE_PATH;path.write_bytes(w.whole.canonical(scope));git("add",".");git("commit","-qm","scope")
        head=git("rev-parse","HEAD");t={"head":head,"reviewed_scope_sha256":w.whole.sha(path.read_bytes())}
        # The current promoter can be a later commit: verify the exact historical
        # producer tree/bytes without checking out or running its code.
        (root/"producer.py").write_bytes(b"later unreviewed code");git("add",".");git("commit","-qm","later change")
        self.assertEqual(w.historical_scope(root,VERSION,t),scope)
        with self.assertRaisesRegex(ValueError,"distribution scope"):
            w.historical_scope(root,VERSION,{**t,"head":git("rev-parse","HEAD")})
        with self.assertRaisesRegex(ValueError,"scope differs from ticket"):
            w.historical_scope(root,VERSION,{**t,"reviewed_scope_sha256":"0"*64})

    def test_outer_archive_exact_ticket_and_no_extra_or_link(self):
        files=build_files();outer=self.write_outer(files);t={"package_set_sha256":w.whole.sha(files["package-set.json"])}
        dest=self.root/"valid";w.unpack_outer(outer,dest,VERSION,t)
        self.assertEqual({p.name:p.read_bytes() for p in dest.iterdir()},files)
        for i,name in enumerate(("../outside.zip","raw-map.txt",BASE+"-source-17.zip")):
            with self.assertRaisesRegex(ValueError,"outer candidate member"):
                w.unpack_outer(self.write_outer({**files,name:b"unreviewed"},f"bad-{i}.zip"),self.root/f"bad-{i}",VERSION,t)
        with self.assertRaisesRegex(ValueError,"package-set digest"):
            w.unpack_outer(outer,self.root/"wrong-hash",VERSION,{"package_set_sha256":"0"*64})
        linked=self.root/"linked.zip"
        with ZipFile(linked,"w") as z:
            for name,raw in files.items():
                info=ZipInfo(name);info.external_attr=(0o120777 if name==BASE+".zip" else 0o100644)<<16;z.writestr(info,raw)
        with self.assertRaisesRegex(ValueError,"outer candidate member"):w.unpack_outer(linked,self.root/"link",VERSION,t)

    def test_actual_structural_and_per_member_gates_then_mandatory_review_verifier(self):
        files=build_files();outer=self.write_outer(files);t={"package_set_sha256":w.whole.sha(files["package-set.json"])}
        dest=self.root/"valid";w.unpack_outer(outer,dest,VERSION,t)
        # Structural fixture alone is NOT a valid released source/relink package.
        with self.assertRaises((ValueError,KeyError)):
            w.verify_bytes(dest,RUN,VERSION,{},t)
        # Exact routing test: only a positive mandatory complete existing verifier
        # can reach asset return, and all original asset bytes remain unchanged.
        with patch.object(w.review,"verify_public_package",return_value=True) as gate:
            assets=w.verify_bytes(dest,RUN,VERSION,{"reviewed":"fixture"},t)
            gate.assert_called_once();self.assertEqual({p.name:p.read_bytes() for p in assets},files)
        with patch.object(w.review,"verify_public_package",return_value=False):
            with self.assertRaisesRegex(ValueError,"source/notice/relink/playback"):
                w.verify_bytes(dest,RUN,VERSION,{},t)
        for key,reason in (("source_drift","source index actual member"),("runtime_drift","actual DLL digest")):
            changed=build_files(**{key:True});out=self.root/key;out.mkdir()
            for name,raw in changed.items():(out/name).write_bytes(raw)
            with patch.object(w.review,"verify_public_package") as gate:
                with self.assertRaisesRegex(ValueError,reason):
                    w.verify_bytes(out,RUN,VERSION,{}, {"package_set_sha256":w.whole.sha(changed["package-set.json"])})
                gate.assert_not_called()

    def test_real_composite_scope_sdk_notice_and_playback_fixture(self):
        scope={"reviewed_omission_categories":{},"reviewed_exact_omissions":{},"reviewed_notice_absence_roots":[],
               "reviewed_linked_source_roles":["stage:00-fixture"]}
        for bad in (True,False):
            files=build_files(complete=True,bad_smoke=bad);out=self.root/f"complete-{bad}";out.mkdir()
            for name,raw in files.items():(out/name).write_bytes(raw)
            t={"package_set_sha256":w.whole.sha(files["package-set.json"])}
            if bad:
                with self.assertRaisesRegex(ValueError,"representative replacement/GME"):
                    w.verify_bytes(out,RUN,VERSION,scope,t)
            else:
                assets=w.verify_bytes(out,RUN,VERSION,scope,t)
                self.assertEqual({p.name:p.read_bytes() for p in assets},files)
                with self.assertRaisesRegex(ValueError,"unreviewed actual linked source role"):
                    w.verify_bytes(out,RUN,VERSION,{**scope,"reviewed_linked_source_roles":[]},t)

    def test_global_casefold_collision_across_source_parts(self):
        files=build_files(case_collision=True);out=self.root/"cross-part";out.mkdir()
        for name,raw in files.items():(out/name).write_bytes(raw)
        t={"package_set_sha256":w.whole.sha(files["package-set.json"])}
        with patch.object(w.review,"verify_public_package") as gate:
            with self.assertRaisesRegex(ValueError,"casefold-aliased source part"):
                w.verify_bytes(out,RUN,VERSION,{},t)
            gate.assert_not_called()

    def test_exact_windows_draft_resumption_and_no_duplicate_upload(self):
        a=self.args();t=w.ticket(a);tag="windows-v"+VERSION;title=w.windows_release_title(VERSION);notes=w.windows_release_notes(RUN,t)
        paths=[self.root/"runtime.zip",self.root/"source.zip"]
        for path in paths:path.write_bytes(path.name.encode())
        def row(path):return {"name":path.name,"size":path.stat().st_size,"digest":"sha256:"+w.p.digest(path),"state":"uploaded"}
        ref={"ref":"refs/tags/"+tag,"object":{"type":"commit","sha":HEAD}}
        state={"tagName":tag,"name":title,"body":notes,"isDraft":True,"isPrerelease":False,"assets":[row(paths[0])]}
        uploads=[];edits=[]
        def gh(*args):
            if args[0]=="api":return (tag+"\n").encode()
            if args[:2]==("release","view"):return json.dumps(state).encode()
            if args[:2]==("release","edit"):
                edits.append(args);state["isDraft"]=False;return b"published"
            raise AssertionError(args)
        def upload(tag_value,path):uploads.append(path.name);self.assertEqual(tag_value,tag);state["assets"].append(row(path))
        with patch.object(w.subprocess,"run",return_value=argparse.Namespace(returncode=0)), \
             patch.object(w.p,"api",return_value=ref),patch.object(w.p,"gh",side_effect=gh), \
             patch.object(w,"windows_gh_upload",side_effect=upload):
            w.publish_windows(RUN,VERSION,t,paths,self.root)
            self.assertEqual(set(uploads),{"source.zip","SHA256SUMS"});self.assertEqual(len(edits),1)
            # Same exact already published ticket is read-only idempotent.
            w.publish_windows(RUN,VERSION,t,paths,self.root)
            self.assertEqual(len(uploads),2);self.assertEqual(len(edits),1)
            state["isDraft"]=True;state["assets"]=[{**row(paths[0]),"state":"starter"}]
            with self.assertRaisesRegex(ValueError,"incomplete, unexpected or digest mismatch"):
                w.publish_windows(RUN,VERSION,t,paths,self.root)
            state["assets"]=[];state["body"]="another ticket"
            with self.assertRaisesRegex(ValueError,"ticket identity differs"):
                w.publish_windows(RUN,VERSION,t,paths,self.root)
            self.assertEqual(len(uploads),2);self.assertEqual(len(edits),1)
        with patch.object(w.subprocess,"check_output",return_value=b"ok") as large:
            w.windows_gh_upload(tag,paths[0]);self.assertEqual(large.call_args.kwargs["timeout"],1800)
            self.assertNotIn("--clobber",large.call_args.args[0])

    def test_fresh_draft_partial_upload_timeout_leaves_unpublished_then_resumes(self):
        t=w.ticket(self.args());tag="windows-v"+VERSION;title=w.windows_release_title(VERSION);notes=w.windows_release_notes(RUN,t)
        paths=[self.root/"runtime.zip",self.root/"source.zip"]
        for path in paths:path.write_bytes(path.name.encode())
        ref={"ref":"refs/tags/"+tag,"object":{"type":"commit","sha":HEAD}}
        state={"exists":False,"created":False,"draft":{"tagName":tag,"name":title,"body":notes,
               "isDraft":True,"isPrerelease":False,"assets":[]}}
        edits=[];attempts=[]
        def gh(*args):
            if args[0]=="api":
                if "POST" in args:state["exists"]=True;return json.dumps(ref).encode()
                return (tag+"\n").encode() if state["created"] else b""
            if args[:2]==("release","create"):
                self.assertNotIn(str(paths[0]),args);state["created"]=True;return b"draft"
            if args[:2]==("release","view"):return json.dumps(state["draft"]).encode()
            if args[:2]==("release","edit"):
                edits.append(args);state["draft"]["isDraft"]=False;return b"published"
            raise AssertionError(args)
        def upload(tag_value,path):
            attempts.append(path.name)
            state["draft"]["assets"].append({"name":path.name,"size":path.stat().st_size,
                "digest":"sha256:"+w.p.digest(path),"state":"uploaded"})
            if len(attempts)==1:raise subprocess.TimeoutExpired("upload",1800)
        with patch.object(w.subprocess,"run",side_effect=lambda *a,**k:argparse.Namespace(returncode=0 if state["exists"] else 2)), \
             patch.object(w.p,"api",return_value=ref),patch.object(w.p,"gh",side_effect=gh),patch.object(w,"windows_gh_upload",side_effect=upload):
            with self.assertRaises(subprocess.TimeoutExpired):w.publish_windows(RUN,VERSION,t,paths,self.root)
            self.assertTrue(state["draft"]["isDraft"]);self.assertEqual(edits,[])
            w.publish_windows(RUN,VERSION,t,paths,self.root)
            self.assertEqual(len(attempts),3);self.assertEqual(len(set(attempts)),3);self.assertEqual(len(edits),1)

    def test_existing_tag_without_ticket_or_wrong_target_never_mutated(self):
        t=w.ticket(self.args());tag="windows-v"+VERSION;path=self.root/"runtime.zip";path.write_bytes(b"runtime")
        with patch.object(w.subprocess,"run",return_value=argparse.Namespace(returncode=0)), \
             patch.object(w.p,"gh",return_value=b"") as gh,patch.object(w,"windows_gh_upload") as upload:
            with self.assertRaisesRegex(ValueError,"lacks an exact resumable draft"):
                w.publish_windows(RUN,VERSION,t,[path],self.root)
            gh.assert_called_once();upload.assert_not_called()
        wrong={"ref":"refs/tags/"+tag,"object":{"type":"commit","sha":"f"*40}}
        with patch.object(w.subprocess,"run",return_value=argparse.Namespace(returncode=0)), \
             patch.object(w.p,"api",return_value=wrong),patch.object(w.p,"gh",return_value=(tag+"\n").encode()) as gh, \
             patch.object(w,"windows_gh_upload") as upload:
            with self.assertRaisesRegex(ValueError,"tag differs from approved"):
                w.publish_windows(RUN,VERSION,t,[path],self.root)
            gh.assert_called_once();upload.assert_not_called()

    def test_release_never_called_after_required_gate_failure(self):
        args=self.args()
        with patch.object(w,"hosted_run",return_value=RUN),patch.object(w,"historical_scope",return_value={}), \
             patch.object(w,"download"),patch.object(w,"unpack_outer"),patch.object(w,"verify_bytes",side_effect=ValueError("required source missing")), \
             patch.object(w.p,"release") as release:
            with self.assertRaisesRegex(ValueError,"required source missing"):w.promote(args)
            release.assert_not_called()
        with patch.object(w,"hosted_run",return_value=RUN),patch.object(w,"historical_scope",return_value={}), \
             patch.object(w,"download"),patch.object(w,"unpack_outer"),patch.object(w,"verify_bytes",return_value=[self.root/BASE]), \
             patch.object(w.p,"release") as release:
            w.promote(args)
            release.assert_called_once();self.assertFalse(release.call_args.args[-1])


class WindowsSameRunPublicationTests(unittest.TestCase):
    def context(self):
        return {"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":w.REPO,"GITHUB_REF":"refs/heads/main",
                "GITHUB_WORKFLOW_REF":w.REPO+"/"+w.WORKFLOW+"@refs/heads/main",
                "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
                "GITHUB_RUN_ID":"42","GITHUB_SHA":HEAD,"GITHUB_JOB":"release"}

    def fixture(self):
        run={**RUN,"path":w.WORKFLOW,"head_branch":"main","event":"workflow_dispatch",
             "workflow_id":w.WORKFLOW_ID,"status":"in_progress","conclusion":None,
             "head_repository":{"full_name":w.REPO},"repository":{"full_name":w.REPO}}
        common={"run_id":42,"head_sha":HEAD,"run_attempt":1}
        build={**common,"id":100,"name":"build","status":"completed","conclusion":"success",
               "steps":[{"name":n,"status":"completed","conclusion":"success"} for n in w.SAME_RUN_REQUIRED_STEPS]}
        release={**common,"id":101,"name":"release","status":"in_progress","conclusion":None,
                 "steps":[{"name":w.SAME_RUN_RELEASE_STEP,"status":"in_progress","conclusion":None}]}
        return run,build,release

    def test_live_same_run_exact_and_negative_identities(self):
        from unittest.mock import patch
        t={"head":HEAD};run,build,release=self.fixture()
        def observe(*,ctx=None,actual=None,attempt=None,jobs=None,main=HEAD):
            actual=run if actual is None else actual
            attempt=actual if attempt is None else attempt
            jobs=[build,release] if jobs is None else jobs
            with patch.dict(w.os.environ,self.context() if ctx is None else ctx,clear=True), \
                 patch.object(w.p,"api",side_effect=[actual,attempt,{"object":{"sha":main}},{"total_count":len(jobs),"jobs":jobs}]):
                return w.hosted_run("42",t,same_run=True)
        self.assertEqual(observe(),run)
        for key in self.context():
            with self.subTest(key=key),self.assertRaises(ValueError):
                observe(ctx={**self.context(),key:"wrong"})
        for kwargs in (dict(actual={**run,"head_sha":"b"*40}),dict(attempt={**run,"run_attempt":2}),
                       dict(actual={**run,"status":"completed","conclusion":"success"}),
                       dict(main="b"*40),dict(jobs=[build]),dict(jobs=[build,{**release,"name":"other"}]),
                       dict(jobs=[{**build,"conclusion":"failure"},release]),
                       dict(jobs=[build,{**release,"run_attempt":2}]),dict(jobs=[build,{**release,"steps":[]}]),dict(jobs=[build,{**release,"id":100}]),dict(jobs=[build,{**release,"run_attempt":True}]),
                       dict(jobs=[{**build,"steps":[s for s in build["steps"] if s["name"]!="Bind verified public package-set digest for same-run release"]},release]),
                       dict(jobs=[{**build,"steps":[{**s,"conclusion":"skipped"} for s in build["steps"]]},release])):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):observe(**kwargs)

    def test_manual_promotion_accepts_exact_inert_sibling_not_live_release(self):
        run,build,release=self.fixture()
        run={**run,"status":"completed","conclusion":"success"}
        build={**build,"steps":[{**s,"conclusion":"skipped"} if s["name"] not in w.REQUIRED_STEPS else s for s in build["steps"]]}
        release={**release,"status":"completed","conclusion":"skipped","steps":[]}
        for jobs,accepted in (([build,release],True),([build,{**release,"conclusion":"success"}],False),
                              ([build,{**release,"name":"other"}],False),
                              ([{**build,"steps":[{**s,"conclusion":"success"} for s in build["steps"]]},release],False)):
            with self.subTest(accepted=accepted),patch.object(w.p,"run_metadata",return_value=run), \
                 patch.object(w.p,"api",return_value={"total_count":2,"jobs":jobs}):
                if accepted:self.assertEqual(w.hosted_run("42",{"head":HEAD}),run)
                else:
                    with self.assertRaises(ValueError):w.hosted_run("42",{"head":HEAD})

    def test_three_job_producer_requires_exact_skipped_base_qualification(self):
        run,build,release=self.fixture()
        base={"name":"base_qualification","id":102,"run_id":42,"head_sha":HEAD,"run_attempt":1,
              "status":"completed","conclusion":"skipped","steps":[]}
        def observe(rows,*,same_run=True,total_count=None):
            result={"total_count":len(rows) if total_count is None else total_count,"jobs":rows}
            if same_run:
                with patch.dict(w.os.environ,self.context(),clear=True),patch.object(w.p,"api",side_effect=[run,run,{"object":{"sha":HEAD}},result]):
                    return w.hosted_run("42",{"head":HEAD},same_run=True)
            completed={**run,"status":"completed","conclusion":"success"}
            with patch.object(w.p,"run_metadata",return_value=completed),patch.object(w.p,"api",return_value=result):
                return w.hosted_run("42",{"head":HEAD})
        self.assertEqual(observe([base,build,release]),run)
        manual_build={**build,"steps":[{**s,"conclusion":"skipped"} if s["name"] not in w.REQUIRED_STEPS else s for s in build["steps"]]}
        manual_release={**release,"status":"completed","conclusion":"skipped","steps":[]}
        self.assertEqual(observe([manual_build,manual_release,base],same_run=False),{**run,"status":"completed","conclusion":"success"})
        for change in ({"name":"other"},{"name":"build"},{"id":100},{"id":101},{"id":True},{"id":0},
                       {"run_id":43},{"run_id":42.0},{"head_sha":"b"*40},{"run_attempt":2},{"run_attempt":True},
                       {"status":"in_progress"},{"conclusion":"success"},{"conclusion":None},
                       {"steps":[{"name":"Inspect exact proposed immutable Windows base only","status":"completed","conclusion":"skipped"}]},
                       {"steps":None}):
            bad={**base,**change}
            for same_run,rows in ((True,[build,release,bad]),(False,[manual_build,manual_release,bad])):
                with self.subTest(change=change,same_run=same_run),self.assertRaises(ValueError):observe(rows,same_run=same_run)
        for rows,total in (([base,build,release],2),([base,build,release],3.0),([base,build,release,{**base,"id":103}],4),
                           ([base,build,{**release,"name":"other"}],3),([base,{**build,"id":101},release],3)):
            with self.subTest(rows=rows,total=total),self.assertRaises(ValueError):observe(rows,total_count=total)
        with self.assertRaises(ValueError):observe([base,build,{**release,"status":"completed","conclusion":"success"}])
        with self.assertRaises(ValueError):observe([base,manual_build,{**manual_release,"conclusion":"success"}],same_run=False)

    def test_same_run_rechecks_artifact_and_only_then_publishes(self):
        args=argparse.Namespace(expected_head=HEAD,artifact_id="43",artifact_sha256="b"*64,
            package_set_sha256="c"*64,reviewed_scope_sha256="d"*64,version=VERSION,run_id="42",
            same_run_windows=True,publish=True)
        row={"id":43,"digest":"sha256:"+"b"*64}
        for after in (row,{**row,"id":44}):
            with self.subTest(after=after),patch.dict(w.os.environ,self.context(),clear=True), \
                 patch.object(w,"hosted_run",return_value=RUN) as hosted,patch.object(w,"historical_scope",return_value={}), \
                 patch.object(w,"download",return_value=row),patch.object(w,"unpack_outer"), \
                 patch.object(w,"verify_bytes",return_value=[]),patch.object(w,"candidate_artifact",return_value=after), \
                 patch.object(w.p,"digest",return_value="b"*64),patch.object(w,"publish_windows") as publish:
                if after==row:
                    w.promote(args);publish.assert_called_once()
                    self.assertEqual(hosted.call_count,2)
                    fence=publish.call_args.kwargs["before_publish"]
                    fence()
                    self.assertEqual(hosted.call_count,3)
                    hosted.side_effect=ValueError("Windows same-run producer main moved")
                    with self.assertRaisesRegex(ValueError,"main moved"):fence()
                else:
                    with self.assertRaisesRegex(ValueError,"artifact changed before publication"):w.promote(args)
                    publish.assert_not_called()
                    self.assertEqual(hosted.call_count,1)
                self.assertTrue(all(c.kwargs=={"same_run":True} for c in hosted.call_args_list))

    def test_same_run_final_fence_refuses_draft_after_upload_when_head_moves(self):
        args=argparse.Namespace(expected_head=HEAD,artifact_id="43",artifact_sha256="b"*64,
            package_set_sha256="c"*64,reviewed_scope_sha256="d"*64,version=VERSION,run_id="42",
            same_run_windows=True,publish=True)
        ticket=w.ticket(args);tag="windows-v"+VERSION
        ref={"ref":"refs/tags/"+tag,"object":{"type":"commit","sha":HEAD}}
        state={"tagName":tag,"name":w.windows_release_title(VERSION),"body":w.windows_release_notes(RUN,ticket),
               "isDraft":True,"isPrerelease":False,"assets":[]}
        uploads=[];edits=[];current={"head":HEAD,"status":"in_progress"}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);assets=[root/"runtime.zip",root/"source.zip"]
            for path in assets:path.write_bytes(path.name.encode())
            def gh(*args):
                if args[0]=="api":return (tag+"\n").encode()
                if args[:2]==("release","view"):return json.dumps(state).encode()
                if args[:2]==("release","edit"):
                    edits.append(args);state["isDraft"]=False;return b"published"
                raise AssertionError(args)
            def upload(tag_value,path):
                self.assertEqual(tag_value,tag);uploads.append(path.name)
                state["assets"].append({"name":path.name,"size":path.stat().st_size,
                    "digest":"sha256:"+w.p.digest(path),"state":"uploaded"})
                # Simulate a main movement/cancel after actual draft uploads.
                current.update(head="f"*40,status="cancelled")
            def fence():
                self.assertEqual(set(uploads),{"runtime.zip","source.zip","SHA256SUMS"})
                w.p.need(current=={"head":HEAD,"status":"in_progress"},"Windows same-run producer main moved or cancelled")
            with patch.object(w.subprocess,"run",return_value=argparse.Namespace(returncode=0)), \
                 patch.object(w.p,"api",return_value=ref),patch.object(w.p,"gh",side_effect=gh), \
                 patch.object(w,"windows_gh_upload",side_effect=upload):
                with self.assertRaisesRegex(ValueError,"main moved or cancelled"):
                    w.publish_windows(RUN,VERSION,ticket,assets,root,before_publish=fence)
                self.assertTrue(state["isDraft"]);self.assertEqual(edits,[])
                self.assertEqual(len(state["assets"]),3)

    def test_same_run_cli_requires_publish_and_exact_context(self):
        t={"head":HEAD}
        self.assertIsNone(w.same_run_context(self.context(),"42",t))
        for ctx in ({**self.context(),"GITHUB_WORKFLOW_REF":w.PROMOTER}, {**self.context(),"GITHUB_JOB":"build"}):
            with self.assertRaises(ValueError):w.same_run_context(ctx,"42",t)


if __name__=="__main__":unittest.main()
