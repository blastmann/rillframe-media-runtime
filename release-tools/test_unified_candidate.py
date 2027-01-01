import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

spec=importlib.util.spec_from_file_location("candidate_review",Path(__file__).with_name("inspect-unified-candidate.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
HEAD="a"*40; RUN=123; VERSION="0.4.0"


def sha(b):return hashlib.sha256(b).hexdigest()
def encode(v):return (json.dumps(v,sort_keys=True,separators=(",",":"))+"\n").encode()
def row(b):return {"bytes":len(b),"sha256":sha(b)}
def zip_bytes(files):
    out=io.BytesIO()
    with ZipFile(out,"w") as z:
        for n,b in files.items():z.writestr(n,b)
    return out.getvalue()
def sums(files):return "".join(f"{sha(b)}  {n}\n" for n,b in sorted(files.items())).encode()
def candidate_name(platform):return f"rillframe-media-{'windows-x64' if platform=='windows' else 'android'}-candidate-{VERSION}-{HEAD}"
def identity(platform):return {"schema":f"rillframe-{platform}-media-fresh-candidate-v1","candidate_version":VERSION,"recipe_revision":HEAD,"run_id":RUN,"run_attempt":1,"runtime_artifact_name":candidate_name(platform),"status":"BUILD_CANDIDATE_ONLY",**{k:False for k in (m.WIN_FLAGS if platform=="windows" else m.FLAGS)}}


def run_fixture(platform,conclusion="failure"):
    run={"id":RUN,"path":m.WORKFLOW,"workflow_id":m.WORKFLOW_ID,"head_branch":"main","head_sha":HEAD,"event":"workflow_dispatch","run_attempt":1,"status":"completed","conclusion":conclusion,"head_repository":{"full_name":m.REPO},"repository":{"full_name":m.REPO},"created_at":"2026-12-26T10:00:00Z","run_started_at":"2026-12-26T10:00:01Z","updated_at":"2026-12-26T11:00:00Z"}
    def job(n,i,c,steps=()):return {"name":n,"id":i,"run_id":RUN,"head_sha":HEAD,"run_attempt":1,"status":"completed","conclusion":c,"started_at":"2026-12-26T10:01:00Z","completed_at":"2026-12-26T10:59:00Z","steps":[{"name":s,"status":"completed","conclusion":"success"} for s in steps]}
    other="android" if platform=="windows" else "windows"
    jobs=[job("validate",1,"success"),job(platform+" / build",2,"success",m.STEPS[platform]),job(other+" / build" if conclusion=="failure" else other,3,"failure" if conclusion=="failure" else "skipped")]
    return run,{"total_count":3,"jobs":jobs}


def android_fixture():
    f={"build/recipe.txt":HEAD.encode()+b"\n","licenses/fixture/LICENSE":b"test notice","build/ndk.properties":b"Pkg.Revision = 30.0.16248370\n","build/meson.txt":b"1.12.1\n"}
    source={};lock=[]
    for i in range(8):
        name=f"git{i}"; b=name.encode();pin="b"*40; p=name+".tar.gz";f["sources/"+p]=b;source[p]={**row(b),"declared_pin":pin};lock.append(f"{name} {pin} https://example.invalid/{name}.git\n")
        name=f"arc{i}"; b=name.encode();pin=sha(b);p=name+".tar.gz";f["sources/"+p]=b;source[p]={**row(b),"declared_pin":pin};lock.append(f"{name} {pin} https://example.invalid/{p}\n")
    f["build/sources.lock"]="".join(lock).encode(); native={}
    for n in m.NATIVES:
        abi=n.split("/")[1];b=bytearray(20);b[:6]=b"\x7fELF"+bytes([1 if abi=="armeabi-v7a" else 2,1]);b[16:20]=bytes([3,0,m.ABIS[abi],0]);native[n]=bytes(b)
    f["android-runtime.zip"]=zip_bytes(native);f["libraries.sha256"]=sums(native)
    manifest={**identity("android"),"runtime_zip":row(f["android-runtime.zip"]),"native_libraries_sha256":{n:sha(b) for n,b in native.items()},"source_lock":row(f["build/sources.lock"]),"sources":source,"observed_notices":{"fixture/LICENSE":row(f["licenses/fixture/LICENSE"])},"ndk_properties":row(f["build/ndk.properties"]),"ndk_tool_bytes":{k:row(k.encode()) for k in ("clang","llvm-readelf","ld.lld")},"meson_version":"1.12.1"}
    return f,manifest


def windows_fixture():
    pe=bytearray(70);pe[:2]=b"MZ";struct.pack_into("<I",pe,60,64);pe[64:]=b"PE\0\0\x64\x86";pe=bytes(pe)
    f={"build/recipe.txt":HEAD.encode()+b"\n","licenses/fixture/LICENSE":b"notice","runtime/LICENSE.LGPL":b"notice","runtime/libmpv-2.dll":pe,"sources/mpv.tar.gz":b"source"}
    link={n:n.encode() for n in m.MANDATORY_LINK}; intk={"schema":"rillframe-windows-media-link-evidence-intake-v1","recipe_revision":HEAD,"run_id":RUN,"run_attempt":1,"linked_binary_sha256":"b"*64,"packaged_binary_sha256":sha(pe),"strip_reproduction_matches":True,"materials":[{"path":n,**row(b)} for n,b in link.items()],"producer_receipt_shape_complete":False,"actual_link_closure_verified":False,"release_authorized":False}
    link["producer-link-intake.json"]=encode(intk);ptr={"schema":"rillframe-windows-media-link-intake-pointer-v1","recipe_revision":HEAD,"run_id":RUN,"run_attempt":1,"runtime_binary_sha256":sha(pe),"linked_binary_sha256":"b"*64,"producer_link_intake_sha256":sha(encode(intk)),"review_artifact_name":f"rillframe-media-windows-link-evidence-{HEAD}","release_authorized":False}
    f["build/link-evidence-identity.json"]=encode(ptr);manifest={**identity("windows"),"link_evidence_artifact_name":ptr["review_artifact_name"],"runtime_binary_sha256":sha(pe),"linked_binary_sha256":ptr["linked_binary_sha256"],"producer_link_intake_sha256":ptr["producer_link_intake_sha256"],"link_pointer_sha256":sha(encode(ptr)),"same_run_link_evidence_bound":True}
    return f,manifest,link


class CandidateReview(unittest.TestCase):
    def test_slot_success_even_exact_sibling_failure(self):
        for platform in ("windows","android"):
            run,jobs=run_fixture(platform)
            self.assertEqual(m.validate_run(run,jobs,RUN,HEAD,platform),2)
            for mutation in (lambda r,j:r.update(run_attempt=2),lambda r,j:r.update(workflow_id=1),lambda r,j:r.update(status="in_progress"),lambda r,j:j["jobs"][1].update(conclusion="failure"),lambda r,j:j["jobs"][2].update(conclusion="cancelled"),lambda r,j:j["jobs"][1]["steps"].pop(),lambda r,j:j["jobs"][0].update(run_attempt=True),lambda r,j:j.update(total_count=99)):
                a,b=copy.deepcopy(run),copy.deepcopy(jobs);mutation(a,b)
                with self.assertRaises(ValueError):m.validate_run(a,b,RUN,HEAD,platform)
        run,jobs=run_fixture("windows","success");self.assertEqual(m.validate_run(run,jobs,RUN,HEAD,"windows"),2)

    def test_exact_three_jobs_and_sibling_state(self):
        for platform in ("windows","android"):
            other="android" if platform=="windows" else "windows"
            run,jobs=run_fixture(platform,"success")
            self.assertEqual(m.validate_run(run,jobs,RUN,HEAD,platform),2) # bare skipped caller
            jobs["jobs"][2].update(name=other+" / build",conclusion="success")
            self.assertEqual(m.validate_run(run,jobs,RUN,HEAD,platform),2) # successful sibling
            for name,conclusion in ((other+" / build","skipped"),(other,"success"),(other,"failure")):
                bad=copy.deepcopy(jobs);bad["jobs"][2].update(name=name,conclusion=conclusion)
                with self.assertRaises(ValueError):m.validate_run(run,bad,RUN,HEAD,platform)
            missing=copy.deepcopy(jobs);missing["jobs"].pop();missing["total_count"]=2
            with self.assertRaises(ValueError):m.validate_run(run,missing,RUN,HEAD,platform)
            failed,failing_jobs=run_fixture(platform,"failure")
            self.assertEqual(m.validate_run(failed,failing_jobs,RUN,HEAD,platform),2)
            failing_jobs["jobs"][2].update(name=other)
            with self.assertRaises(ValueError):m.validate_run(failed,failing_jobs,RUN,HEAD,platform)

    def test_latest_attempt2_denied_before_any_attempt_or_artifact_request(self):
        import sys
        run,_=run_fixture("android")
        run["run_attempt"]=2
        argv=["inspect","--platform","android","--version",VERSION,"--run-id",str(RUN),"--head",HEAD,"--artifact-id","10","--artifact-sha256","b"*64]
        with patch.object(sys,"argv",argv),patch.object(m,"api",return_value=run) as api,patch.object(m,"original_artifact") as download:
            with self.assertRaisesRegex(ValueError,"run identity"):m.main()
            api.assert_called_once_with(f"repos/{m.REPO}/actions/runs/{RUN}")
            download.assert_not_called()

    def test_attempt_job_window_and_list_direct_identity(self):
        run,jobs=run_fixture("android")
        job=m.validate_run(run,jobs,RUN,HEAD,"android")
        window=m.selected_job_window(run,jobs,job)
        data=b"fixture archive"; digest=sha(data); name=candidate_name("android")
        a={"id":10,"name":name,"digest":"sha256:"+digest,"expired":False,"size_in_bytes":len(data),
           "created_at":"2026-12-26T10:30:00Z","updated_at":"2026-12-26T10:30:01Z","expires_at":"2027-01-01T00:00:00Z"}
        direct={**a,"workflow_run":{"id":RUN,"head_sha":HEAD,"head_branch":"main"}}
        latest=m.run_identity(run,RUN,HEAD)
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/"fixture.zip"
            calls=[]
            def api(endpoint):
                calls.append(endpoint)
                if endpoint.endswith("?per_page=100"):return {"total_count":1,"artifacts":[a]}
                if endpoint.endswith("/artifacts/10"):return direct
                if endpoint.endswith(f"/runs/{RUN}"):return run
                self.fail("unexpected API")
            def download(repo,r,n,path):path.write_bytes(data);return a
            with patch.object(m,"api",side_effect=api),patch.object(m,"original_artifact",side_effect=download) as get:
                m.require_artifact(run,name,10,digest,dest,window,latest)
                get.assert_called_once()
                self.assertEqual(calls.count(f"repos/{m.REPO}/actions/runs/{RUN}"),2)
                self.assertEqual(calls.count(f"repos/{m.REPO}/actions/artifacts/10"),2)
            for mutation in ({"created_at":"2026-12-26T10:59:01Z"},{"created_at":"2026-12-26T10:00:59Z"},{"created_at":"2026-12-26T10:30:00+00:00"}):
                with self.assertRaises(ValueError):m.artifact_identity({**a,**mutation},name,10,digest,window)
            # Direct/list disagreement with otherwise valid canonical timestamps.
            direct["created_at"]="2026-12-26T10:30:01Z"
            with patch.object(m,"api",side_effect=api),patch.object(m,"original_artifact") as get:
                with self.assertRaisesRegex(ValueError,"direct/list mismatch"):m.require_artifact(run,name,10,digest,dest,window,latest)
                get.assert_not_called()
            direct["created_at"]=a["created_at"]
            def later_attempt_after_transfer(repo,r,n,path):
                path.write_bytes(data);run["run_attempt"]=2;return a
            with patch.object(m,"api",side_effect=api),patch.object(m,"original_artifact",side_effect=later_attempt_after_transfer):
                with self.assertRaisesRegex(ValueError,"run identity"):m.require_artifact(run,name,10,digest,dest,window,latest)

    def check_fixture(self,platform,f,manifest,link=None):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"runtime.zip"; link_path=Path(tmp)/"link.zip" if link else None
            if link_path:link_path.write_bytes(zip_bytes(link))
            f={**f,"build/fresh-candidate.json":encode(manifest)};f["SHA256SUMS"]=sums(f);path.write_bytes(zip_bytes(f))
            return m.inspect(path,link_path,platform,VERSION,HEAD,RUN,candidate_name(platform))

    def test_android_exact_candidate_and_tamper(self):
        f,manifest=android_fixture();self.assertEqual(self.check_fixture("android",f,manifest)["innerRuntimeSha256"],sha(f["android-runtime.zip"]))
        for mutation in (lambda f,v:v.update(candidate_version="0.4.1"),lambda f,v:v.update(release_authorized=True),lambda f,v:f.update({"sources/arc0.tar.gz":b"tampered"}),lambda f,v:v["native_libraries_sha256"].pop(next(iter(m.NATIVES)))):
            a,b=copy.deepcopy(f),copy.deepcopy(manifest);mutation(a,b)
            with self.assertRaises(ValueError):self.check_fixture("android",a,b)

    def test_explicit_lgpl_candidate_review_and_tamper(self):
        import inspect_android_lgpl as lgpl
        import difflib
        f,v=android_fixture()
        pin=lgpl.profile.PIN
        f["sources/mpv-android.tar.gz"]=f.pop("sources/git0.tar.gz")
        old=v["sources"].pop("git0.tar.gz")
        v["sources"]["mpv-android.tar.gz"]={**old,"declared_pin":pin}
        f["build/sources.lock"]=f["build/sources.lock"].replace(
            ("git0 "+"b"*40+" https://example.invalid/git0.git").encode(),
            ("mpv-android "+pin+" https://github.com/mpv-android/mpv-android.git").encode())
        v["source_lock"]=row(f["build/sources.lock"])
        name=f"rillframe-media-android-candidate-lgpl-{VERSION}-{HEAD}"
        v.update(schema="rillframe-android-media-lgpl-candidate-v1",runtime_artifact_name=name)
        f["build/licence_profile.py"]=b"trusted helper fixture"
        script_receipts={};patches=[];expected_scripts={}
        for script in sorted(lgpl.profile.SCRIPTS):
            _,_,old,new=lgpl.profile.SCRIPTS[script]
            original=b"before\n"+old+b"\nafter\n"
            applied=original.replace(old,new)
            expected_scripts[script]=(sha(original),sha(applied),old,new)
            f["build/profile-original-"+script]=original
            f["build/profile-applied-"+script]=applied
            p="buildscripts/scripts/"+script
            patches.append(f"diff --git a/{p} b/{p}\nindex {lgpl.blob(original)[:7]}..{lgpl.blob(applied)[:7]} 100755\n".encode()
                           +b"".join(difflib.diff_bytes(difflib.unified_diff,original.splitlines(keepends=True),applied.splitlines(keepends=True),
                                                        fromfile=("a/"+p).encode(),tofile=("b/"+p).encode())))
            script_receipts[script]={"originalSha256":sha(original),"appliedSha256":sha(applied)}
        f["build/android-lgpl-applied.patch"]=b"".join(patches)
        architectures={}
        for arch in lgpl.profile.ARCHES:
            files={}
            for n,flags in ((f"ffmpeg-{arch}.h",lgpl.profile.FFMPEG_FLAGS),(f"ffmpeg-components-{arch}.h",lgpl.profile.COMPONENT_FLAGS),
                            (f"mpv-{arch}.h",lgpl.profile.MPV_FLAGS)):
                raw="".join(f"#define {k} {value}\n" for k,value in flags.items()).encode()
                f["build/"+n]=raw;files[n]={**row(raw),"flags":flags.copy()}
            architectures[arch]=files
        v["android_license_profile"]={"profile":"lgpl-experimental","mpvAndroidRevision":pin,"scripts":script_receipts,
             "appliedPatchSha256":sha(f["build/android-lgpl-applied.patch"]),"architectures":architectures,"sourceComplete":False,
             "distributionRightsReviewed":False,"actualLinkClosureVerified":False,"relinkVerified":False,"releaseAuthorized":False}
        f["build/mpv-android-applied.patch"]=b"applied event fixture"
        f["build/end-file-reason.patch"]=b"declared event fixture"
        source={"schema":"android-source-observation-v1","groups":[{"group":n.removesuffix(".tar.gz"),"archiveName":n,
                "declaredPin":d["declared_pin"],"archiveBytes":d["bytes"],"archiveSha256":d["sha256"],"originalSourceObserved":True}
                for n,d in v["sources"].items()],"appliedPatchSha256":sha(f["build/mpv-android-applied.patch"]),
                "declaredPatchSha256":sha(f["build/end-file-reason.patch"]),"allDeclaredSourceArchivesObserved":True,
                "allDeclaredGroupsHaveNoticeCandidates":True,"fullCorrespondingSourceVerified":False,"noticeCompletenessVerified":False,
                "distributionRightsReviewed":False,"actualLinkClosureVerified":False,"relinkVerified":False,"releaseAuthorized":False}
        f["build/source-evidence.json"]=encode(source)
        def inspect(files,manifest,explicit=True):
            files={**files,"build/fresh-candidate.json":encode(manifest)}
            files["SHA256SUMS"]=sums(files)
            return m.inspect(io.BytesIO(zip_bytes(files)),None,"android",VERSION,HEAD,RUN,name,android_lgpl=explicit)
        with patch.object(lgpl,"LOCK_SHA",sha(f["build/sources.lock"])),patch.object(lgpl,"HELPER_SHA",sha(f["build/licence_profile.py"])),patch.dict(lgpl.profile.SCRIPTS,expected_scripts):
            self.assertTrue(inspect(f,v)["androidLicenceProfileVerified"])
            with self.assertRaises(ValueError):inspect(f,v,False)
            mutations=(
                lambda a,b:a.update({"build/ffmpeg-arm64.h":a["build/ffmpeg-arm64.h"].replace(b"CONFIG_GPL 0",b"CONFIG_GPL 1")}),
                lambda a,b:b["android_license_profile"]["architectures"]["arm64"]["ffmpeg-arm64.h"]["flags"].update(CONFIG_GPL=False),
                lambda a,b:a.update({"build/profile-applied-mpv.sh":b"unreviewed edit"}),
                lambda a,b:a.update({"build/android-lgpl-applied.patch":a["build/android-lgpl-applied.patch"]+b"extra"}),
                lambda a,b:b["android_license_profile"].update(releaseAuthorized=True),
                lambda a,b:a.update({"build/source-evidence.json":encode({**source,"releaseAuthorized":True})}),
                lambda a,b:b.update(runtime_artifact_name=candidate_name("android")),
            )
            for mutation in mutations:
                a,b=copy.deepcopy(f),copy.deepcopy(v);mutation(a,b)
                with self.assertRaises(ValueError):inspect(a,b)

    def test_experimental_requires_success_and_windows_skipped(self):
        run,jobs=run_fixture("android","success")
        self.assertEqual(m.validate_run(run,jobs,RUN,HEAD,"android",android_lgpl=True),2)
        jobs["jobs"][2].update(name="windows / build",conclusion="success")
        with self.assertRaises(ValueError):m.validate_run(run,jobs,RUN,HEAD,"android",android_lgpl=True)
        run,jobs=run_fixture("android","failure")
        with self.assertRaises(ValueError):m.validate_run(run,jobs,RUN,HEAD,"android",android_lgpl=True)

    def test_windows_exact_link_pointer_and_tamper(self):
        f,manifest,link=windows_fixture();self.assertEqual(self.check_fixture("windows",f,manifest,link)["innerRuntimeSha256"],sha(f["runtime/libmpv-2.dll"]))
        for mutation in (lambda f,v,l:l.update({"libmpv-link.map":b"tampered"}),lambda f,v,l:v.update(actual_link_closure_verified=True),lambda f,v,l:v.update(runtime_binary_sha256="0"*64),lambda f,v,l:l.update({"extra":b"unknown"})):
            a,b,c=copy.deepcopy(f),copy.deepcopy(manifest),copy.deepcopy(link);mutation(a,b,c)
            with self.assertRaises(ValueError):self.check_fixture("windows",a,b,c)

    def test_duplicate_json_and_no_publish_path(self):
        with self.assertRaises(ValueError):m.strict_json(b'{"x":1,"x":2}')
        workflow=(Path(__file__).parents[1]/".github/workflows/promote-runtime.yml").read_text()
        inspect=workflow.split("  inspect-unified:\n",1)[1].split("  validate:\n",1)[0]
        self.assertIn("actions: read",inspect);self.assertNotIn("contents: write",inspect)
        self.assertIn('[[ "$PUBLISH" == false ]]',inspect)
        self.assertIn("inspect-unified-candidate.py",inspect)
        self.assertIn("&& inputs.publish && !inputs.review_unified_candidate",workflow)


if __name__=="__main__":unittest.main()


class CurrentAndroidReview(unittest.TestCase):
    def test_actual_current_endpoint_completion_representation(self):
        import sys
        # Exact public producer 53133513178, both GET projections observed
        # after completion; failed inspector 53135112008 pre-download.
        head="5d6e73bdd5034622761c6f72b825dd6533aca865"
        rid=53133513178;aid=18398743992
        checksum="131f8f6a95120a483a6d0be216427c6b7008b17e81311428525d33a63c80b0be"
        name=f"rillframe-media-android-candidate-lgpl-0.2.0-{head}"
        latest={"id":rid,"path":m.CURRENT_ANDROID_WORKFLOW,"workflow_id":m.CURRENT_ANDROID_WORKFLOW_ID,
                "head_branch":"main","head_sha":head,"event":"workflow_dispatch","run_attempt":1,
                "status":"completed","conclusion":"success","head_repository":{"full_name":m.REPO},
                "repository":{"full_name":m.REPO},"created_at":"2027-01-01T11:42:11Z",
                "run_started_at":"2027-01-01T11:42:11Z","updated_at":"2027-01-01T11:55:41Z"}
        attempt={**latest,"updated_at":"2027-01-01T11:55:42Z"}
        job={"id":164535112024,"name":"build","run_id":rid,"head_sha":head,"run_attempt":1,"status":"completed","conclusion":"success",
             "started_at":"2027-01-01T11:42:14Z","completed_at":"2027-01-01T11:55:41Z",
             "steps":[{"name":s,"status":"completed","conclusion":"success"} for s in m.CURRENT_ANDROID_STEPS|{m.UPLOAD}]}
        jobs={"total_count":1,"jobs":[job]}
        artifact={"id":aid,"name":name,"digest":"sha256:"+checksum,"expired":False,"size_in_bytes":126424369,
                  "created_at":"2027-01-01T11:55:38Z","updated_at":"2027-01-01T11:55:38Z","expires_at":"2027-01-15T11:55:33Z"}
        direct={**artifact,"workflow_run":{"id":rid,"head_sha":head,"head_branch":"main"}}
        run_path=f"repos/{m.REPO}/actions/runs/{rid}"
        attempt_path=run_path+"/attempts/1"
        def api(endpoint):
            return copy.deepcopy({run_path:latest,attempt_path:attempt,attempt_path+"/jobs?per_page=100":jobs,
                                  run_path+"/artifacts?per_page=100":{"total_count":1,"artifacts":[artifact]},
                                  f"repos/{m.REPO}/actions/artifacts/{aid}":direct}[endpoint])
        argv=["inspect","--platform","android","--version","0.2.0","--run-id",str(rid),"--head",head,
              "--artifact-id",str(aid),"--artifact-sha256",checksum,"--current-android-candidate","--android-profile","lgpl"]
        def fake_download(repo,run,n,target):
            self.assertEqual((repo,run["id"],n),(m.REPO,rid,name))
            # Never fetch actual artifact in this source test. Mock digest only.
            return artifact
        with patch.object(sys,"argv",argv),patch.object(m,"api",side_effect=api) as mock_api,             patch.object(m,"original_artifact",side_effect=fake_download) as transfer,patch.object(m,"digest",return_value=checksum),             patch.object(m,"verify_current_recipe"),patch.object(m,"inspect",return_value={}),             patch("builtins.print") as output:
            m.main()
            self.assertEqual(transfer.call_count,1)
            self.assertGreaterEqual(sum(c.args==(run_path,) for c in mock_api.call_args_list),4)
            self.assertGreaterEqual(sum(c.args==(attempt_path,) for c in mock_api.call_args_list),4)
            report=json.loads(output.call_args.args[0]);self.assertEqual(report["selectedJobId"],job["id"])
            self.assertIs(report["releaseAuthorized"],False)
        # A job fitting only the later attempt-scoped timestamp must fail
        # before transfer; there is no one-second grace or widened window.
        job["completed_at"]="2027-01-01T11:55:42Z"
        with patch.object(sys,"argv",argv),patch.object(m,"api",side_effect=api),patch.object(m,"original_artifact") as transfer:
            with self.assertRaisesRegex(ValueError,"outside official attempt window"):m.main()
            transfer.assert_not_called()
        job["completed_at"]="2027-01-01T11:55:41Z"
        # Intersection is symmetric if the latest endpoint's timestamp is
        # the later one: the attempt-scoped completion remains the bound.
        latest["updated_at"],attempt["updated_at"]="2027-01-01T11:55:42Z","2027-01-01T11:55:41Z"
        job["completed_at"]="2027-01-01T11:55:42Z"
        with patch.object(sys,"argv",argv),patch.object(m,"api",side_effect=api),patch.object(m,"original_artifact") as transfer:
            with self.assertRaisesRegex(ValueError,"outside official attempt window"):m.main()
            transfer.assert_not_called()
        latest["updated_at"],attempt["updated_at"]="2027-01-01T11:55:41Z","2027-01-01T11:55:42Z"
        job["completed_at"]="2027-01-01T11:55:41Z"
        for bad,changes in ((attempt,{"head_sha":"0"*40}),(attempt,{"run_attempt":2}),(attempt,{"created_at":"2027-01-01T11:42:10Z"}),
                            (job,{"run_attempt":2}),(job,{"head_sha":"0"*40}),(artifact,{"created_at":"2027-01-01T11:55:42Z"})):
            old=copy.deepcopy(bad);bad.update(changes)
            with patch.object(sys,"argv",argv),patch.object(m,"api",side_effect=api),patch.object(m,"original_artifact") as transfer:
                with self.assertRaises(ValueError):m.main()
                transfer.assert_not_called()
            bad.clear();bad.update(old)
        # The two endpoint projections must stay exactly unchanged in their
        # own right. A change after transfer cannot be masked by the other.
        for endpoint in (latest,attempt):
            def mutate_after(*args):
                endpoint["updated_at"]="2027-01-01T11:55:43Z";return artifact
            old=endpoint["updated_at"]
            with patch.object(sys,"argv",argv),patch.object(m,"api",side_effect=api),patch.object(m,"original_artifact",side_effect=mutate_after),patch.object(m,"digest",return_value=checksum):
                with self.assertRaisesRegex(ValueError,"changed during candidate review"):m.main()
            endpoint["updated_at"]=old


    def test_current_job_explicit_and_exclusive(self):
        run,jobs=run_fixture("android","success")
        run.update(path=m.CURRENT_ANDROID_WORKFLOW,workflow_id=m.CURRENT_ANDROID_WORKFLOW_ID)
        job=jobs["jobs"][1];job["name"]="build"
        job["steps"]=[{"name":n,"status":"completed","conclusion":"success"} for n in m.CURRENT_ANDROID_STEPS|{m.UPLOAD}]
        jobs={"total_count":1,"jobs":[job]}
        self.assertEqual(m.validate_run(run,jobs,RUN,HEAD,"android",current_android=True),2)
        for rchange,jchange in (({"head_branch":"other"},{}),({"run_attempt":2},{}),({"conclusion":"failure"},{}),({"workflow_id":m.WORKFLOW_ID},{}),({"head_sha":"b"*40},{}),({},{"name":"android / build"}),({},{"conclusion":"failure"})):
            r,j=copy.deepcopy(run),copy.deepcopy(jobs);r.update(rchange);j["jobs"][0].update(jchange)
            with self.assertRaises(ValueError):m.validate_run(r,j,RUN,HEAD,"android",current_android=True)
        for name in m.CURRENT_ANDROID_STEPS|{m.UPLOAD}:
            j=copy.deepcopy(jobs)
            next(x for x in j["jobs"][0]["steps"] if x["name"]==name)["conclusion"]="skipped"
            with self.assertRaises(ValueError):m.validate_run(run,j,RUN,HEAD,"android",current_android=True)
        with self.assertRaises(ValueError):m.validate_run(run,jobs,RUN,HEAD,"android")
        self.assertEqual(m.validate_run(run,jobs,RUN,HEAD,"android",current_android=True,android_lgpl=True),2)
        with self.assertRaises(ValueError):m.validate_run(run,jobs,RUN,HEAD,"windows",current_android=True,android_lgpl=True)

    def test_current_artifact_observation_required(self):
        f,manifest=android_fixture()
        f["build/fresh-candidate.json"]=encode(manifest);f["SHA256SUMS"]=sums(f)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"candidate.zip";p.write_bytes(zip_bytes(f))
            self.assertTrue(m.inspect(p,None,"android",VERSION,HEAD,RUN,candidate_name("android")))
            with self.assertRaises(KeyError):m.inspect(p,None,"android",VERSION,HEAD,RUN,candidate_name("android"),current_android=True)

    def test_current_elf_load_alignment_and_exports(self):
        from inspect_android_current import elf,JNI
        # Minimal structurally valid ELF64 fixture; one LOAD, dynsym + strings.
        strings=b"\0";syms=bytearray(24)
        for name in sorted(JNI):
            off=len(strings);strings+=("Java_is_xyz_mpv_MPVLib_"+name).encode()+b"\0"
            syms+=struct.pack("<IBBHQQ",off,0x12,0,1,0,0)
        raw=bytearray(120+3*64+len(syms)+len(strings))
        raw[:7]=b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHIQQQIHHHHHH",raw,16,3,183,1,0,64,120,0,64,56,1,64,3,0)
        struct.pack_into("<IIQQQQQQ",raw,64,1,0,0,0,0,len(raw),len(raw),16384)
        off=120+3*64
        struct.pack_into("<IIQQQQIIQQ",raw,184,0,11,0,0,off,len(syms),2,0,8,24)
        struct.pack_into("<IIQQQQIIQQ",raw,248,0,3,0,0,off+len(syms),len(strings),0,0,1,0)
        raw[off:off+len(syms)]=syms;raw[off+len(syms):]=strings
        elf(raw,"arm64-v8a",True)
        bad=bytearray(raw);struct.pack_into("<Q",bad,112,4096)
        with self.assertRaises(ValueError):elf(bad,"arm64-v8a",True)
        bad=bytearray(raw);struct.pack_into("<Q",bad,112,32768);struct.pack_into("<Q",bad,80,16384)
        with self.assertRaises(ValueError):elf(bad,"arm64-v8a",True)
        bad=bytearray(raw);bad[off+24+4]=0
        with self.assertRaises(ValueError):elf(bad,"arm64-v8a",True)

    def test_complete_current_observation_and_tamper(self):
        from inspect_android_current import JNI,deferred_policy
        f,manifest=android_fixture()
        old=b"git0 "+b"b"*40+b" https://example.invalid/git0.git"
        actual=b"mpv-android fdf74f6830c47dbaa8a22ac79726e8303f1db5af https://github.com/mpv-android/mpv-android.git"
        f["build/sources.lock"]=f["build/sources.lock"].replace(old,actual)
        manifest["source_lock"]=row(f["build/sources.lock"])
        f["sources/mpv-android.tar.gz"]=f.pop("sources/git0.tar.gz")
        manifest["sources"]["mpv-android.tar.gz"]=manifest["sources"].pop("git0.tar.gz")
        manifest["sources"]["mpv-android.tar.gz"]["declared_pin"]="fdf74f6830c47dbaa8a22ac79726e8303f1db5af"
        groups=[];notices={}
        for line in f["build/sources.lock"].decode().splitlines():
            name,pin,url=line.split(" ");archive=name+".tar.gz"
            r=manifest["sources"][archive]
            notice=b"notice "+name.encode();key=name+"/LICENSE";f["licenses/"+key]=notice
            notices[key]=row(notice)
            g={"group":name,"archiveName":archive,"declaredPin":pin,"originalSourceObserved":True,"archiveBytes":r["bytes"],"archiveSha256":r["sha256"],"noticeCandidates":[{"sourcePath":"LICENSE","outputName":"LICENSE","kind":"named_notice_candidate",**row(notice)}]}
            g.update(tree={"entries":2,"files":1,"payloadBytes":len(notice),"inventorySha256":"a"*64},gitRepositories=[{"path":".","commit":pin,"tree":"c"*40,"commitBodySha256":"a"*64,"treeListingSha256":"b"*64,"gitlinks":0}] if url.endswith(".git") else [],deferredGeneratedJniLink=deferred_policy(name,pin,url))
            f["build/source-evidence-"+name+".json"]=encode(g);groups.append(g)
        del f["licenses/fixture/LICENSE"];manifest["observed_notices"]=notices
        f["build/mpv-android-applied.patch"]=b"applied";f["build/end-file-reason.patch"]=b"declared"
        source={"schema":"android-source-observation-v1","groups":groups,"appliedPatchSha256":sha(b"applied"),"declaredPatchSha256":sha(b"declared"),"allDeclaredSourceArchivesObserved":True,"allDeclaredGroupsHaveNoticeCandidates":True,**{k:False for k in ("fullCorrespondingSourceVerified","noticeCompletenessVerified","distributionRightsReviewed","actualLinkClosureVerified","relinkVerified","releaseAuthorized")}}
        f["build/source-evidence.json"]=encode(source)
        for arch in ("arm64","armv7l","x86_64"):
            files={}
            for n in ("crossfile.txt","ffmpeg-config.mak","mpv-meson-dependencies.json","mpv-meson-targets.json","mpv-meson-buildoptions.json","mpv-configured-ninja-commands.txt"):
                name="generated-"+arch+"-"+n;f["build/"+name]=name.encode();files[name]=row(name.encode())
            f["build/generated-"+arch+".json"]=encode({"schema":"android-generated-build-observation-v1","architecture":arch,"files":files,"configuredNinjaGraphObserved":True,"actualLinkCommandVerified":False,"actualLinkClosureVerified":False})
        native={}
        for n in m.NATIVES:
            abi=n.split("/")[1];small32=abi=="armeabi-v7a";eh=52 if small32 else 64;ph=32 if small32 else 56;sh=40 if small32 else 64;so=eh+ph;off=so+3*sh
            strings=b"\0";syms=bytearray(16 if small32 else 24)
            for name in sorted(JNI):
                pos=len(strings);strings+=("Java_is_xyz_mpv_MPVLib_"+name).encode()+b"\0"
                syms+=struct.pack("<IIIBBH",pos,0,0,0x12,0,1) if small32 else struct.pack("<IBBHQQ",pos,0x12,0,1,0,0)
            raw=bytearray(off+len(syms)+len(strings));raw[:7]=b"\x7fELF"+bytes([1 if small32 else 2,1,1])
            struct.pack_into("<HHIIIIIHHHHHH" if small32 else "<HHIQQQIHHHHHH",raw,16,3,m.ABIS[abi],1,0,eh,so,0,eh,ph,1,sh,3,0)
            if small32:struct.pack_into("<IIIIIIII",raw,eh,1,0,0,0,len(raw),len(raw),0,4096)
            else:struct.pack_into("<IIQQQQQQ",raw,eh,1,0,0,0,0,len(raw),len(raw),16384)
            fmt="<IIIIIIIIII" if small32 else "<IIQQQQIIQQ"
            struct.pack_into(fmt,raw,so+sh,0,11,0,0,off,len(syms),2,0,4,16 if small32 else 24)
            struct.pack_into(fmt,raw,so+2*sh,0,3,0,0,off+len(syms),len(strings),0,0,1,0)
            raw[off:off+len(syms)]=syms;raw[off+len(syms):]=strings;native[n]=bytes(raw)
        f["android-runtime.zip"]=zip_bytes(native);f["libraries.sha256"]=sums(native)
        manifest["runtime_zip"]=row(f["android-runtime.zip"]);manifest["native_libraries_sha256"]={n:sha(b) for n,b in native.items()}
        rec={"schema":"android-native-dynamic-observation-v1","libraries":[{"library":n,**row(b),"needed":[],"dynamicReportSha256":"a"*64} for n,b in native.items()],"actualDynamicDependenciesObserved":True,"deferredGeneratedJniLinkResolved":True,**{k:False for k in ("actualStaticLinkInputsVerified","actualLinkClosureVerified","relinkVerified","releaseAuthorized")}}
        f["build/native-link-observation.json"]=encode(rec);f["build/fresh-candidate.json"]=encode(manifest)
        def inspect(candidate,lgpl_mode=False):
            files=dict(candidate);files["SHA256SUMS"]=sums(files)
            with tempfile.TemporaryDirectory() as d:
                p=Path(d)/"c.zip";p.write_bytes(zip_bytes(files))
                return m.inspect(p,None,"android",VERSION,HEAD,RUN,f"rillframe-media-android-candidate-lgpl-{VERSION}-{HEAD}" if lgpl_mode else candidate_name("android"),current_android=True,android_lgpl=lgpl_mode)
        result=inspect(f);self.assertTrue(result["androidPlayerJniExportsVerified"]);self.assertEqual(result["androidDeclaredSourceGroupsObserved"],16)
        for path,changed in (("build/source-evidence.json",{**source,"releaseAuthorized":True}),("build/native-link-observation.json",{**rec,"actualStaticLinkInputsVerified":True}),("build/source-evidence.json",{**source,"groups":groups[:-1]}),("build/native-link-observation.json",{**rec,"libraries":rec["libraries"][:-1]})):
            bad=dict(f);bad[path]=encode(changed)
            with self.assertRaises(ValueError):inspect(bad)

        # The aggregate and per-group copies agree, but omitted or fabricated
        # observations must still fail the current schema.
        for key in ("tree","gitRepositories","deferredGeneratedJniLink"):
            badgroups=copy.deepcopy(groups);del badgroups[0][key]
            bad=dict(f);bad["build/source-evidence.json"]=encode({**source,"groups":badgroups});bad["build/source-evidence-"+badgroups[0]["group"]+".json"]=encode(badgroups[0])
            with self.assertRaises(ValueError):inspect(bad)
        for change in (lambda g:g["tree"].update(entries=True),lambda g:g["gitRepositories"][0].update(commit="a"*40),lambda g:g.update(deferredGeneratedJniLink=None),lambda g:g["noticeCandidates"][0].update(sourcePath="../LICENSE")):
            badgroups=copy.deepcopy(groups);g=next(g for g in badgroups if g["group"]=="mpv-android");change(g)
            bad=dict(f);bad["build/source-evidence.json"]=encode({**source,"groups":badgroups});bad["build/source-evidence-mpv-android.json"]=encode(g)
            with self.assertRaises(ValueError):inspect(bad)

        # Current LGPL combines the exact same 16-group, generated, raw ABI
        # and JNI gates with explicit profile identity, actual retained scripts
        # and all three CONFIG/HAVE gates, including DVBIN=0.
        import inspect_android_lgpl as lgpl
        import difflib
        experimental=dict(f);v=copy.deepcopy(manifest)
        v.update(schema="rillframe-android-media-lgpl-candidate-v1",runtime_artifact_name=f"rillframe-media-android-candidate-lgpl-{VERSION}-{HEAD}")
        experimental["build/licence_profile.py"]=lgpl.PROFILE_PATH.read_bytes()
        scripts={};patches=[];expected_scripts={}
        for script in sorted(lgpl.profile.SCRIPTS):
            _,_,old,new=lgpl.profile.SCRIPTS[script];original=b"before\n"+old+b"\nafter\n";applied=original.replace(old,new)
            expected_scripts[script]=(sha(original),sha(applied),old,new)
            experimental["build/profile-original-"+script]=original;experimental["build/profile-applied-"+script]=applied
            path="buildscripts/scripts/"+script
            patches.append(f"diff --git a/{path} b/{path}\nindex {lgpl.blob(original)[:7]}..{lgpl.blob(applied)[:7]} 100755\n".encode()+b"".join(difflib.diff_bytes(difflib.unified_diff,original.splitlines(keepends=True),applied.splitlines(keepends=True),fromfile=("a/"+path).encode(),tofile=("b/"+path).encode())))
            scripts[script]={"originalSha256":sha(original),"appliedSha256":sha(applied)}
        experimental["build/android-lgpl-applied.patch"]=b"".join(patches);architectures={}
        for arch in lgpl.profile.ARCHES:
            rows={}
            for name,flags in ((f"ffmpeg-{arch}.h",lgpl.profile.FFMPEG_FLAGS),(f"ffmpeg-components-{arch}.h",lgpl.profile.COMPONENT_FLAGS),(f"mpv-{arch}.h",lgpl.profile.CURRENT_MPV_FLAGS)):
                b="".join(f"#define {k} {value}\n" for k,value in flags.items()).encode()
                experimental["build/"+name]=b;rows[name]={**row(b),"flags":dict(flags)}
            architectures[arch]=rows
        v["android_license_profile"]={"profile":"lgpl-experimental","mpvAndroidRevision":lgpl.profile.PIN,"scripts":scripts,"appliedPatchSha256":sha(experimental["build/android-lgpl-applied.patch"]),"architectures":architectures,"sourceComplete":False,"distributionRightsReviewed":False,"actualLinkClosureVerified":False,"relinkVerified":False,"releaseAuthorized":False}
        experimental["build/fresh-candidate.json"]=encode(v)
        with patch.object(lgpl,"LOCK_SHA",sha(experimental["build/sources.lock"])),patch.dict(lgpl.profile.SCRIPTS,expected_scripts):
            result=inspect(experimental,True)
            self.assertTrue(result["androidLicenceProfileVerified"]);self.assertTrue(result["androidNativeAlignmentVerified"])
            with self.assertRaises(ValueError):inspect(experimental,False)
            with self.assertRaises(ValueError):inspect(f,True)
            for name,bad in (("build/licence_profile.py",b"old or unreviewed helper"),("build/mpv-arm64.h",experimental["build/mpv-arm64.h"].replace(b"HAVE_DVBIN 0",b"HAVE_DVBIN 1")),("build/ffmpeg-armv7l.h",experimental["build/ffmpeg-armv7l.h"].replace(b"CONFIG_GPL 0",b"CONFIG_GPL 1")),("build/ffmpeg-components-x86_64.h",experimental["build/ffmpeg-components-x86_64.h"].replace(b"CONFIG_AV1_MEDIACODEC_DECODER 1",b"CONFIG_AV1_MEDIACODEC_DECODER 0"))):
                badf=dict(experimental);badf[name]=bad
                with self.assertRaises(ValueError):inspect(badf,True)
            badf=dict(experimental);del badf["build/native-link-observation.json"]
            with self.assertRaises(KeyError):inspect(badf,True)

    def test_current_official_recipe_exact_head_and_bytes(self):
        import base64
        recipe={"android/"+n:n for n in ("build.sh","package.py","sources.lock","end-file-reason.patch","test_track_snapshot_wire.cpp","test_track_snapshot_wire.py","source_cache.py","candidate_manifest.py","source_evidence.py","licence_profile.py")}
        recipe.update({".github/workflows/android.yml":"android.yml","LICENSE":"LICENSE","docs/experiments/workflows/build-runtime-candidate.yml":"build-runtime-candidate.yml"})
        f={"build/"+n:p.encode() for p,n in recipe.items()}
        def official(endpoint):
            prefix=f"repos/{m.REPO}/contents/";suffix="?ref="+HEAD
            self.assertTrue(endpoint.startswith(prefix) and endpoint.endswith(suffix))
            path=endpoint[len(prefix):-len(suffix)];raw=path.encode()
            return {"type":"file","path":path,"encoding":"base64","size":len(raw),"content":base64.b64encode(raw).decode()}
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"candidate.zip";p.write_bytes(zip_bytes(f))
            with patch.object(m,"api",side_effect=official) as api:
                m.verify_current_recipe(p,HEAD);self.assertEqual(api.call_count,len(recipe))
            for change in ({"path":"other"},{"encoding":"utf-8"},{"content":"YmFk","size":3}):
                with patch.object(m,"api",side_effect=lambda endpoint:{**official(endpoint),**change}):
                    with self.assertRaises(ValueError):m.verify_current_recipe(p,HEAD)
