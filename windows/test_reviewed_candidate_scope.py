import copy
import tempfile
from pathlib import Path
import subprocess
import json
import unittest
import reviewed_candidate_scope as r

class Scope(unittest.TestCase):
    def make(self):
        ids=[f"{i:02d}-fixture" for i in range(89)]+["50-libopus"]
        source={f"source-cache/{stage}_"+"a"*64+".tar.xz":{"unknown_payload_member_count":0,"omission_dispositions":[],
                 **({"unused_model_profile":{"omitted_member_count":30}} if stage=="50-libopus" else {})} for stage in ids}
        rec={"source_cache_selection":source,"unresolved_source_policy":[],"members":{n:{} for n in ("rebuild/relink-smoke.json","rebuild/uncombined/index.json","rebuild/gme-lgpl-profile.json")},"complete_corresponding_source_verified":False,"actual_linked_component_roles":[{"role_id":"a"*64,"source_role":"stage:00-fixture","required_source_status":"observed_stage_public_source_selection_review_required"}]}
        notices={"stages":{stage:{"source_roots":{".":{"origin":"https://example.invalid"}},"notices":[{"source_root":".","source":{"origin":"https://example.invalid"}}]} for stage in ids},"complete_notices_verified":False}
        scope={"schema":r.SCHEMA,"candidate_version":"0.6.0","source_pins_sha256":"a"*64,"reviewed_producer_tree_sha256":"c"*64,"review_status":"INDEPENDENT_SCOPE_REVIEWED",
                   "source_and_notice_scope_reviewed":True,"required_corresponding_source_reviewed":True,"replacement_or_relink_route_reviewed":True,
                   "source_replacement_route":"fixture exact public source and libmpv replacement route review",
                   "reviewed_omission_categories":{},"reviewed_exact_omissions":{},"reviewed_notice_absence_roots":[],"reviewed_linked_source_roles":["stage:00-fixture"]}
        return scope,rec,notices
    def test_scope_explicit_and_unknown_fails(self):
        s,i,n=self.make();r.check_scope(s,"0.6.0","a"*64,"c"*64);r.verify_public_scope(s,i,n,{})
        with self.assertRaises(ValueError):r.check_scope({**s,"required_corresponding_source_reviewed":False},"0.6.0","a"*64,"c"*64)
        with self.assertRaises(ValueError):r.check_scope(s,"0.6.1","a"*64,"c"*64)
        first=next(iter(i["source_cache_selection"].values()));first["unknown_payload_member_count"]=1
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,{})
        first["unknown_payload_member_count"]=0;first["omission_dispositions"]=[{"reason":"nested_archive_unreviewed","identity_sha256":"b"*64}]
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,{})
        s["reviewed_exact_omissions"]={"00-fixture":["b"*64]};r.verify_public_scope(s,i,n,{})
        del i["members"]["rebuild/relink-smoke.json"]
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,{})
    def test_reviewed_tree_scope_only_and_stale_producer_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            def git(*args):
                return subprocess.check_output(["git","-C",str(root),*args]).decode().strip()
            git("init","-q");git("config","user.name","Fixture");git("config","user.email","fixture@example.invalid")
            pins=root/r.PINS_PATH;pins.parent.mkdir(parents=True);pins.write_bytes(b"{}")
            (root/"producer.py").write_bytes(b"first")
            git("add",".");git("commit","-qm","reviewed code")
            original=git("rev-parse","HEAD");tree=r.reviewed_tree_sha(root,original)
            with self.assertRaises(ValueError):r.reviewed_tree_sha(root,original,require_scope=True)
            with self.assertRaises(ValueError):r.load_review(root,{"GITHUB_SHA":original,"RILLFRAME_CANDIDATE_VERSION":"0.6.0"})
            scope,_,_=self.make();scope.update(source_pins_sha256=r.whole.sha(pins.read_bytes()),reviewed_producer_tree_sha256=tree)
            scope_path=root/r.SCOPE_PATH;scope_path.write_bytes(r.whole.canonical(scope))
            git("add",r.SCOPE_PATH);git("commit","-qm","scope only")
            revision=git("rev-parse","HEAD")
            self.assertEqual(r.reviewed_tree_sha(root,revision,require_scope=True),tree)
            env={"GITHUB_SHA":revision,"RILLFRAME_CANDIDATE_VERSION":"0.6.0","RILLFRAME_REVIEWED_SCOPE_SHA256":r.whole.sha(scope_path.read_bytes())}
            self.assertEqual(r.load_review(root,env),scope)
            # Real committed content drift, same candidate / pins / scope bytes.
            (root/"producer.py").write_bytes(b"unreviewed")
            git("add","producer.py");git("commit","-qm","unrelated code drift")
            env["GITHUB_SHA"]=git("rev-parse","HEAD")
            with self.assertRaisesRegex(ValueError,"missing reviewed candidate distribution scope"):r.load_review(root,env)
    def test_mixed_source_roots_exact_notice_or_reviewed_absence(self):
        from candidate_source_scope_report import root_notice_id
        s,i,n=self.make();stage=n["stages"]["00-fixture"]
        child={"origin":"https://example.invalid/child","revision":"a"*40,"kind":"git"}
        stage["source_roots"]["submodule"]=child
        with self.assertRaisesRegex(ValueError,"actual source root missing reviewed notice"):r.verify_public_scope(s,i,n,{})
        s["reviewed_notice_absence_roots"]=[root_notice_id("00-fixture","submodule",child)];r.verify_public_scope(s,i,n,{})
        stage["source_roots"]["submodule"]={**child,"revision":"b"*40}
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,{})
        s["reviewed_notice_absence_roots"]=[]
        stage["notices"].append({"source_root":"submodule","source":stage["source_roots"]["submodule"]})
        r.verify_public_scope(s,i,n,{})
        stage["notices"][-1]["source"]=child
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,{})

    def test_direct_resource_scope_requires_exact_same_run_proof_and_role(self):
        import candidate_source_scope_report as resource
        from test_candidate_source_scope_report import Resource
        fixture=Resource();run=fixture.run_context;proof=fixture.proof()
        row={"path":resource.RESOURCE_PATH,"domain":"direct_build","load_records":1,"selected_member_records":0,**proof["object"]}
        role=resource.actual_roles([], {"materials":[{**row,"status":"unresolved_direct_build","candidate_stage_ordinals":[]}]},
                                   {"materials":[row]},resource_proof=proof,run=run)[0]
        s,i,n=self.make();n.update(run);i["actual_linked_component_roles"].append(role);s["reviewed_linked_source_roles"].append(resource.RESOURCE_ROLE)
        for bad in (None,{}, {**proof,"run_id":run["run_id"]+1}):
            i["mpv_resource_proof"]=bad;i["mpv_resource_diagnostic"]="verified"
            with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,run)
        i["mpv_resource_proof"]=proof;r.verify_public_scope(s,i,n,run)
        for field,value in (("role_id","f173a9c375d8458ed68fea9ddf5e39ff781300c8aada61a188844ff1229ae59b"),("materials",2),("load_records",2),("selected_member_records",1),
                            ("required_source_status","unresolved_required_source"),("candidate_stages",["fixture"]),("materials",True),("load_records",True),("selected_member_records",False)):
            i["actual_linked_component_roles"][-1]={**role,field:value}
            with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,run)
        i["actual_linked_component_roles"][-1]=role;i["mpv_resource_diagnostic"]="unverified_query"
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,run)
        i["mpv_resource_diagnostic"]="verified";i["actual_linked_component_roles"].append(role)
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,run)
        i["actual_linked_component_roles"]=i["actual_linked_component_roles"][:1]
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,run)

    def test_ordinary_package_resource_proof_and_served_bytes(self):
        import io,tarfile
        from unittest.mock import patch
        import consumer_package as package
        import candidate_source_scope_report as resource
        import relink_smoke as relink
        from test_candidate_source_scope_report import Resource
        import whole_candidate_handoff as handoff
        fixture=Resource();run=fixture.run_context
        env={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":r.whole.REPO,"GITHUB_WORKFLOW_REF":r.whole.WORKFLOW,
             "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
             "GITHUB_RUN_ID":"42","GITHUB_SHA":"a"*40,"RILLFRAME_CANDIDATE_VERSION":"0.6.0"}
        inputs={name:(fixture.template if name=="common/version.h.in" else (name+" fixture\n").encode()) for name in resource.RESOURCE_SOURCES}
        pins={name:resource.resource_identity(raw) for name,raw in inputs.items()}
        def tar_bytes(rows,mode):
            out=io.BytesIO()
            with tarfile.open(fileobj=out,mode=mode) as z:
                for name,raw in rows.items():
                    t=tarfile.TarInfo(name);t.size=len(raw);t.mode=0o644;z.addfile(t,io.BytesIO(raw))
            return out.getvalue()
        def candidate(root,variant):
            def put(name,raw):
                p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw);return p
            src=handoff.Stage(root/"source");runtime_rows={}
            cfg=b"#define CONFIG_GPL 0\n#define CONFIG_NONFREE 0\n#define CONFIG_VERSION3 1\n#define CONFIG_LCMS2 1\n#define CONFIG_VULKAN 1\n"
            served={"mpv/"+name:raw for name,raw in inputs.items() if not (variant=="source-missing" and name=="etc/mpv-icon.ico")}
            served_tar=tar_bytes(served,"w:gz")
            for name in package.RUNTIME_ALLOWED:
                raw=cfg if name=="build/config.h" else (run["recipe_revision"]+"\n").encode() if name=="build/recipe.txt" else served_tar if name=="sources/mpv.tar.gz" else name.encode()
                runtime_rows["out/"+name]=handoff.file_identity(put("runtime/out/"+name,raw))
            runtime={"members":runtime_rows,"runtime_binary_sha256":runtime_rows["out/runtime/libmpv-2.dll"]["sha256"]}
            put("runtime/"+handoff.RUNTIME_RECEIPT,r.whole.canonical(runtime))
            s,i,n=self.make();n.update(run);n["schema"]="windows-public-source-notice-bundle-v1";n["source_rights_reviewed"]=False
            dummy_archive=tar_bytes({"source.c":b"fixture"},"w:xz")
            for stage,data in n["stages"].items():
                name=f"licenses/third-party/{stage}/0001-LICENSE";raw=(stage+" synthetic license\n").encode()
                handoff.bytes_member(src,name,raw)
                data["notices"][0].update(path=name,source_path="LICENSE",relative_path="LICENSE",bytes=len(raw),sha256=r.whole.sha(raw))
                handoff.bytes_member(src,f"source-cache/{stage}_"+"a"*64+".tar.xz",dummy_archive)
            handoff.bytes_member(src,"licenses/third-party/index.json",r.whole.canonical(n))
            sdk_inputs={};libraries={}
            for name in sorted(relink.FFMPEG_ARCHIVES):
                key="inputs/prefix/lib/"+name;raw=name.encode();row=resource.resource_identity(raw)
                handoff.bytes_member(src,"rebuild/sdk/"+key,raw);sdk_inputs[key]=row;libraries[name]={"path":"rebuild/sdk/"+key,**row}
            obj=fixture.coff(b".text",0x60000020) if variant=="object-not-resource" else fixture.coff()
            proof=fixture.proof();proof["source_archive"]=runtime_rows["out/sources/mpv.tar.gz"];proof["object"]=resource.resource_identity(obj)
            row={"path":resource.RESOURCE_PATH,"domain":"direct_build","load_records":1,"selected_member_records":0,**proof["object"]}
            role=resource.actual_roles([], {"materials":[{**row,"status":"unresolved_direct_build","candidate_stage_ordinals":[]}]},
                                       {"materials":[row]},resource_proof=proof,run=run)[0]
            if variant not in ("no-resource","role-omitted","orphan-object"):i["actual_linked_component_roles"].append(role);s["reviewed_linked_source_roles"].append(resource.RESOURCE_ROLE)
            i["mpv_resource_proof"]=None if variant in ("proof-missing","no-resource","role-omitted","orphan-object") else {} if variant=="proof-malformed" else {**proof,"run_id":43} if variant=="proof-stale" else {**proof,"source_archive":{**proof["source_archive"],"sha256":"f"*64}} if variant=="archive-digest" else proof
            i["mpv_resource_diagnostic"]=None if variant in ("no-resource","role-omitted","orphan-object") else "verified"
            if variant not in ("sdk-missing","no-resource","orphan-object"):sdk_inputs[resource.RESOURCE_SDK]=proof["object"]
            if variant not in ("no-resource","object-missing"):handoff.bytes_member(src,"rebuild/sdk/"+resource.RESOURCE_SDK,obj if variant!="object-tampered" else obj[:-1]+b"X")
            tool={"bytes":1,"sha256":"c"*64};sdk_plan={"inputs":sdk_inputs,"toolchain":{"libgcc.a":tool}}
            sdk_index={"members":{resource.RESOURCE_SDK:proof["object"]} if variant=="export-index-injection" else {}};smoke={**run,"schema":"windows-libavutil-relink-smoke-v1","original_runtime_sha256":runtime["runtime_binary_sha256"],
                "original_archive_sha256":libraries["libavutil.a"]["sha256"],"baseline":relink.parse_smoke(b"api=131074 marker=0 decode=1 eof=1\n",0),
                "replacement":relink.parse_smoke(b"api=131074 marker=1 decode=1 eof=1\n",1),"served_source_member_verified":True,"full_companion_only_rebuild_verified":False,
                "test_dll_uploaded":False,"served_source_archive_sha256":runtime_rows["out/sources/ffmpeg.tar.gz"]["sha256"],
                "sdk_plan_sha256":r.whole.sha(r.whole.canonical(sdk_plan)),"sdk_export_index_sha256":r.whole.sha(r.whole.canonical(sdk_index)),
                "clean_sdk_relink_verified":True,"original_prefix_and_work_hidden_during_link":True}
            for name,doc in (("rebuild/relink-smoke.json",smoke),("rebuild/gme-lgpl-profile.json",{**run,"verified":{"gpl_mame_member_absent":True}}),
                             ("rebuild/uncombined/index.json",{**run,"libraries":libraries}),("rebuild/sdk/relink-plan.json",sdk_plan),("rebuild/sdk/sdk-index.json",sdk_index)):
                handoff.bytes_member(src,name,r.whole.canonical(doc))
            i.update(run,**handoff.NEGATIVE,schema="windows-source-companion-candidate-v1",status="LOCAL_FILTERED_SOURCE_ASSEMBLY_NOT_COMPLETENESS")
            receipt=src.receipt("source-companion-index.json",i);output=root/"package";output.mkdir()
            source=package.stage_source_zip_parts(src,receipt,output,run["candidate_version"])
            notice_root=Path(package.__file__).with_name("toolchain-notices")
            toolchain={"licenses/toolchain/"+name:(p,handoff.file_identity(p)) for name in package.tc.PINS for p in [notice_root/name]}
            p=put("toolchain-proof.json",r.whole.canonical({**run,"verified":{"linked_toolchain_inputs":[tool]}}));toolchain["licenses/toolchain/same-image.json"]=(p,handoff.file_identity(p))
            public={name:(src.root/name,row) for name,row in src.rows.items() if name.startswith("licenses/third-party/")}
            runtime_receipt=package.stage_runtime_zip(root/"runtime",runtime,run,source["index_sha256"],output/"rillframe-media-windows-x64-0.6.0.zip",toolchain,public)
            complete={"schema":"windows-consumer-candidate-package-set-v1",**run,**handoff.NEGATIVE,"status":"LOCAL_CONSUMER_LAYOUT_AND_FILTERED_SOURCE_ONLY",
                      "runtime":runtime_receipt,"source":source,"bytes_uploaded":False,"base_toolchain_full_source_verified":False,"public_source_policy_complete":False}
            r.whole.write(output/"package-set.json",complete)
            self.assertEqual(package.verify_package_set(output,env),complete)
            return output,s,complete
        with patch.object(resource,"RESOURCE_SOURCES",pins):
            for variant,reason in (("positive",None),("no-resource",None),("proof-missing","resource actual provenance"),("proof-malformed","resource actual provenance"),("proof-stale","resource actual provenance"),
                                   ("sdk-missing","resource SDK role/proof coverage"),("role-omitted","resource SDK role/proof coverage"),("orphan-object","resource SDK role/proof coverage"),("export-index-injection","resource ordinary input in SDK export index"),
                                   ("object-tampered","SDK input identity"),("object-missing","SDK input identity"),("object-not-resource","resource-only COFF"),
                                   ("source-missing","resource archived source/input identity"),("archive-digest","resource public source archive differs")):
                with self.subTest(variant=variant),tempfile.TemporaryDirectory() as temp:
                    output,s,complete=candidate(Path(temp).resolve(),variant)
                    if reason is None:self.assertTrue(r.verify_public_package(output,env,s,complete))
                    else:
                        with self.assertRaisesRegex(ValueError,reason):r.verify_public_package(output,env,s,complete)

    def test_actual_gme_archive_scope(self):
        r.verify_gme_archive({"libgme.a":{"sha256":"a"*64}},{"verified":{"archive_sha256":"a"*64}})
        with self.assertRaisesRegex(ValueError,"GME actual uncombined archive"):r.verify_gme_archive({"libgme.a":{"sha256":"b"*64}},{"verified":{"archive_sha256":"a"*64}})

    def test_specific_category_only(self):
        s,i,n=self.make();s["reviewed_omission_categories"]={"00-fixture":["nested_archive_unreviewed"]}
        with self.assertRaises(ValueError):r.check_scope(s,"0.6.0","a"*64,"c"*64)
        del s["reviewed_omission_categories"]["00-fixture"];n["stages"]["00-fixture"]["notices"]=[]
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,{})
        from candidate_source_scope_report import root_notice_id
        s["reviewed_notice_absence_roots"]=[root_notice_id("00-fixture",".",n["stages"]["00-fixture"]["source_roots"]["."])];r.verify_public_scope(s,i,n,{})
        i["actual_linked_component_roles"][0]["required_source_status"]="unresolved_required_source"
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,{})
        i["actual_linked_component_roles"][0]["required_source_status"]="observed_stage_public_source_selection_review_required"
        s["reviewed_linked_source_roles"]=["stage:01-fixture"]
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,{})

if __name__=="__main__":unittest.main()
