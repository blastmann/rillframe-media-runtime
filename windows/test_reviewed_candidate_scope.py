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
