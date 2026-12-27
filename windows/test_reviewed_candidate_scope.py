import copy
import unittest
import reviewed_candidate_scope as r

class Scope(unittest.TestCase):
    def make(self):
        ids=[f"{i:02d}-fixture" for i in range(89)]+["50-libopus"]
        source={f"source-cache/{stage}_"+"a"*64+".tar.xz":{"unknown_payload_member_count":0,"omission_dispositions":[],
                 **({"unused_model_profile":{"omitted_member_count":30}} if stage=="50-libopus" else {})} for stage in ids}
        rec={"source_cache_selection":source,"unresolved_source_policy":[],"members":{n:{} for n in ("rebuild/relink-smoke.json","rebuild/uncombined/index.json","rebuild/gme-lgpl-profile.json")},"complete_corresponding_source_verified":False}
        notices={"stages":{stage:{"source_roots":{".":{"origin":"https://example.invalid"}},"notices":[{}]} for stage in ids},"complete_notices_verified":False}
        scope={"schema":r.SCHEMA,"candidate_version":"0.6.0","source_pins_sha256":"a"*64,"review_status":"INDEPENDENT_SCOPE_REVIEWED",
                   "source_and_notice_scope_reviewed":True,"required_corresponding_source_reviewed":True,"replacement_or_relink_route_reviewed":True,
                   "source_replacement_route":"fixture exact public source and libmpv replacement route review",
                   "reviewed_omission_categories":{},"reviewed_exact_omissions":{},"reviewed_notice_absence_stages":[]}
        return scope,rec,notices
    def test_scope_explicit_and_unknown_fails(self):
        s,i,n=self.make();r.check_scope(s,"0.6.0","a"*64);r.verify_public_scope(s,i,n,{})
        with self.assertRaises(ValueError):r.check_scope({**s,"required_corresponding_source_reviewed":False},"0.6.0","a"*64)
        with self.assertRaises(ValueError):r.check_scope(s,"0.6.1","a"*64)
        first=next(iter(i["source_cache_selection"].values()));first["unknown_payload_member_count"]=1
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,{})
        first["unknown_payload_member_count"]=0;first["omission_dispositions"]=[{"reason":"nested_archive_unreviewed","identity_sha256":"b"*64}]
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,{})
        s["reviewed_exact_omissions"]={"00-fixture":["b"*64]};r.verify_public_scope(s,i,n,{})
        del i["members"]["rebuild/relink-smoke.json"]
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,{})
    def test_specific_category_only(self):
        s,i,n=self.make();s["reviewed_omission_categories"]={"00-fixture":["nested_archive_unreviewed"]}
        with self.assertRaises(ValueError):r.check_scope(s,"0.6.0","a"*64)
        del s["reviewed_omission_categories"]["00-fixture"];n["stages"]["00-fixture"]["notices"]=[]
        with self.assertRaises(ValueError):r.verify_public_scope(s,i,n,{})
        s["reviewed_notice_absence_stages"]=["00-fixture"];r.verify_public_scope(s,i,n,{})

if __name__=="__main__":unittest.main()
