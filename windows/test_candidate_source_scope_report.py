import unittest
import candidate_source_scope_report as r
import fresh_whole_prefix as whole

class Report(unittest.TestCase):
    def test_actual_roles_only_public_component_names(self):
        plan=[{"ordinal":0,"recipe":"scripts.d/50-libopus.sh","source":{}}]
        material={"materials":[{"path":"/opt/ffbuild/lib/libopus.a","sha256":"a"*64,"bytes":1,"domain":"opaque_ffbuild_prefix","selected_member_records":1,"load_records":1},
                   {"path":"/work/producer/work/mpv/build/libmpv-2.dll.p/private-name.c.obj","sha256":"b"*64,"bytes":2,"domain":"direct_build","selected_member_records":0,"load_records":1}]}
        resolution={"materials":[{**material["materials"][0],"status":"unique_observed_stage_output","candidate_stage_ordinals":[0]},
                  {**material["materials"][1],"status":"unresolved_direct_build","candidate_stage_ordinals":[]}]}
        roles=r.actual_roles(plan,resolution,material)
        self.assertEqual({x["source_role"] for x in roles},{"stage:50-libopus","direct:mpv-objects"})
        self.assertNotIn("private-name",str(roles));self.assertNotIn("/opt",str(roles))
        idx={"source_cache_selection":{"source-cache/50-libopus_"+"a"*64+".tar.xz":{"unknown_payload_member_count":0,"omission_dispositions":[]}},"unresolved_source_policy":[]}
        notice={"stages":{"50-libopus":{"source_roots":{".":{"origin":"https://example.invalid","revision":"a"*40,"kind":"git"}},"notices":[{"source_root":"."}]}}}
        report=r.review_report(idx,notice,roles,{})
        self.assertIn(b"actual_linked_component_roles",report);self.assertNotIn(b"private-name",report)
        resolution["materials"][0]["status"]="unmatched_stage_owner"
        self.assertEqual(next(x for x in r.actual_roles(plan,resolution,material) if x["archive_name"]=="libopus.a")["required_source_status"],"unresolved_required_source")
if __name__=="__main__":unittest.main()
