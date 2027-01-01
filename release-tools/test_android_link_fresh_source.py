import copy,unittest
import android_link_fresh_source as F
import android_link_owner as O
import android_link_private_recipe as R

class FreshTests(unittest.TestCase):
    def env(self):
        return {"RILLFRAME_ANDROID_LINK_EVIDENCE":O.MODE,"RILLFRAME_ANDROID_PROFILE":"gpl",
                "RILLFRAME_ANDROID_EVIDENCE_PUBLISH":"false","RILLFRAME_CANDIDATE_VERSION":"0.2.1",
                "GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime","GITHUB_EVENT_NAME":"workflow_dispatch",
                "GITHUB_REF":"refs/heads/main","GITHUB_WORKFLOW_REF":"blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main",
                "GITHUB_SHA":"1"*40,"GITHUB_RUN_ID":"123","GITHUB_RUN_ATTEMPT":"1"}
    def test_default_and_exact_opt_in(self):
        self.assertIsNone(F.request({}))
        self.assertEqual(F.request(self.env())["runId"],123)
        for k,v in [("RILLFRAME_ANDROID_PROFILE","lgpl"),("RILLFRAME_ANDROID_EVIDENCE_PUBLISH","true"),
                    ("RILLFRAME_CANDIDATE_VERSION","0.2.0"),("GITHUB_RUN_ATTEMPT","2"),
                    ("GITHUB_REF","refs/heads/other"),("GITHUB_WORKFLOW_REF","other"),
                    ("RILLFRAME_ANDROID_LINK_EVIDENCE","unknown")]:
            bad=self.env();bad[k]=v
            with self.subTest(k=k),self.assertRaises(ValueError):F.request(bad)
    def fixture(self):
        rows=[];groups=[]
        for i,(n,h) in enumerate(F.REFERENCE_TREES.items()):
            git=i<8;p="a"*40 if git else "b"*64;url="https://example.invalid/"+(n+".git" if git else n+".tar.gz")
            rows.append((n,p,url));groups.append({"group":n,"declaredPin":p,"originalSourceObserved":True,
                    "archiveName":n+".tar.gz","tree":{"inventorySha256":h},"archiveBytes":1,
                    "archiveSha256":"c"*64 if git else p,"gitRepositories":[{"path":".","commit":p}] if git else []})
        result={"schema":"android-source-observation-v1","allDeclaredGroupsHaveNoticeCandidates":True,
                "allDeclaredSourceArchivesObserved":True,"declaredPatchSha256":R.PATCH_SHA,
                "appliedPatchSha256":F.APPLIED_PATCH_SHA,"groups":groups}
        for k in ("actualLinkClosureVerified","distributionRightsReviewed","fullCorrespondingSourceVerified",
                   "noticeCompletenessVerified","releaseAuthorized","relinkVerified"):result[k]=False
        return result,rows
    def test_new_group_pins_reference_not_archive_equivalence(self):
        obs,rows=self.fixture();self.assertEqual(len(F.validate_groups(obs,rows)),16)
        # New Git tar bytes may differ while source pins/tree are exact.
        obs["groups"][0]["archiveSha256"]="e"*64
        self.assertEqual(len(F.validate_groups(obs,rows)),16)
    def test_wrong_tree_git_root_or_release_digest_refused(self):
        obs,rows=self.fixture()
        for i,key,val in [(0,"tree",{"inventorySha256":"f"*64}),(0,"gitRepositories",[{"path":".","commit":"f"*40}]),
                          (8,"archiveSha256","f"*64)]:
            bad=copy.deepcopy(obs);bad["groups"][i][key]=val
            with self.subTest(k=key),self.assertRaises(ValueError):F.validate_groups(bad,rows)
        bad=copy.deepcopy(obs);bad["releaseAuthorized"]=True
        with self.assertRaises(ValueError):F.validate_groups(bad,rows)

if __name__=="__main__":unittest.main()
