import copy,hashlib,json,unittest
import android_link_trusted_owner as U
T=U.T;O=U.O
def raw(x):return json.dumps(x,sort_keys=True,separators=(",",":")).encode()
class OwnerTests(unittest.TestCase):
    def setUp(self):
        self.b={"schema":"android-private-gpl-fresh-source-binding-v1",
                "referenceSeedMetadataSha256":O.GPL_SEED["seedMetadataSha256"],
                "newFreshGitSourceReceiptObserved":True,"originalArchiveBytesReverified":True,
                "originalCandidateBinaryEquivalent":False,"groups":[{} for _ in range(16)],
                "actualLinkClosureVerified":False,"relinkVerified":False,"releaseAuthorized":False,
                "runId":123,"recipeRevision":"a"*40,"candidateVersion":"0.2.1","sourceEvidenceSha256":"b"*64}
        self.c={"schema":"android-trusted-public-capability-v1","qualified":True,
                "hardLimitsAndNnpObserved":True,"ownedProcessPairSampled":True,"ownedCleanupVerified":True,
                "qualificationOnly":True,"nativeBuildInvoked":False,"artifactPublished":False,
                "runId":123,"recipeRevision":"a"*40,**T.AUTH_FALSE}
        self.subject={"runId":123,"recipeRevision":"a"*40,"candidateVersion":"0.2.1",
                      "freshSourceEvidenceSha256":"b"*64,"toolSha256":O.GPL_LINKER_SHA}
        self.env={"RILLFRAME_ANDROID_TRUSTED_EVIDENCE":T.MODE,"RILLFRAME_ANDROID_TRUSTED_PREFLIGHT":"false",
                  "RILLFRAME_ANDROID_LINK_PREFLIGHT":"false","RILLFRAME_ANDROID_LINK_EVIDENCE":"off",
                  "RILLFRAME_ANDROID_PROFILE":"gpl","RILLFRAME_ANDROID_EVIDENCE_PUBLISH":"false",
                  "RILLFRAME_RELEASE_VERSION":"","RILLFRAME_CANDIDATE_VERSION":"0.2.1",
                  "GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime","GITHUB_EVENT_NAME":"workflow_dispatch",
                  "GITHUB_REF":"refs/heads/main","GITHUB_WORKFLOW_REF":"blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main",
                  "GITHUB_SHA":"a"*40,"GITHUB_RUN_ID":"123","GITHUB_RUN_ATTEMPT":"1"}
    def call(self):
        b,c=raw(self.b),raw(self.c)
        subject={**self.subject,"freshSourceBindingSha256":hashlib.sha256(b).hexdigest(),
                 "capabilitySha256":hashlib.sha256(c).hexdigest()}
        return U.bind_subject(b,c,subject,self.env)
    def test_exact_same_job_reference_only(self):
        r=self.call()
        self.assertEqual((r["selectedRolesExpected"],r["sdkPrebuiltRolesExpected"]),(27,3))
        self.assertFalse(r["actualCaptureInvoked"]);self.assertFalse(r["rawCustodyVerified"])
        self.assertFalse(any(r[k] for k in T.AUTH_FALSE))
    def test_no_historical_capability_reuse_or_rootless_bypass(self):
        self.c["runId"]=124
        with self.assertRaisesRegex(ValueError,"TRUSTED_SAME_JOB"):self.call()
        self.c["runId"]=123
        for k,v in (("RILLFRAME_ANDROID_TRUSTED_PREFLIGHT","true"),("RILLFRAME_ANDROID_LINK_EVIDENCE",O.MODE),
                    ("RILLFRAME_ANDROID_PROFILE","lgpl"),("RILLFRAME_ANDROID_EVIDENCE_PUBLISH","true")):
            before=self.env[k];self.env[k]=v
            with self.subTest(k=k),self.assertRaisesRegex(ValueError,"TRUSTED_REQUEST"):self.call()
            self.env[k]=before
    def test_no_false_authority_or_old_binary_equivalence(self):
        for k in T.AUTH_FALSE:
            self.c[k]=True
            with self.subTest(k=k),self.assertRaisesRegex(ValueError,"TRUSTED_CAPABILITY"):self.call()
            self.c[k]=False
        self.b["originalCandidateBinaryEquivalent"]=True
        with self.assertRaisesRegex(ValueError,"TRUSTED_SOURCE"):self.call()
    def test_no_duplicate_json(self):
        with self.assertRaisesRegex(ValueError,"TRUSTED_DUPLICATE_JSON"):U.unique_json(b'{"a":1,"a":2}')
    def test_wrong_fresh_source_or_tool(self):
        self.subject["toolSha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"TRUSTED_SOURCE_TOOL"):self.call()
if __name__=="__main__":unittest.main()
