"""Pure seed trust-binding negatives using a synthetic prior-review fixture."""
import copy,json,unittest
import android_link_seed as S

def raw(x):return json.dumps(x,sort_keys=True).encode()

class SeedTests(unittest.TestCase):
    def setUp(self):
        self.m={"run_attempt":1,"run_id":123,"recipe_revision":"a"*40,
                "candidate_version":"0.2.0","sources":{},"ndk_tool_bytes":{}}
        self.s={"groups":[]}
        for i in range(16):
            n=f"lib{i}.tar.gz"
            self.m["sources"][n]={"bytes":i+1,"sha256":"b"*64,"declared_pin":"c"*40}
            self.s["groups"].append({"archiveName":n,"archiveBytes":i+1,
                "archiveSha256":"b"*64,"declaredPin":"c"*40,
                "originalSourceObserved":True,"group":f"lib{i}","tree":{}})
        self.r={"schema":"rillframe-current-media-android-candidate-review-v1",
            "validationOnly":True,"candidateBytesVerified":True,"latestRunAttemptVerified":True,
            "runConclusion":"success","runAttempt":1,"runId":123,"recipeRevision":"a"*40,
            "artifactId":456,"artifactSha256":"d"*64,"candidateVersion":"0.2.0",
            "androidDeclaredSourceGroupsObserved":16}
        for key in ("releaseAuthorized","actualLinkClosureVerified","relinkVerified",
                    "fullCorrespondingSourceVerified","distributionRightsReviewed",
                    "noticeCompletenessVerified","consumerLockUpdateAuthorized"):
            self.r[key]=False
    def call(self,**overrides):
        a,b=raw(self.m),raw(self.s)
        self.r.update(candidateManifestSha256=S.sha(a),androidSourceObservationSha256=S.sha(b))
        c=raw(self.r)
        kw=dict(manifest_sha=S.sha(a),source_sha=S.sha(b),receipt_sha=S.sha(c),
                run_id=123,head="a"*40,artifact_id=456,artifact_sha="d"*64,profile="gpl")
        kw.update(overrides)
        return S.bind(a,b,c,**kw)
    def test_observation_only(self):
        x=self.call()
        self.assertEqual(len(x["archives"]),16)
        for k in ("archiveBytesReverified","extractionVerified","newGitCheckoutVerified",
                  "actualLinkClosureVerified","relinkVerified","distributionRightsVerified",
                  "releaseAuthorized"):self.assertIs(x[k],False)
    def test_exact_external_pins(self):
        for k,v in (("manifest_sha","0"*64),("receipt_sha","0"*64),("source_sha","0"*64),
                    ("run_id",124),("artifact_id",457),("head","e"*40),("profile","lgpl")):
            with self.subTest(key=k),self.assertRaises(ValueError):self.call(**{k:v})
    def test_archive_scope_and_cross_receipt(self):
        orig=copy.deepcopy(self.s)
        for field,val in (("archiveName","../alien"),("archiveBytes",999),
                          ("archiveSha256","f"*64),("declaredPin","a"*40),
                          ("originalSourceObserved",False)):
            self.s=copy.deepcopy(orig);self.s["groups"][0][field]=val
            with self.subTest(key=field),self.assertRaises(ValueError):self.call()
    def test_authority_cannot_be_inherited(self):
        self.r["releaseAuthorized"]=True
        with self.assertRaisesRegex(ValueError,"SEED_AUTHORITY"):self.call()
    def test_duplicate_json_rejected(self):
        b=b'{"a":1,"a":2}'
        with self.assertRaisesRegex(ValueError,"SEED_DUPLICATE_JSON"):S.exact_json(b,S.sha(b))
if __name__=="__main__":unittest.main()
