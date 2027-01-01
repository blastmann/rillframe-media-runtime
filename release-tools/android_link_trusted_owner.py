"""Dormant trusted GPL owner subject contract; no rootless fallback.

The actual capture adapter and fresh same-job trusted qualification remain
separate activation work. No native invocation is available in this module.
"""
import hashlib,json,re
import android_link_trusted_process as T
# Existing reviewed pure owner constants only; no rootless invoke or mount.
import android_link_owner as O

def need(ok,reason):
    if not ok:raise ValueError(reason)

def request(env,subject):
    expected={"RILLFRAME_ANDROID_TRUSTED_EVIDENCE":T.MODE,
              "RILLFRAME_ANDROID_TRUSTED_PREFLIGHT":"false",
              "RILLFRAME_ANDROID_LINK_PREFLIGHT":"false",
              "RILLFRAME_ANDROID_LINK_EVIDENCE":"off",
              "RILLFRAME_ANDROID_PROFILE":"gpl",
              "RILLFRAME_ANDROID_EVIDENCE_PUBLISH":"false",
              "RILLFRAME_RELEASE_VERSION":"",
              "RILLFRAME_CANDIDATE_VERSION":subject["candidateVersion"],
              "GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime",
              "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/main",
              "GITHUB_WORKFLOW_REF":"blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main",
              "GITHUB_SHA":subject["recipeRevision"],"GITHUB_RUN_ID":str(subject["runId"]),
              "GITHUB_RUN_ATTEMPT":"1"}
    need(all(env.get(k)==v for k,v in expected.items()),"TRUSTED_REQUEST")
    need(bool(re.fullmatch(r"(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})",subject["candidateVersion"])) and
         subject["candidateVersion"]!=O.GPL_SEED["seedCandidateVersion"] and
         type(subject["runId"]) is int and subject["runId"]>0 and
         bool(re.fullmatch(r"[0-9a-f]{40}",subject["recipeRevision"])),"TRUSTED_SUBJECT")

def unique_json(raw):
    def pairs(items):
        out={}
        for k,v in items:
            need(k not in out,"TRUSTED_DUPLICATE_JSON");out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=pairs)

def bind_subject(binding_raw,capability_raw,subject,env):
    """Future actual owner must bind fresh same-job source receipt and trusted
    capability; historical GPL input reference does not certify new artifact.
    No actual build/overlay path or raw custody asserted by this pure binder."""
    request(env,subject)
    for raw,key in ((binding_raw,"freshSourceBindingSha256"),(capability_raw,"capabilitySha256")):
        need(type(raw) is bytes and 0<len(raw)<=1024*1024 and hashlib.sha256(raw).hexdigest()==subject[key],"TRUSTED_PIN")
    b=unique_json(binding_raw);c=unique_json(capability_raw)
    need(b["schema"]=="android-private-gpl-fresh-source-binding-v1" and
         b["referenceSeedMetadataSha256"]==O.GPL_SEED["seedMetadataSha256"] and
         b["newFreshGitSourceReceiptObserved"] is True and b["originalArchiveBytesReverified"] is True and
         b["originalCandidateBinaryEquivalent"] is False and len(b["groups"])==16 and
         all(b[k] is False for k in ("actualLinkClosureVerified","relinkVerified","releaseAuthorized")),"TRUSTED_SOURCE")
    need(c["schema"]=="android-trusted-public-capability-v1" and c["qualified"] is True and
         c["hardLimitsAndNnpObserved"] is True and c["ownedProcessPairSampled"] is True and
         c["ownedCleanupVerified"] is True and c["qualificationOnly"] is True and
         c["nativeBuildInvoked"] is False and c["artifactPublished"] is False and
         all(c[k] is False for k in T.AUTH_FALSE),"TRUSTED_CAPABILITY")
    for k in ("runId","recipeRevision"):need(b[k]==c[k]==subject[k],"TRUSTED_SAME_JOB")
    need(b["candidateVersion"]==subject["candidateVersion"] and
         b["sourceEvidenceSha256"]==subject["freshSourceEvidenceSha256"] and
         subject["toolSha256"]==O.GPL_LINKER_SHA,"TRUSTED_SOURCE_TOOL")
    return {"schema":"android-trusted-public-source-owner-subject-v1",
            "runId":subject["runId"],"recipeRevision":subject["recipeRevision"],
            "candidateVersion":subject["candidateVersion"],
            "freshSourceBindingSha256":subject["freshSourceBindingSha256"],
            "freshSourceEvidenceSha256":subject["freshSourceEvidenceSha256"],
            "capabilitySha256":subject["capabilitySha256"],
            "referenceSeedMetadataSha256":O.GPL_SEED["seedMetadataSha256"],
            "toolSha256":O.GPL_LINKER_SHA,
            "selectedRolesExpected":27,"sdkPrebuiltRolesExpected":3,
            "actualCaptureInvoked":False,"rawCustodyVerified":False,**T.AUTH_FALSE}
