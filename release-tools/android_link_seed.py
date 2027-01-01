"""Read-only seed metadata binder. No retrieval, extraction, or Git recreation."""
import hashlib
import json
import re

HEX = re.compile(r"[a-f0-9]{64}\Z")
LEAF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}\Z")

def require(ok,reason):
    if not ok: raise ValueError(reason)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def exact_json(raw,pin):
    require(type(raw) is bytes and 0<len(raw)<=1024*1024 and
            bool(HEX.fullmatch(pin)) and sha(raw)==pin,"SEED_JSON_PIN")
    def unique(pairs):
        result={}
        for k,v in pairs:
            require(k not in result,"SEED_DUPLICATE_JSON")
            result[k]=v
        return result
    return json.loads(raw,object_pairs_hook=unique)

def bind(manifest_raw,source_raw,receipt_raw,*,manifest_sha,source_sha,receipt_sha,
         run_id,head,artifact_id,artifact_sha,profile):
    """Only current previously independently reviewed metadata; no archive bytes claim."""
    require(profile in ("gpl","lgpl"),"SEED_PROFILE")
    m=exact_json(manifest_raw,manifest_sha)
    s=exact_json(source_raw,source_sha)
    r=exact_json(receipt_raw,receipt_sha)
    require(r["schema"]=="rillframe-current-media-android-candidate-review-v1" and
        r["validationOnly"] is True and r["candidateBytesVerified"] is True and
        r["latestRunAttemptVerified"] is True and r["runConclusion"]=="success" and
        r["runAttempt"]==m["run_attempt"]==1 and
        r["runId"]==m["run_id"]==run_id and r["recipeRevision"]==m["recipe_revision"]==head and
        r["artifactId"]==artifact_id and r["artifactSha256"]==artifact_sha and
        r["candidateManifestSha256"]==manifest_sha and
        r["androidSourceObservationSha256"]==source_sha and
        r["candidateVersion"]==m["candidate_version"],"SEED_RECEIPT")
    # Legacy current GPL manifest doesn't declare a profile; LGPL current
    # inspector/profile fields need exact actual review receipt before support.
    require(profile=="gpl" and "android_profile" not in m and
            "androidProfile" not in r,"SEED_PROFILE_NOT_QUALIFIED")
    for key in ("releaseAuthorized","actualLinkClosureVerified","relinkVerified",
                "fullCorrespondingSourceVerified","distributionRightsReviewed",
                "noticeCompletenessVerified","consumerLockUpdateAuthorized"):
        require(r[key] is False,"SEED_AUTHORITY")
    require(type(m["sources"]) is dict and len(m["sources"])==16 and
            type(s["groups"]) is list and len(s["groups"])==16 and
            r["androidDeclaredSourceGroupsObserved"]==16,"SEED_GROUPS")
    groups={}
    for g in s["groups"]:
        name=g["archiveName"]
        require(type(name) is str and bool(LEAF.fullmatch(name)) and
                name not in groups and g["originalSourceObserved"] is True and
                name in m["sources"],"SEED_ARCHIVE_NAME")
        archive=m["sources"][name]
        require(type(archive["bytes"]) is int and 0<archive["bytes"]<=128*1024*1024 and
                archive["bytes"]==g["archiveBytes"] and
                archive["sha256"]==g["archiveSha256"] and
                bool(HEX.fullmatch(archive["sha256"])) and
                archive["declared_pin"]==g["declaredPin"],"SEED_ARCHIVE_PIN")
        groups[name]={"bytes":archive["bytes"],"sha256":archive["sha256"],
            "group":g["group"],"declaredPin":g["declaredPin"],"tree":g["tree"]}
    require(set(groups)==set(m["sources"]) and len({g["group"] for g in groups.values()})==16,
            "SEED_GROUPS")
    return {"schema":"android-private-evidence-seed-metadata-v1",
        "profile":profile,"runId":run_id,"head":head,"artifactId":artifact_id,
        "artifactSha256":artifact_sha,"manifestSha256":manifest_sha,
        "sourceSha256":source_sha,"reviewSha256":receipt_sha,
        "archives":groups,"toolIdentity":m["ndk_tool_bytes"],
        "originalGitReceiptHistoricalOnly":True,"archiveBytesReverified":False,
        "extractionVerified":False,"newGitCheckoutVerified":False,
        "actualLinkClosureVerified":False,"relinkVerified":False,
        "distributionRightsVerified":False,"releaseAuthorized":False}
