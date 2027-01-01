"""Explicitly opt-in experimental candidate verification, not a release admission."""
import difflib
import hashlib
import importlib.util
from pathlib import Path
import re

from promotion import need, small

# Reviewed source-only code from this repository, never imported from an artifact.
PROFILE_PATH = Path(__file__).resolve().parents[1]/"android/licence_profile.py"
spec=importlib.util.spec_from_file_location("trusted_android_licence_profile",PROFILE_PATH)
profile=importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)
LOCK_SHA="a092e58f9e5584e0dbd0da5489d494e8d906125d03c5f7e7e15a335bfa5798d2"
HELPER_SHA="5852a9084f4843e23dd77c850c18a0a1ffeec12b24b6d03f35ccea6e1a079d2d"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()


def exact(value, keys):
    need(type(value) is dict and set(value)==set(keys),"experimental profile evidence shape")


def same(value, expected):
    # Python bool/int equality cannot satisfy numeric config evidence.
    if type(value) is not type(expected): return False
    if type(expected) is dict:
        return value.keys()==expected.keys() and all(same(value[k],v) for k,v in expected.items())
    return value==expected


def verify_applied_patch(raw, scripts):
    need(0<len(raw)<=16*1024,"experimental patch bound")
    remaining=raw
    for name,(original,applied) in sorted(scripts.items()):
        path="buildscripts/scripts/"+name
        header=f"diff --git a/{path} b/{path}\n".encode()
        need(remaining.startswith(header),"experimental patch path")
        remaining=remaining[len(header):]
        index,sep,remaining=remaining.partition(b"\n")
        m=re.fullmatch(rb"index ([0-9a-f]{7,40})\.\.([0-9a-f]{7,40}) 100755",index)
        need(sep and m is not None and blob(original).startswith(m[1].decode()) and blob(applied).startswith(m[2].decode()),
             "experimental patch Git blob identity")
        expected=b"".join(difflib.diff_bytes(difflib.unified_diff,original.splitlines(keepends=True),applied.splitlines(keepends=True),
                                               fromfile=("a/"+path).encode(),tofile=("b/"+path).encode()))
        # Git may include an optional function-context suffix on the hunk
        # header. Match all numeric ranges and actual context/changed lines.
        prefix,marker,body=expected.partition(b" @@\n")
        need(marker and remaining.startswith(prefix+b" @@"),"experimental patch hunk mismatch")
        suffix_start=len(prefix)+len(b" @@")
        suffix,sep,tail=remaining[suffix_start:].partition(b"\n")
        need(sep and (not suffix or suffix.startswith(b" ")) and len(suffix)<=1024 and tail.startswith(body),
             "experimental patch context mismatch")
        remaining=tail[len(body):]
    need(not remaining,"experimental patch extraneous content")


def inspect_profile(z,m,strict_json,*,current_android=False):
    receipt=m["android_license_profile"]
    helper_sha=sha(PROFILE_PATH.read_bytes()) if current_android else HELPER_SHA
    need(sha(small(z,"build/sources.lock"))==LOCK_SHA and sha(small(z,"build/licence_profile.py"))==helper_sha,
         "experimental pinned source lock/helper mismatch")
    scripts={}
    script_receipts={}
    for name in profile.SCRIPTS:
        original=small(z,"build/profile-original-"+name)
        applied=small(z,"build/profile-applied-"+name)
        need(profile.transform(name,original)==applied,"experimental applied script mismatch")
        scripts[name]=(original,applied)
        script_receipts[name]={"originalSha256":sha(original),"appliedSha256":sha(applied)}
    patch=small(z,"build/android-lgpl-applied.patch")
    verify_applied_patch(patch,scripts)
    architectures={}
    for arch in profile.ARCHES:
        files={}
        for name,flags in ((f"ffmpeg-{arch}.h", profile.FFMPEG_FLAGS),
                           (f"ffmpeg-components-{arch}.h",profile.COMPONENT_FLAGS),
                           (f"mpv-{arch}.h",profile.CURRENT_MPV_FLAGS if current_android else profile.MPV_FLAGS)):
            raw=small(z,"build/"+name)
            files[name]={"sha256":sha(raw),"bytes":len(raw),"flags":profile.flags(raw,flags)}
        architectures[arch]=files
    expected={"profile":"lgpl-experimental","mpvAndroidRevision":profile.PIN,"scripts":script_receipts,
              "appliedPatchSha256":sha(patch),"architectures":architectures,"sourceComplete":False,
              "distributionRightsReviewed":False,"actualLinkClosureVerified":False,"relinkVerified":False,"releaseAuthorized":False}
    need(same(receipt,expected),"experimental profile receipt mismatch")
    source_raw=small(z,"build/source-evidence.json")
    source=strict_json(source_raw)
    exact(source,{"schema","groups","appliedPatchSha256","declaredPatchSha256","allDeclaredSourceArchivesObserved",
                  "allDeclaredGroupsHaveNoticeCandidates","fullCorrespondingSourceVerified","noticeCompletenessVerified",
                  "distributionRightsReviewed","actualLinkClosureVerified","relinkVerified","releaseAuthorized"})
    need(source["schema"]=="android-source-observation-v1" and source["allDeclaredSourceArchivesObserved"] is True
         and source["allDeclaredGroupsHaveNoticeCandidates"] is True and all(source[k] is False for k in (
             "fullCorrespondingSourceVerified","noticeCompletenessVerified","distributionRightsReviewed","actualLinkClosureVerified","relinkVerified","releaseAuthorized")),
         "experimental source observation scope")
    groups=source["groups"]
    need(type(groups) is list and len(groups)==16,"experimental source groups")
    observed=set()
    for g in groups:
        archive=g["archiveName"]
        need(type(archive) is str and archive in m["sources"] and archive not in observed,"experimental source archive group")
        observed.add(archive)
        locked=m["sources"][archive]
        need(g["originalSourceObserved"] is True and g["declaredPin"]==locked["declared_pin"] and
             g["archiveSha256"]==locked["sha256"] and type(g["archiveBytes"]) is int and g["archiveBytes"]==locked["bytes"],
             "experimental source group identity")
        if archive=="mpv-android.tar.gz":
            need(g["group"]=="mpv-android" and g["declaredPin"]==profile.PIN,"experimental mpv source pin")
    need(observed==set(m["sources"]) and "mpv-android.tar.gz" in observed,"experimental group coverage")
    for name,key in (("mpv-android-applied.patch","appliedPatchSha256"),("end-file-reason.patch","declaredPatchSha256")):
        need(source[key]==sha(small(z,"build/"+name)),"existing source patch evidence mismatch")
    return {"androidLicenceProfile":"lgpl-experimental","androidLicenceProfileVerified":True,
            "androidProfilePatchSha256":sha(patch),"androidSourceObservationSha256":sha(source_raw)}
