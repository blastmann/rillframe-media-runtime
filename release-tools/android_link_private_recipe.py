"""Deterministic private archive recipe, new output identity only."""
from pathlib import Path
import hashlib
import os,shutil,sys
import subprocess
import android_link_capture_v2 as C
import android_link_owner as O

MPV_REV="55de5f1627c4a1b308fb08d420a34d09798a34ec"
SOURCE_DATE_EPOCH=1797032371
ARCHIVE_VERSION="v0.42.0-archive-g55de5f162"
BUILD_DATE="2026-12-11 23:39:31 UTC"
PATCH_SHA="b0c4c192546ac77c68aa44afe00b6b0a156c8cff718fecbbd773115b65fb7692"
JNI={
 "app/src/main/jni/event.cpp":("b5903f338635e461978ca36671d015c89b7f0a04465824bbb786e1f7c7e2c6bb","b3766783ae4c122da0b629f0fbfe38c39dd133587434d2060aa9dbcc2015a538"),
 "app/src/main/jni/globals.h":("feb2005a32a303d41a2fa4ac551a21ef9f2218d59d6d96fc78dbaecab5a87695","8ceabfc310965de1130fe40e2962e67b057a1c9cea5c06cd328e5230bf1e4709"),
 "app/src/main/jni/main.cpp":("265d72935e35b0cdfc82d7b80768e0d039531a46d2ab2d434f1ca1a189578f03","d5620b1387af32aec517a6760e28ebb5bde3421b96fe1b3100782d845884e370"),
}
MESON_SHA="8b1fe0db86432a743e702dbd3cbf062035f0376261d6532ffced3c183f2e15dc"
# Exact upstream version.h.in digest (public pinned Git blob 30ea22dc).
HEADER_SHA="b7eda7839b85e3bbacf45bef4cdd85cb2668026718957ef5624d7fa5027d31e8"
FALSE=C.AUTHORITY

def sha(b):return hashlib.sha256(b).hexdigest()
def require(ok,reason):
    if not ok:raise ValueError(reason)

def version_transform(meson,header):
    require(sha(meson)==MESON_SHA and sha(header)==HEADER_SHA,"RECIPE_MPV_PREIMAGE")
    # Explicit archive version, no fake Git or vcs_tag fallback. New recipe
    # must never be treated as original candidate raw binary reproduction.
    changed=("version_h = configure_file(\n"
             "    input: 'version.h.in',\n"
             "    output: 'version.h',\n"
             "    configuration: {'VERSION': '"+ARCHIVE_VERSION+"'},\n"
             ")\n\nsources += version_h\n").encode()
    token=b'#define BUILDDATE __DATE__ " " __TIME__'
    require(header.count(token)==1,"RECIPE_DATE_TOKEN")
    new_header=header.replace(token,('#define BUILDDATE "'+BUILD_DATE+'"').encode())
    return changed,new_header

def exact_bytes(path,pin,cap=1024*1024):
    info=C.digest(path,cap)
    require(info["sha256"]==pin,"RECIPE_FILE_PIN")
    with path.open("rb") as f:b=f.read(info["bytes"]+1)
    require(len(b)==info["bytes"] and sha(b)==pin,"RECIPE_FILE_CHANGED")
    return b

def prepare(work,patch,private,run=subprocess.run):
    """After actual retained source materialization only; no toolchain/build."""
    work=O.private_dir(work);private=O.private_dir(private);O.disjoint(work,private)
    material,_=O.bounded_json(private/"materialization.json",256*1024)
    require(material["schema"]=="android-private-gpl-source-materialization-v1" and
            material["seedMetadataSha256"]==O.GPL_SEED["seedMetadataSha256"] and
            material["archiveBytesReverified"] is True and material["extractionVerified"] is True and
            material["newGitCheckoutVerified"] is False,"RECIPE_MATERIAL_REQUIRED")
    host=C.canonical(work/"mpv-android");mpv=C.canonical(host/"buildscripts/deps/mpv")
    require(not (host/".git").exists() and not (mpv/".git").exists(),"RECIPE_NO_GIT")
    patch=C.canonical(patch);exact_bytes(patch,PATCH_SHA)
    for n,(before,_) in JNI.items():exact_bytes(host/n,before)
    m=mpv/"common/meson.build";h=mpv/"common/version.h.in"
    mb=exact_bytes(m,MESON_SHA);hb=exact_bytes(h,HEADER_SHA)
    new_m,new_h=version_transform(mb,hb)
    # Explicitly stop Git parent discovery; no index/config from surrounding
    # repository. Actual Windows fixture beneath a home Git repo otherwise
    # silently skipped all three patches despite rc0.
    git=Path("/usr/bin/git") if sys.platform=="linux" else Path(shutil.which("git")).resolve()
    env={"GIT_CEILING_DIRECTORIES":str(host.parent),"GIT_CONFIG_NOSYSTEM":"1",
         "GIT_CONFIG_GLOBAL":os.devnull,"LC_ALL":"C"}
    if sys.platform=="win32":env["SystemRoot"]=os.environ["SystemRoot"]
    command=[str(git),"-c","core.autocrlf=false","-C",str(host),"apply","--no-index","--whitespace=error"]
    for extra in (["--check"],[]):
        result=run([*command,*extra,str(patch)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30,env=env)
        require(result.returncode==0,"RECIPE_JNI_PATCH")
    for n,(_,after) in JNI.items():exact_bytes(host/n,after)
    # Require the original inputs still match before writing new recipe bytes.
    require(exact_bytes(m,MESON_SHA)==mb and exact_bytes(h,HEADER_SHA)==hb,"RECIPE_MPV_CHANGED")
    m.write_bytes(new_m);h.write_bytes(new_h)
    result={"schema":"android-private-gpl-archive-recipe-v1","seedMetadataSha256":O.GPL_SEED["seedMetadataSha256"],
            "mpvRevision":MPV_REV,"sourceDateEpoch":SOURCE_DATE_EPOCH,"archiveVersion":ARCHIVE_VERSION,
            "buildDate":BUILD_DATE,"jniPatchSha256":PATCH_SHA,
            "jniPostimages":{n:v[1] for n,v in JNI.items()},
            "mpvReplacement":{"common/meson.build":{"before":MESON_SHA,"after":sha(new_m)},
                              "common/version.h.in":{"before":HEADER_SHA,"after":sha(new_h)}},
            "newRecipeNotOriginalBinary":True,"newGitCheckoutVerified":False,**FALSE}
    C.write_json(private/"archive-recipe.json",result)
    return result
