"""Experimental Android LGPL-only configure profile; not distribution approval."""
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

PIN = "fdf74f6830c47dbaa8a22ac79726e8303f1db5af"
CALLER = "blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main"
ARCHES = ("arm64", "armv7l", "x86_64")
JNI_PATCH_PATHS = ("app/src/main/jni/event.cpp","app/src/main/jni/globals.h","app/src/main/jni/main.cpp")
# Verified by applying the exact declared patch to official Git blob bytes
# at PIN in an isolated fixture and matching actual standalone artifact
# 18394744720's three patched source members byte-for-byte.
JNI_PATCH_SOURCE = Path(__file__).with_name("end-file-reason.patch")
JNI_PATCH_SHA = "b0c4c192546ac77c68aa44afe00b6b0a156c8cff718fecbbd773115b65fb7692"
JNI_POSTIMAGES = {
    JNI_PATCH_PATHS[0]:(19170,"b3766783ae4c122da0b629f0fbfe38c39dd133587434d2060aa9dbcc2015a538"),
    JNI_PATCH_PATHS[1]:(280,"8ceabfc310965de1130fe40e2962e67b057a1c9cea5c06cd328e5230bf1e4709"),
    JNI_PATCH_PATHS[2]:(3116,"d5620b1387af32aec517a6760e28ebb5bde3421b96fe1b3100782d845884e370"),
}
SCRIPTS = {
    "ffmpeg.sh": (
        "3d6693d3ef359437ca54cabaadb973901a95198d4d917a4438d8bf285af3f6fe",
        "c4adbc53d288cfbfdb7c3491c1ca2d508f79b1d0e6094983e76efa20804d93dd",
        b"--enable-{gpl,version3}", b"--disable-gpl --enable-version3 --disable-nonfree"),
    "mpv.sh": (
        "043338c15fbbd79e505a7f96c3436fc6ba16f81e4cbd41351742e2d65f632853",
        "30b257bcc9949b15f911ad3c82308157686c072edcf3568853e36506bbbb4165",
        b"-Dlibmpv=true -Dcplayer=false", b"-Dlibmpv=true -Dcplayer=false -Dgpl=false"),
}
FFMPEG_FLAGS = {"CONFIG_GPL":0, "CONFIG_GPLV3":0, "CONFIG_LGPLV3":1, "CONFIG_NONFREE":0,
                "CONFIG_VERSION3":1, "CONFIG_JNI":1, "CONFIG_MEDIACODEC":1, "CONFIG_MBEDTLS":1,
                "CONFIG_LIBDAV1D":1, "CONFIG_LIBXML2":1, "CONFIG_VULKAN":0}
COMPONENT_FLAGS = {"CONFIG_"+codec+"_MEDIACODEC_DECODER":1 for codec in ("H264","HEVC","AV1","VP9")}
COMPONENT_FLAGS.update({"CONFIG_"+codec+"_DECODER":1 for codec in ("H264","HEVC","AV1","VP9","LIBDAV1D","AAC")})
MPV_FLAGS = {"HAVE_"+k:1 for k in ("ANDROID","GL","EGL_ANDROID","LIBASS","LIBPLACEBO","FFMPEG")}
MPV_FLAGS["HAVE_GPL"] = 0
MPV_FLAGS["HAVE_VULKAN"] = 0
# Legacy archived receipt flags remain unchanged. Current LGPL explicitly
# verifies the only GPL-gated mpv platform feature observed in GPL 0.2.0.
CURRENT_MPV_FLAGS = {**MPV_FLAGS,"HAVE_DVBIN":0}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fixed_read(path, cap=1024*1024):
    s = path.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and 0 < s.st_size <= cap, "profile evidence file shape")
    raw = path.read_bytes()
    need(len(raw) == s.st_size, "profile evidence file size")
    return raw


def profile_identity(env):
    profile = env.get("RILLFRAME_ANDROID_PROFILE", "gpl")
    need(profile in ("gpl", "lgpl"), "unknown Android licence profile")
    if profile == "lgpl":
        need(env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
             and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and env.get("GITHUB_REF") == "refs/heads/main"
             and env.get("GITHUB_WORKFLOW_REF") == CALLER and env.get("GITHUB_RUN_ATTEMPT") == "1"
             and re.fullmatch(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}", env.get("RILLFRAME_CANDIDATE_VERSION",""))
             and re.fullmatch(r"[0-9a-f]{40}",env.get("GITHUB_SHA","")), "LGPL profile requires fresh standalone candidate")
    return profile


def transform(name, original):
    oldsha, newsha, old, new = SCRIPTS[name]
    need(sha(original) == oldsha and original.count(old) == 1, "unexpected original profile script")
    applied = original.replace(old, new)
    need(sha(applied) == newsha, "profile script patch mismatch")
    return applied


def git(root, *args):
    return subprocess.check_output(["git","-C",str(root),*args],timeout=10)


def verify_provenance(root):
    need(git(root,"rev-parse","HEAD") == (PIN+"\n").encode(), "wrong profile upstream")
    actual=git(root,"diff","--name-only","--no-renames","HEAD","--")
    expected=sorted([*JNI_PATCH_PATHS]+["buildscripts/scripts/"+name for name in SCRIPTS])
    need(actual.decode("ascii").splitlines()==expected, "unexpected profile tracked changes")


def verify_jni_patch(root, build):
    declared=build/"end-file-reason.patch"
    raw=fixed_read(declared,64*1024)
    need(sha(raw)==JNI_PATCH_SHA and raw==fixed_read(JNI_PATCH_SOURCE,64*1024),"current retained JNI patch differs")
    git(root,"apply","--reverse","--check",str(declared.resolve(strict=True)))
    for path,(size,digest) in JNI_POSTIMAGES.items():
        post=fixed_read(root/path,64*1024)
        need(len(post)==size and sha(post)==digest,"current JNI postimage differs")
    actual=git(root,"diff","--binary","--no-ext-diff","--no-textconv","HEAD","--",*JNI_PATCH_PATHS)
    need(actual==fixed_read(build/"mpv-android-applied.patch",64*1024),"current retained JNI applied diff differs")


def scoped_diff(root):
    paths = ["buildscripts/scripts/"+name for name in SCRIPTS]
    raw = git(root,"diff","--binary","--no-ext-diff","--no-textconv","HEAD","--",*paths)
    need(0<len(raw)<=16*1024, "profile diff bound")
    return raw


def verify_diff(root, build):
    verify_provenance(root)
    verify_jni_patch(root,build)
    retained = fixed_read(build/"android-lgpl-applied.patch",16*1024)
    need(scoped_diff(root)==retained, "applied profile diff changed")


def apply(root, build):
    need(git(root,"rev-parse","HEAD") == (PIN+"\n").encode(), "wrong profile upstream")
    need(git(root,"diff","--name-only","--no-renames","HEAD","--")==("\n".join(JNI_PATCH_PATHS)+"\n").encode("ascii"), "unexpected pre-profile changes")
    verify_jni_patch(root,build)
    for name in SCRIPTS:
        rel = "buildscripts/scripts/"+name
        path = root/rel
        original = fixed_read(path)
        need(git(root,"show",PIN+":"+rel)==original, "profile script differs from pinned Git blob")
        applied = transform(name, original)
        (build/("profile-original-"+name)).write_bytes(original)
        path.write_bytes(applied)
        (build/("profile-applied-"+name)).write_bytes(applied)
    diff = scoped_diff(root)
    with (build/"android-lgpl-applied.patch").open("xb") as f:
        f.write(diff)
    verify_scripts(build, root)
    verify_diff(root, build)


def verify_scripts(build, root=None):
    result = {}
    for name in SCRIPTS:
        original = fixed_read(build/("profile-original-"+name))
        applied = fixed_read(build/("profile-applied-"+name))
        need(transform(name, original)==applied, "profile evidence bytes changed")
        if root is not None:
            need(fixed_read(root/"buildscripts/scripts"/name)==applied, "built profile script changed")
        result[name]={"originalSha256":sha(original),"appliedSha256":sha(applied)}
    return result


def flags(raw, expected):
    text = raw.decode("ascii")
    for name, value in expected.items():
        rows = re.findall(r"^\s*#\s*define\s+"+name+r"\b([^\r\n]*)\r?$", text, re.M)
        need(len(rows)==1 and rows[0].strip()==str(value), "required profile config flag: "+name)
    return {name:value for name,value in sorted(expected.items())}


def config_receipt(build, arch):
    need(arch in ARCHES, "invalid candidate architecture")
    result={}
    for filename, expected in ((f"ffmpeg-{arch}.h", FFMPEG_FLAGS),
                              (f"ffmpeg-components-{arch}.h", COMPONENT_FLAGS),
                              (f"mpv-{arch}.h", CURRENT_MPV_FLAGS)):
        raw=fixed_read(build/filename)
        result[filename]={"sha256":sha(raw),"bytes":len(raw),"flags":flags(raw,expected)}
    return result


def profile_receipt(build):
    scripts=verify_scripts(build)
    raw=fixed_read(build/"android-lgpl-applied.patch",16*1024)
    return {"profile":"lgpl-experimental","mpvAndroidRevision":PIN,"scripts":scripts,
            "appliedPatchSha256":sha(raw),"architectures":{arch:config_receipt(build,arch) for arch in ARCHES},
            "sourceComplete":False,"distributionRightsReviewed":False,"actualLinkClosureVerified":False,
            "relinkVerified":False,"releaseAuthorized":False}


def main():
    need(profile_identity(os.environ)=="lgpl", "LGPL profile only")
    root=Path("work/mpv-android")
    build=Path("out/build")
    args=sys.argv[1:]
    if args==["validate-request"]:
        return
    if args==["apply"]:
        apply(root,build)
    elif len(args)==2 and args[0]=="verify-config":
        verify_scripts(build,root)
        config_receipt(build,args[1])
    elif args==["verify-final"]:
        verify_scripts(build,root)
        verify_diff(root, build)
        profile_receipt(build)
    else:
        raise ValueError("unexpected profile operation")


if __name__=="__main__":
    main()
