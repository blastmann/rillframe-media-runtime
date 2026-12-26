"""Android full runtime candidate evidence, not release approval."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from zipfile import ZipFile

from source_cache import source_lock
from licence_profile import profile_identity, profile_receipt

VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")
LIBS = "mpv player c++_shared avcodec avdevice avfilter avformat avutil swresample swscale".split()
NATIVES = {f"lib/{abi}/lib{lib}.so" for abi in ABIS for lib in LIBS}
MAX = 512 * 1024 * 1024


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path, cap=MAX, *, allow_hardlink=False):
    b = path.lstat()
    need(stat.S_ISREG(b.st_mode) and (allow_hardlink or b.st_nlink == 1) and 0 < b.st_size <= cap, "candidate file shape")
    h = hashlib.sha256()
    count = 0
    with path.open("rb") as inp:
        while chunk := inp.read(1024 * 1024):
            count += len(chunk)
            need(count <= b.st_size, "candidate file growth")
            h.update(chunk)
    a = path.lstat()
    need(count == b.st_size and (a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns, a.st_nlink) ==
         (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns, b.st_nlink), "candidate file changed")
    return {"bytes": count, "sha256": h.hexdigest()}


def identity(env):
    v = env.get("RILLFRAME_CANDIDATE_VERSION", "")
    rev = env.get("GITHUB_SHA", "")
    run = env.get("GITHUB_RUN_ID", "")
    need(env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_REPOSITORY") == "blastmann/rillframe-media-runtime"
         and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and env.get("GITHUB_REF") == "refs/heads/main"
         and env.get("GITHUB_RUN_ATTEMPT") == "1" and env.get("GITHUB_WORKFLOW_REF") in (
             "blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main",
             "blastmann/rillframe-media-runtime/.github/workflows/build-runtime-candidate.yml@refs/heads/main")
         and VERSION.fullmatch(v) and re.fullmatch(r"[0-9a-f]{40}", rev) and re.fullmatch(r"[1-9][0-9]{0,17}", run), "invalid fresh candidate identity")
    profile = profile_identity(env)
    prefix = "rillframe-media-android-candidate-lgpl" if profile == "lgpl" else "rillframe-media-android-candidate"
    return {"candidate_version": v, "recipe_revision": rev, "run_id": int(run), "run_attempt": 1,
            "runtime_artifact_name": f"{prefix}-{v}-{rev}"}


def verify_runtime(path, sums):
    rows = {}
    for line in sums.splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        need(m and m[2] not in rows, "duplicate or malformed native digest")
        rows[m[2]] = m[1]
    need(set(rows) == NATIVES, "native digest coverage")
    with ZipFile(path) as archive:
        records = archive.infolist()
        need(len(records) == len(NATIVES) and {e.filename for e in records} == NATIVES, "native archive set")
        need(sum(e.file_size for e in records) <= MAX, "native archive expanded bound")
        for e in records:
            need(0 < e.file_size <= 128 * 1024 * 1024, "native entry size")
            h = hashlib.sha256()
            count = 0
            with archive.open(e) as inp:
                while chunk := inp.read(1024 * 1024):
                    count += len(chunk)
                    need(count <= e.file_size, "native entry growth")
                    h.update(chunk)
            need(count == e.file_size and h.hexdigest() == rows[e.filename], "native entry digest mismatch")
    return rows


def manifest(out, ndk, env):
    ident = identity(env)
    build = out / "build"
    expected_recipe = (ident["recipe_revision"] + "\n").encode("ascii")
    need(digest(build / "recipe.txt", 41)["bytes"] == 41 and (build / "recipe.txt").read_bytes() == expected_recipe, "wrong candidate checkout")
    lock = build / "sources.lock"
    lockrows = source_lock(lock)
    expected = {name + ".tar.gz" if url.endswith(".git") else url.rsplit("/", 1)[1]: (pin, url) for name, pin, url in lockrows}
    need(set(x.name for x in (out / "sources").iterdir()) == set(expected), "source output coverage")
    source_records = {}
    for name, (pin, url) in sorted(expected.items()):
        row = digest(out / "sources" / name, 128 * 1024 * 1024)
        need(url.endswith(".git") or row["sha256"] == pin, "source archive lock mismatch")
        source_records[name] = {**row, "declared_pin": pin}
    need(sum(x["bytes"] for x in source_records.values()) <= MAX, "source aggregate bound")
    notices = {}
    for d in (out / "licenses").iterdir():
        need(d.is_dir() and not d.is_symlink(), "notice directory shape")
        for f in d.iterdir():
            needs_name = f"{d.name}/{f.name}"
            notices[needs_name] = digest(f, 4 * 1024 * 1024)
            need(len(notices) <= 256 and sum(x["bytes"] for x in notices.values()) <= 32 * 1024 * 1024, "notice manifest cap")
    need(notices, "missing notice observations")
    sums = out / "libraries.sha256"
    digest(sums, 16 * 1024)
    runtime = out / "android-runtime.zip"
    binary = digest(runtime)
    native = verify_runtime(runtime, sums.read_text(encoding="ascii"))
    ndk_properties = build / "ndk.properties"
    props = digest(ndk_properties, 16 * 1024)
    need("Pkg.Revision = 30.0.16248370" in ndk_properties.read_text(encoding="utf-8").splitlines(), "wrong NDK revision")
    need(digest(ndk / "source.properties", 16*1024) == props, "NDK metadata differs")
    tools = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    observed_tools = {}
    for name in ("clang", "llvm-readelf", "ld.lld"):
        # NDK tools may be ordinary in-tree symlinks; hash canonical target bytes.
        path = (tools / name).resolve(strict=True)
        need(path.is_relative_to(ndk.resolve(strict=True)), "NDK tool escaped package")
        observed_tools[name] = digest(path, allow_hardlink=True)
    meson = build / "meson.txt"
    need(digest(meson, 128)["bytes"] > 0 and meson.read_text(encoding="ascii").strip() == "1.12.1", "wrong Meson version")
    result = {"schema": "rillframe-android-media-fresh-candidate-v1", **ident,
            "runtime_zip": binary, "native_libraries_sha256": native, "source_lock": digest(lock, 16*1024),
            "sources": source_records, "observed_notices": notices, "ndk_properties": props,
            "ndk_tool_bytes": observed_tools, "meson_version": "1.12.1", "status": "BUILD_CANDIDATE_ONLY",
            "full_corresponding_source_verified": False, "notice_completeness_verified": False,
            "actual_link_closure_verified": False, "relink_verified": False, "release_authorized": False}
    if profile_identity(env) == "lgpl":
        result["schema"] = "rillframe-android-media-lgpl-candidate-v1"
        result["android_license_profile"] = profile_receipt(build)
    return result


def main():
    out, ndk = map(Path, sys.argv[1:])
    result = manifest(out, ndk, os.environ)
    raw = (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    need(len(raw) <= 128*1024, "candidate receipt cap")
    with (out / "build/fresh-candidate.json").open("xb") as f:
        f.write(raw)


if __name__ == "__main__":
    main()
