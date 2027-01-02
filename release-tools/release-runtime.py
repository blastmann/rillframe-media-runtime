#!/usr/bin/env python3
"""Verify and optionally promote an unchanged independent Rillframe media build."""
import argparse
from pathlib import Path
import re
import struct
import tempfile
from zipfile import ZipFile

from promotion import entry_digest, need, original_artifact, release, run_metadata, small, zipfiles

REPO = "blastmann/rillframe-media-runtime"
PLATFORMS = {
    "windows": ("windows-x64", ".github/workflows/windows-whole-fresh-prefix.yml", 469218305),
    "android": ("android", ".github/workflows/android.yml", 450733647),
}
ABIS = {"arm64-v8a": 183, "armeabi-v7a": 40, "x86_64": 62}
LIBS = "mpv player c++_shared avcodec avdevice avfilter avformat avutil swresample swscale".split()
ANDROID_PATHS = {f"lib/{abi}/lib{lib}.so" for abi in ABIS for lib in LIBS}


def verify_sums(archive, text, expected):
    hashes = {}
    for line in text.decode("utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        need(match, "Malformed checksum line")
        name = match[2].removeprefix("./")
        need(name not in hashes, f"Duplicate checksum entry {name}")
        hashes[name] = match[1]
    need(hashes.keys() == set(expected), "Checksum manifest does not cover exactly the expected files")
    for name in expected:
        need(entry_digest(archive, name) == hashes[name], f"Checksum mismatch for {name}")


def check_media(path, platform, revision):
    require_supported_promotion(platform)
    with ZipFile(path) as package:
        files = zipfiles(package)
        need(small(package, "build/recipe.txt").decode("ascii").strip() == revision, "Wrong build recipe revision")
        need(any(n.startswith("sources/") for n in files) and any(n.startswith("licenses/") for n in files),
             "Missing source or license evidence")
        verify_sums(package, small(package, "SHA256SUMS"), [n for n in files if n != "SHA256SUMS"])
        if platform == "windows":
            need("runtime/LICENSE.LGPL" in files, "Missing runtime LGPL notice")
            with package.open("runtime/libmpv-2.dll") as binary:
                dos = binary.read(64)
                need(len(dos) == 64 and dos[:2] == b"MZ", "Invalid Windows runtime PE header")
                offset = struct.unpack_from("<I", dos, 60)[0]
                need(64 <= offset < 65536, "Invalid Windows runtime PE offset")
                binary.seek(offset)
                need(binary.read(6) == b"PE\0\0\x64\x86", "Expected Windows x64 runtime")
            need(not any(n.endswith((".exe", ".apk")) for n in files), "Unexpected application payload")
        else:
            with package.open("android-runtime.zip") as packed, ZipFile(packed) as runtime:
                natives = zipfiles(runtime)
                need(natives.keys() == ANDROID_PATHS, "Wrong Android three-ABI native library set")
                verify_sums(runtime, small(package, "libraries.sha256"), natives)
                for name in natives:
                    abi = name.split("/")[1]
                    with runtime.open(name) as binary:
                        header = binary.read(20)
                    need(header[:6] == b"\x7fELF" + bytes([1 if abi == "armeabi-v7a" else 2, 1])
                         and header[16:20] == bytes([3, 0, ABIS[abi], 0]), f"Wrong native architecture: {name}")


def require_supported_promotion(platform):
    # Do not downgrade the source/notice/relink gate to legacy ZIP checks.
    # Windows must use the separately verified ordinary candidate ticket route.
    # This legacy single-runtime-ZIP check never authorizes Windows.
    need(platform != "windows", "Windows promotion blocked: corresponding sources, notices, actual link closure and relink receipt not yet validated")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--platform", choices=PLATFORMS, required=True)
    p.add_argument("--version", required=True, help="MAJOR.MINOR.PATCH (no v prefix)")
    p.add_argument("--run-id", required=True)
    p.add_argument("--publish", action="store_true", help="Create a new release (main workflow only)")
    p.add_argument("--same-run-windows", action="store_true", help="Exact dependent Windows producer release job only")
    p.add_argument("--expected-head", default="", help="Exact reviewed Windows producer commit")
    p.add_argument("--artifact-id", default="", help="Exact reviewed original Windows candidate artifact ID")
    p.add_argument("--artifact-sha256", default="", help="Exact original Windows outer artifact SHA-256")
    p.add_argument("--package-set-sha256", default="", help="Exact reviewed Windows package-set.json SHA-256")
    p.add_argument("--reviewed-scope-sha256", default="", help="Exact historical Windows producer scope SHA-256")
    args = p.parse_args()
    need(re.fullmatch(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}", args.version), "Invalid release version")
    need(not args.same_run_windows or args.platform == "windows" and args.publish, "Same-run release is only admitted for reviewed Windows publication")
    if args.platform == "windows":
        import windows_promotion
        windows_promotion.promote(args)
        return
    require_supported_promotion(args.platform)
    flavor, workflow, workflow_id = PLATFORMS[args.platform]
    run = run_metadata(REPO, args.run_id, workflow, "main", "workflow_dispatch", workflow_id)
    need(run["run_attempt"] == 1, "Use a fresh build dispatch; media artifacts do not attest the attempt")
    with tempfile.TemporaryDirectory(prefix="media-promotion-") as tmp:
        out = Path(tmp).resolve()
        asset = out / f"rillframe-media-{flavor}-{args.version}.zip"
        art = original_artifact(REPO, run, f"rillframe-media-{flavor}-{run['head_sha']}", asset)
        check_media(asset, args.platform, run["head_sha"])
        print(f"Verified original Actions artifact {art['id']} without repacking")
        release(REPO, f"{args.platform}-v{args.version}", f"Rillframe Media Runtime {args.platform} {args.version}",
                run, [asset], out, args.publish)


if __name__ == "__main__":
    main()
