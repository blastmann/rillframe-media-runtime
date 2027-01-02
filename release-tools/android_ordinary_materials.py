"""Public, same-build generated and NDK origin observation. No release admission."""
from pathlib import Path
import os
import shutil
import sys
import tempfile

import android_link_capture_v2 as C
import android_link_evidence as E
ARCHES = ("arm64", "armv7l", "x86_64")
TRIPLES = {"arm64-v8a": "aarch64-linux-android", "armeabi-v7a": "arm-linux-androideabi",
           "x86_64": "x86_64-linux-android"}
METADATA = ("source.properties", "NOTICE", "package.xml")
GEN_NAMES = ("ffmpeg-config.h", "config_components.h", "mpv-config.h", "version.h",
             "version.h.in", "version-meson.build", "compile_commands.json")


def generated_roles(arch):
    E.need(arch in ARCHES, "GENERATED_ARCH")
    deps = "mpv-android/buildscripts/deps/"
    mpv = deps + "mpv/"
    ff = deps + "ffmpeg/_build_" + arch + "/"
    build = mpv + "_build_" + arch + "/"
    return dict(zip(GEN_NAMES, (ff + "config.h", ff + "config_components.h", build + "config.h",
                build + "common/version.h", mpv + "common/version.h.in", mpv + "common/meson.build",
                build + "compile_commands.json")))


def project(generated, sdk, installed, runtime_pin, candidate, sources, dynamic):
    """Only exact fixed public-derived roles, sizes and hashes cross into the candidate."""
    E.exact(generated, ARCHES)
    for arch, roles in generated.items():
        paths = generated_roles(arch)
        E.exact(roles, paths)
        for name, row in roles.items():
            E.exact(row, {"source", "bytes", "sha256"})
            E.need(row["source"] == paths[name], "GENERATED_ROLE")
            E.meta({k: row[k] for k in ("bytes", "sha256")}, 64 * E.MIB)
    E.exact(sdk, {"metadata", "prebuilts", "componentSourceVerified"})
    E.need(sdk["componentSourceVerified"] is False, "SDK_SCOPE")
    E.exact(sdk["metadata"], METADATA)
    for info in sdk["metadata"].values():
        E.meta(info, 64 * E.MIB)
    E.exact(sdk["prebuilts"], E.SDK)
    E.exact(installed, E.LINKS | E.SDK)
    for info in installed.values():
        E.meta(info, C.MAX_FILE)
    for abi, triple in TRIPLES.items():
        name = "lib/" + abi + "/libc++_shared.so"
        row = sdk["prebuilts"][name]
        E.exact(row, {"path", "binary", "install"})
        E.need(row["path"] == "toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/" + triple +
               "/libc++_shared.so", "SDK_ROLE")
        E.meta(row["binary"], C.MAX_FILE)
        E.exact(row["install"], {"unchanged"})
        E.need(row["install"]["unchanged"] is True and row["binary"] == installed[name], "SDK_PACKAGE_BYTES")
    for pin in (runtime_pin, candidate, sources, dynamic):
        E.meta(pin, C.MAX_FILE)
    return {"schema": "android-ordinary-same-build-materials-v1", "runtimeZip": runtime_pin,
            "candidateManifest": candidate, "sourceObservation": sources, "nativeDynamicObservation": dynamic,
            "generated": generated, "sdk": sdk, "installed": installed,
            "generatedAndSdkOriginObserved": True, "selectedLinkReplay": "NOT_OBSERVED",
            "sdkNoticePath": "build/ndk-NOTICE", **E.NEGATIVE}


def copy_sdk_subset(ndk, private):
    """Hold and copy only six fixed original SDK files; never touch installed NDK."""
    subset = private / "ndk"
    subset.mkdir(mode=0o700)
    rows = {name: 64 * E.MIB for name in METADATA}
    for triple in TRIPLES.values():
        rows["toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/" + triple +
             "/libc++_shared.so"] = C.MAX_FILE
    observed = {}
    for relative, cap in rows.items():
        before = C.digest(ndk / relative, cap)
        dest = subset / relative
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with E.held(ndk, relative, before, cap) as src, dest.open("xb") as out:
            shutil.copyfileobj(src, out)
        E.need(C.digest(dest, cap) == before and C.digest(ndk / relative, cap) == before, "SDK_ORIGIN_CHANGED")
        observed[relative] = before
    return observed


def observe(root, ndk, runner_temp, env):
    # The current ordinary versioned GPL candidate only, never a trusted/private admission.
    if not (env.get("RILLFRAME_ANDROID_PROFILE", "gpl") == "gpl" and
            env.get("RILLFRAME_ANDROID_TRUSTED_EVIDENCE", "off") == "off" and
            env.get("RILLFRAME_ANDROID_LINK_EVIDENCE", "off") == "off" and
            env.get("RILLFRAME_ANDROID_EVIDENCE_PUBLISH", "false") == "false"):
        raise ValueError("ORDINARY_CANDIDATE_ONLY")
    # The existing collectors are imported only on the actual ordinary producer route.
    import android_link_trusted_capture as A
    root, ndk, runner_temp = map(C.canonical, (root, ndk, runner_temp))
    E.need(root != runner_temp and root not in runner_temp.parents and runner_temp not in root.parents,
           "PRIVATE_SCRATCH_OUTSIDE_REPOSITORY")
    sys.path.insert(0, str(root / "android"))
    try:
        import candidate_manifest as M
        ident = M.identity(env)
    finally:
        sys.path.pop(0)
    out = root / "out"
    build = out / "build"
    work = root / "work"
    candidate_path = build / "fresh-candidate.json"
    candidate_pin = C.digest(candidate_path, 128 * 1024)
    with E.held(build, candidate_path.name, candidate_pin, 128 * 1024) as stream:
        candidate = E.strict_json(stream.read())
    E.need(all(type(candidate.get(k)) is type(v) and candidate.get(k) == v for k, v in ident.items())
           and candidate["schema"] == "rillframe-android-media-fresh-candidate-v1" and
           candidate["release_authorized"] is False, "CANDIDATE_IDENTITY")
    libs = A.F.M.S.verify_generated_jni_link(work / "mpv-android")
    installed = {name: C.digest(libs / name[4:]) for name in sorted(E.LINKS | E.SDK)}
    E.need(candidate["native_libraries_sha256"] == {k: v["sha256"] for k, v in installed.items()},
           "CANDIDATE_NATIVE_BYTES")
    runtime_path = out / "android-runtime.zip"
    runtime_pin = C.digest(runtime_path)
    E.need(runtime_pin == candidate["runtime_zip"], "CANDIDATE_RUNTIME_BYTES")
    A.check_zip(runtime_path, runtime_pin, installed)
    sources = C.digest(build / "source-evidence.json", 256 * 1024)
    dynamic = C.digest(build / "native-link-observation.json", 256 * 1024)
    notice = build / "ndk-NOTICE"
    receipt = build / "ordinary-materials.json"
    E.need(not os.path.lexists(notice) and not os.path.lexists(receipt), "FRESH_PUBLIC_OUTPUT")
    with tempfile.TemporaryDirectory(prefix="rf-android-ordinary-materials-", dir=runner_temp) as tmp:
        private = Path(tmp)
        (private / "generated").mkdir(mode=0o700)
        generated = A.collect_generated(work, private)
        origin = copy_sdk_subset(ndk, private)
        sdk = A.collect_sdk(private, {}, libs)
        E.need(all(sdk["metadata"][k] == origin[k] for k in METADATA) and all(
            row["binary"] == origin[row["path"]] for row in sdk["prebuilts"].values()), "SDK_ORIGIN_BOUND")
        E.need(sdk["metadata"]["source.properties"] == candidate["ndk_properties"], "SDK_NDK_IDENTITY")
        public = project(generated, sdk, installed, runtime_pin, candidate_pin, sources, dynamic)
        raw = E.canonical(public) + b"\n"
        E.need(len(raw) <= 128 * 1024, "PUBLIC_RECEIPT_BOUND")
        # Only the public vendor NOTICE bytes leave scratch; raw compile commands and
        # SDK package.xml remain transient. No private linker/process output is collected.
        with E.held(private / "generated", "NOTICE", sdk["metadata"]["NOTICE"], 64 * E.MIB) as src, notice.open("xb") as dest:
            shutil.copyfileobj(src, dest)
        E.need(C.digest(notice, 64 * E.MIB) == sdk["metadata"]["NOTICE"], "SDK_NOTICE_BYTES")
        E.need(C.digest(candidate_path, 128 * 1024) == candidate_pin and
               C.digest(build / "source-evidence.json", 256 * 1024) == sources and
               C.digest(build / "native-link-observation.json", 256 * 1024) == dynamic and
               all(C.digest(libs / k[4:]) == v for k, v in installed.items()) and
               C.digest(runtime_path) == runtime_pin and all(C.digest(ndk / k, 64 * E.MIB if k in METADATA else C.MAX_FILE) == v
               for k, v in origin.items()), "CANDIDATE_CHANGED")
        A.check_zip(runtime_path, runtime_pin, installed)
        with receipt.open("xb") as f:
            f.write(raw)
    return public


def main():
    try:
        E.need(len(sys.argv) == 3, "ORDINARY_ARGUMENTS")
        observe(Path(sys.argv[1]), Path(sys.argv[2]), Path(os.environ["RUNNER_TEMP"]), os.environ)
    except Exception:
        # Never output raw paths, argv/logs or arbitrary exception text.
        raise SystemExit("ANDROID_ORDINARY_MATERIALS_REFUSED") from None


if __name__ == "__main__":
    main()
