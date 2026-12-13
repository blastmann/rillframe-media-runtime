# Rillframe media runtime

Build native playback libraries independently of the Rillframe client. The repository's own scripts and documentation use the [MIT license](LICENSE). Third-party sources, binaries and toolchains retain their own licenses.

## Android and Android TV

Run **Android media runtime** manually in Actions, or use a fresh checkout on Ubuntu 24.04 x86_64 with the packages and Meson version in [android.yml](.github/workflows/android.yml). Set `ANDROID_HOME` to an absolute Android SDK path with NDK 30.0.16248370 installed. Run `bash android/build.sh` from the repository root.

The [source lock](android/sources.lock) pins Git commits and archive hashes. The build compiles mpv, FFmpeg, their dependencies and the mpv-android JNI bridge for arm64-v8a, armeabi-v7a and x86_64. It uses the NDK's shared C++ runtime. No APK, signing key or client checkout is needed.

The [JNI patch](android/end-file-reason.patch) forwards the libmpv end reason through the existing integer property callback as `rillframe/end-file-reason` immediately before the regular end event. This lets the Android host distinguish a decoder error from a natural end even without a known duration. The artifact includes the patch and the modified mpv-android source snapshot.

Run `sha256sum -c SHA256SUMS` from the downloaded artifact root. The artifact includes `android-runtime.zip` with 30 shared libraries under `lib/<abi>/`, per-library hashes, source snapshots, available top-level license files and build records. The packaging check verifies ELF architecture, load segment alignment and 17 JNI exports. Device testing is separate.

The Android recipe enables FFmpeg GPL and version3 options. Review all upstream licenses, source obligations and toolchain redistribution terms before shipping. The workflow produces evaluation artifacts only.

## Windows x64

Build the Windows x64 libmpv DLL and its statically linked FFmpeg in the pinned LGPL variant of the FFmpeg-Builds container. No client code, credentials or Jellyfin server are required.

Run **Windows media runtime** manually in Actions. The workflow checks out exact source revisions, applies the build-only changes in `build.sh`, runs upstream tests and records the dependency versions, link inputs, license texts and source snapshots. Download the artifact from the run and verify it with `sha256sum -c SHA256SUMS` in its root.

For a local build on Linux, run the same image listed in the workflow with a clean checkout mounted at /src, working directory /src and command `bash build.sh`. Build output goes into out/. Use a new checkout for each build.

Build artifacts are for evaluation. Before redistribution review the entire linked dependency set including prebuilt libraries in the container, corresponding sources and relinking requirements. This workflow does not publish a release or sign binaries.
