# Rillframe media runtime

Build native playback libraries independently of the Rillframe client. The repository's own scripts and documentation use the [MIT license](LICENSE). Third-party sources, binaries and toolchains retain their own licenses.

## Versioned dependency releases

1. Dispatch **Windows media runtime** or **Android media runtime** on `main`. Use a fresh successful run, not a retry of another run. Wait until it produces the platform artifact.
2. Invoke **Promote versioned media runtime** from `main` with the platform, the run ID and a new `MAJOR.MINOR.PATCH`. Keep **publish** unchecked to validate without writing a tag or release.
3. After reviewing the binary/source/license evidence, redispatch the same validated inputs with **publish** checked. The intentionally separate job checks the original Actions artifact and its embedded checksums again. It first creates and checks a new tag pointing to the verified build commit. Only then does it create a new draft, verify asset names and hashes on GitHub, and publish that draft. It does not rebuild or update an existing release. If verification fails after creating a draft, leave it unpublished for manual inspection; this workflow does not edit existing drafts or move tags.

Stable tags and filenames:

| Platform | Tag | Binary archive |
| --- | --- | --- |
| Windows x64 | `windows-vMAJOR.MINOR.PATCH` | `rillframe-media-windows-x64-MAJOR.MINOR.PATCH.zip` |
| Android / TV | `android-vMAJOR.MINOR.PATCH` | `rillframe-media-android-MAJOR.MINOR.PATCH.zip` |

The sibling `SHA256SUMS` covers the downloadable release archive; its own embedded checksum manifests cover contents. Consumers should pin a version, exact asset and checksum rather than use `latest`. Existing 0.1.0 tagged releases are unchanged. The original one-time archive workflow is historical. Film evaluation and attestation workflows are separate and are not accepted by this release workflow. Review any redistribution obligations before using the asset in a public application release.

## Android and Android TV

Run **Android media runtime** manually in Actions, or use a fresh checkout on Ubuntu 24.04 x86_64 with the packages and Meson version in [android.yml](.github/workflows/android.yml). Set `ANDROID_HOME` to an absolute Android SDK path with NDK 30.0.16248370 installed. Run `bash android/build.sh` from the repository root.

The [source lock](android/sources.lock) pins Git commits and archive hashes. The build compiles mpv, FFmpeg, their dependencies and the mpv-android JNI bridge for arm64-v8a, armeabi-v7a and x86_64. It uses the NDK's shared C++ runtime. No APK, signing key or client checkout is needed.

The [JNI patch](android/end-file-reason.patch) forwards the libmpv end reason through the existing integer property callback as `rillframe/end-file-reason` immediately before the regular end event. This lets the Android host distinguish a decoder error from a natural end even without a known duration. The artifact includes the patch and the modified mpv-android source snapshot.

Run `sha256sum -c SHA256SUMS` from the downloaded artifact root. The artifact includes `android-runtime.zip` with 30 shared libraries under `lib/<abi>/`, per-library hashes, source snapshots, available top-level license files and build records. The packaging check verifies ELF architecture, load segment alignment and 17 JNI exports. Device testing is separate.

The Android recipe enables FFmpeg GPL and version3 options. Review all upstream licenses, source obligations and toolchain redistribution terms before shipping. The workflow produces evaluation artifacts and optional evaluation pre-releases only.

## Windows x64

Build the Windows x64 libmpv DLL and its statically linked FFmpeg in the pinned LGPL variant of the FFmpeg-Builds container. No client code, credentials or Jellyfin server are required.

Run **Windows media runtime** manually in Actions. The workflow checks out exact source revisions, applies the build-only changes in `build.sh`, runs upstream tests and records the dependency versions, link inputs, license texts and source snapshots. Download the artifact from the run and verify it with `sha256sum -c SHA256SUMS` in its root.

For a local build on Linux, run the same image listed in the workflow with a clean checkout mounted at /src, working directory /src and command `bash build.sh`. Build output goes into out/. Use a new checkout for each build.

Build artifacts are for evaluation. Before redistribution review the entire linked dependency set including prebuilt libraries in the container, corresponding sources and relinking requirements. The workflow can optionally publish an evaluation pre-release; it does not sign binaries.

## Versioned evaluation archives

Both workflows retain their existing 14-day Actions artifacts. To additionally
archive a successful build in GitHub Releases, manually dispatch the platform
workflow with `publish_release=true` and `release_version=0.1.0` (replace with
an unused numeric major.minor.patch version). The tags are independent:
`windows-v0.1.0` and `android-v0.1.0`.

The release contains `rillframe-media-windows-x64-0.1.0.zip` or
`rillframe-media-android-0.1.0.zip` and an outer `SHA256SUMS`. The ZIP contains
the complete original artifact, including its own SHA256SUMS, runtime,
source snapshots, licenses and build records. Verify the outer checksum before
extracting and run `sha256sum -c SHA256SUMS` again inside the extracted directory.
The Android archive retains the existing inner android-runtime.zip.

Releases are evaluation pre-releases, not production redistribution approval.
The publish job runs only after a successful build, verifies the artifact,
and rejects existing tags rather than overwriting assets. Use a new version
for a new build. If a publish attempt leaves a tag or incomplete release,
inspect it manually before retrying. Pin both the release version and the
expected archive SHA256 in consuming builds; do not use a latest-release URL.
