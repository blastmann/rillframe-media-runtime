# Building the Rillframe media runtime

[Project overview](README.md) · [Android and Android TV](#android-and-android-tv) · [Windows x64](#windows-x64) · [Verification](#verify-the-output) · [Candidates and releases](#candidates-and-releases)

For a test build, use the platform workflow below or run its script locally.
Both routes produce native playback libraries for evaluation. Neither needs
a client checkout, signing key or media server.

## Ordinary GitHub Actions builds

In the upstream repository, open **Actions**, select the platform workflow and
choose **Run workflow** on `main`. For the historical Android evaluation lane,
leave `candidate_version` empty and `publish_release` unchecked. The latter is
deprecated and rejected when enabled. Use the default `gpl` profile and leave
Android's deprecated `release_version` empty too. Windows uses its independent
whole-runtime producer with an explicit candidate version and reviewed scope.

| Target | Manual workflow | Runtime artifact (`<sha>` is the full commit ID) |
| --- | --- | --- |
| Android phones and TV | [Android media runtime](.github/workflows/android.yml) | `rillframe-media-android-<sha>` |
| Windows x64 | [Windows whole fresh prefix and runtime candidate](.github/workflows/windows-whole-fresh-prefix.yml) | `windows-reviewed-consumer-candidate-<version>-<sha>` (only after all same-run gates pass) |

Keep the exact original run and artifact identity. Android's ordinary artifact
root corresponds to local `out/`; [verify it](#verify-the-output). Windows
whole-runtime candidate artifacts contain only reviewed ordinary runtime/source
ZIPs and package-set metadata, not the old raw link evidence. The workflows
check their upstream identity, so use the local path for a fork.

## Local prerequisites

Run Bash from the root of a fresh Git clone on Linux x86_64. Both scripts
fetch upstream sources over the network and take no positional arguments.
Use a separate clone for each build, including retries. Both scripts create
`work/` and `out/` with plain `mkdir` and will fail if either exists.
Keep previous outputs for comparison. Check the checkout before installing
dependencies or building.

```bash
git rev-parse HEAD
git status --short
ls -d work out review-evidence 2>/dev/null || true
```

Expect just the commit ID. Leave `RILLFRAME_CANDIDATE_VERSION` unset for
local builds. Candidate receipts depend on hosted run metadata.

## Android and Android TV

Use Ubuntu 24.04 x86_64 with a JDK, Android SDK command-line tools and an
absolute, exported `ANDROID_HOME` pointing to the SDK. Check the SDK path
and installed NDK first.

```bash
test -x "${ANDROID_HOME:?}/cmdline-tools/latest/bin/sdkmanager"
test -x "$ANDROID_HOME/ndk/30.0.16248370/ndk-build"
```

On a disposable build host, install missing tools and the workflow's pinned
Meson wheel. This changes system packages, creates a temporary virtual
environment and installs the side-by-side NDK if missing. Review any SDK
license prompts. Run the build in the same shell.

```bash
set -eu
sudo apt-get update
sudo apt-get install -y build-essential git curl ca-certificates python3-venv \
  cmake automake autoconf pkgconf libtool ninja-build gperf nasm unzip xz-utils bzip2
tools=$(mktemp -d)
python3 -m venv "$tools/meson"
echo 'meson==1.12.1 --hash=sha256:930bc7542cbd9f57009e182fd014eba48cf1a0180a7b9006d2d32d8f168d8b02' |
  "$tools/meson/bin/pip" install --require-hashes --only-binary=:all: -r /dev/stdin
export PATH="$tools/meson/bin:$PATH"
if [[ ! -x "$ANDROID_HOME/ndk/30.0.16248370/ndk-build" ]]; then
  "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --sdk_root="$ANDROID_HOME" "ndk;30.0.16248370"
fi
unset RILLFRAME_CANDIDATE_VERSION RILLFRAME_ANDROID_PROFILE
bash android/build.sh
```

[android/build.sh](android/build.sh) uses [locked commits and archive hashes](android/sources.lock)
to build mpv, FFmpeg, their dependencies and the mpv-android JNI bridge.
The default `gpl` profile enables FFmpeg GPL and version3 options. The
[JNI patch](android/end-file-reason.patch) reports `rillframe/end-file-reason`
through the integer property callback just before the end event, so hosts
can distinguish a decoder error from a natural end even without a duration.

Use `out/android-runtime.zip` for both phone and TV. It contains ten shared
libraries per ABI under `lib/<abi>/`, including the NDK shared C++ runtime,
for `arm64-v8a`, `armeabi-v7a` and `x86_64`. [Packaging](android/package.py)
checks ELF architecture, LOAD alignment and 19 required JNI exports. APK assembly,
signing and playback tests on devices remain separate.

## Windows x64

Use a Linux Docker host and the exact Win64 LGPL FFmpeg-Builds image in
[archived Windows recipe](docs/experiments/workflows/windows.yml). The root [build.sh](build.sh)
cross-compiles with the image's MinGW toolchain and prebuilt dependency
prefix. Its first guard requires `VARIANT` starting with `lgpl` and
`FFBUILD_TOOLCHAIN=x86_64-w64-mingw32`. A native Windows shell lacks this
environment.

The example reads the pinned digest from the checkout. Check the printed
reference before running the second block. Use a standalone clone with
its own `.git` directory so Git metadata is accessible inside the mount.

```bash
image=$(awk '$1 == "image:" {print $2}' docs/experiments/workflows/windows.yml)
printf '%s\n' "$image"
docker image inspect "$image" --format '{{.Id}}'
```

If the image is absent, Docker will try to download it on launch. If the
digest is unavailable, stop and check the workflow revision. Substituting a
floating tag changes the toolchain. The container writes into the mounted
clone and files may be owned by root. Only the container is disposable.

```bash
[[ "$image" =~ ^ghcr.io/ffmpeg-builds/ffmpeg-builds/win64-lgpl@sha256:[0-9a-f]{64}$ ]] &&
  docker run --rm -e WINEPREFIX=/tmp/wine \
    --mount "type=bind,src=$PWD,dst=/src" -w /src "$image" bash build.sh
```

The script applies a [Vulkan compatibility patch](windows/ffmpeg-vulkan-portability-subset.patch),
checks FFmpeg's GPL and nonfree flags are off and Vulkan is on, and packages
`out/runtime/libmpv-2.dll` with statically linked FFmpeg. It runs mpv under
Wine and runs Meson tests, then rechecks the linked and packaged DLLs against
the captured evidence. Keep `review-evidence/` alongside `out/`. The file
`out/build/link-evidence-identity.json` points to the separate intake.
Local runs lack the hosted run identity. On a failed build, a DLL alone
does not establish success. Check `work/producer-verbose.log` if present.

## Verify the output

Both scripts record the recipe revision in `out/build/recipe.txt` and include
build records, source snapshots and available licenses in `build/`, `sources/`
and `licenses/` under the artifact root. Compare the revision with the intended
commit. Run the following from the local checkout, or omit `cd out` when
already at the extracted Actions artifact root.

```bash
cd out
cat build/recipe.txt
sha256sum -c SHA256SUMS
```

Require every entry to pass. For Android, also check the 30 libraries from
that same artifact root in a new temporary directory.

```bash
check_dir=$(mktemp -d) &&
  unzip -q android-runtime.zip -d "$check_dir" &&
  (cd "$check_dir" && sha256sum -c -) < libraries.sha256
```

If paths are missing, check the extraction level. If hashes differ, stop
and retrieve the original artifact again. Embedded checksums alone cannot
authenticate the download.

## Candidates and releases

Use a new numeric `MAJOR.MINOR.PATCH` with one to six digits per component
and no leading zeros except `0`. Use a fresh dispatch on `main` each time.

- **Android candidate.** Set `candidate_version` and select `android_profile=gpl`
  (default) or experimental `lgpl` in the Android workflow. Versioned runs require
  attempt 1 and main; experimental LGPL uses
  `rillframe-media-android-candidate-lgpl-<version>-<sha>`. The producer caches
  verified source archives only and cannot publish.
- **Windows candidate.** Use the whole fresh prefix workflow with exact scope
  review and all same-run source, notice and relink gates. The ordinary build
  job remains read-only. Only the explicit reviewed release mode may publish
  through its dependent release job; the default remains nonpublishing.
- **Historical unified candidate.** The previous dispatcher is archived as
  [exact recipe evidence](docs/experiments/workflows/build-runtime-candidate.yml),
  not runnable in Actions. See [historical candidate CI](FULL-MEDIA-CANDIDATE.md)
  and [experimental notes](docs/README.md).
- **Review only.** In [Promote versioned media runtime](.github/workflows/promote-runtime.yml),
  `review_unified_candidate=true` inspects one unified platform using the
  version, run ID, exact head, original artifact ID and ZIP SHA-256, plus
  the separate link artifact ID and digest for Windows. Keep `publish` off.
  This path cannot publish or update a lock. For the current standalone Android versioned candidate, instead select
  `review_android_candidate=true` (uncheck unified review and publish) and
  explicitly select `review_android_profile=gpl` (default) or `lgpl` for the
  separate experimental artifact. Supply the same exact original version,
  main run/head, artifact ID and ZIP SHA-256. This verifies the current
  workflow/job and retained source/notice/ABI observations; it does not certify
  complete corresponding source, notice completeness, actual static link
  closure, relink, distribution rights or release authority. Keep the original
  versioned artifact; it cannot enter the ordinary blank-version promotion
  route. Any future promotion of those exact bytes requires an independently
  reviewed, artifact-bound source/notice/link/relink and rights decision plus
  explicit publication authorization; no such admission is implemented.
  LGPL review additionally requires the exact current three-file JNI patch,
  profile script transforms and all three generated configure receipts. It
  does not authorize distribution or change the default GPL profile.

### Android evaluation release

1. Start from a successful first-attempt **Android media runtime** dispatch
   on `main` with **blank** `candidate_version`. The [promoter](release-tools/release-runtime.py)
   looks for the ordinary artifact by exact name.
2. Validate on `main` with `platform=android`, the original `run_id` and an
   unused `version`. Leave both review and publish unchecked.
3. Only after authorization and source, binary and license review, repeat
   those inputs with `publish` enabled. This creates `android-v<version>`
   at the verified commit and verifies draft assets before publishing.
   It preserves the original ZIP bytes. Existing tags and drafts are never
   overwritten. Inspect partial failures manually before another attempt.

Pin `rillframe-media-android-<version>.zip` and its expected digest. Verify
the sibling `SHA256SUMS` before extraction, then the embedded manifest as
above. Historical `windows-v0.1.0` and `android-v0.1.0` archives remain
unchanged. Review third-party licenses, source obligations and toolchain
terms before redistributing either runtime.

### Windows reviewed release

1. Use [the whole-runtime workflow](.github/workflows/windows-whole-fresh-prefix.yml)
   on `main` with a new candidate version and all five required flags enabled:
   `enable_whole_fresh_prefix`, `enable_direct_offline_local_review`,
   `enable_stage_ownership_observation`, `stage_consumer_package`, and
   `upload_reviewed_candidate_package`. Supply the SHA-256 of the independently
   reviewed checked-in scope for that exact producer tree and version. Do not
   reuse the historical 0.6.0 scope on a changed tree; the preflight refuses it.
2. Require successful actual same-run build, runtime, clean SDK relink,
   source/notice and ordinary package verification. Keep the original run ID,
   head, artifact ID, outer ZIP SHA-256, package-set SHA-256 and historical
   reviewed scope SHA-256. No metadata-only artifact is a release candidate.
3. For a pre-reviewed release with publication authorized before dispatch,
   also set `publish_release=true` on the same whole-runtime first-attempt main
   run. The ordinary build job has no write permission. Its dependent release
   job independently checks the exact successful build, original artifact and
   historical reviewed scope, re-verifies every package asset, and publishes
   the same bytes only on success. No second dispatch, build or repacking.
   An existing tag, failed or incomplete gate, changed head, missing ticket
   output, or artifact drift refuses; the immutable draft is never overwritten.
   For separate post-build review, leave `publish_release=false` (default) and
   use [the promoter](.github/workflows/promote-runtime.yml) on `main` with
   `platform=windows`, the exact version and all six ticket fields above,
   `review_unified_candidate=false`, `publish=false`. After that validation and
   authorization dispatch the identical ticket once with `publish=true`.
   The tag always points at the actual producer head.
4. Verify the published non-draft release, exact tag, uploaded asset names,
   digests and sizes, and the `SHA256SUMS` manifest before updating the
   Rillframe dependency lock. The assets are the runtime ZIP, matching
   numbered source ZIP(s), `package-set.json`, and `SHA256SUMS`. Keep historical
   release/run evidence unchanged.

The first accepted normal [Windows 0.6.0 release](https://github.com/blastmann/rillframe-media-runtime/releases/tag/windows-v0.6.0)
was built in [run 52250309043](https://github.com/blastmann/rillframe-media-runtime/actions/runs/52250309043),
validated without publication in [run 52269633841](https://github.com/blastmann/rillframe-media-runtime/actions/runs/52269633841),
and published unchanged in [run 52269966641](https://github.com/blastmann/rillframe-media-runtime/actions/runs/52269966641).
This representative rebuild/relink SDK and dependency release is not a
claim of complete companion-only source rebuild, app/device acceptance,
commercial/Store rights or code signing.

### Optional Android track snapshot API v1
The pinned JNI patch retains the old event and scalar API; new consumers opt in to the typed asynchronous track list. See ANDROID-TRACK-SNAPSHOT-V1.md. The ordinary producer still builds the full locked media graph; no prebuilt prefix reuse or device acceptance is asserted.

The additive Android track snapshot protocol and its host-only prebuild fixture are documented in [ANDROID-TRACK-SNAPSHOT-V1.md](ANDROID-TRACK-SNAPSHOT-V1.md). A normal Android build runs the exact extracted encoder fixture before cross-compiling; this is not JNI/device acceptance.
