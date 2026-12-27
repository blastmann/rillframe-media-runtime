# Rillframe media runtime

Build native playback libraries (`libmpv`, `FFmpeg`, and the Android JNI
bridge) independently of the Rillframe client. No client checkout, signing key,
credentials, or Jellyfin server are required.

This repository's own scripts and documentation use the [MIT license](LICENSE).
Third-party sources, binaries, and toolchains retain their own licenses.

## Platform availability

| Platform | Local & CI build | Release promotion | Release tag & archive |
| --- | --- | --- | --- |
| **Android / Android TV** (`arm64-v8a`, `armeabi-v7a`, `x86_64`) | Supported ([android.yml](.github/workflows/android.yml), [build-runtime-candidate.yml](.github/workflows/build-runtime-candidate.yml), `bash android/build.sh`) | Evaluation pre-release via [promote-runtime.yml](.github/workflows/promote-runtime.yml) on `main` | `android-vMAJOR.MINOR.PATCH` / `rillframe-media-android-MAJOR.MINOR.PATCH.zip` |
| **Windows x64** (`libmpv-2.dll` + static FFmpeg) | Evaluation / proof candidates only ([windows.yml](.github/workflows/windows.yml), [build-runtime-candidate.yml](.github/workflows/build-runtime-candidate.yml), `bash build.sh`) | **Blocked** pending corresponding source, notice, link closure, and relink review | `windows-vMAJOR.MINOR.PATCH` / `rillframe-media-windows-x64-MAJOR.MINOR.PATCH.zip` |

- **Android / Android TV** pins Git commits and archive hashes in
  [android/sources.lock](android/sources.lock), uses the NDK shared C++
  runtime, and applies [android/end-file-reason.patch](android/end-file-reason.patch)
  (forwarding `rillframe/end-file-reason` before the regular end event).
  Packaging verifies ELF architecture, load segment alignment, and 17 JNI
  exports across 30 shared libraries in `android-runtime.zip`.
- **Windows x64** builds in the pinned `win64-lgpl` FFmpeg-Builds container.
  Fresh versioned dispatches upload
  `rillframe-media-windows-x64-candidate-<version>-<revision>` (including
  `build/fresh-candidate.json`) plus a separate link-evidence artifact; a blank
  `candidate_version` retains proof-only naming. Current source snapshots are
  partial and do not establish full corresponding source, link closure, relink,
  or release authorization.

## Quick start

For complete CI and local build prerequisites, parameters, outputs, and
troubleshooting, see [BUILDING.md](BUILDING.md).

- **Unified candidate CI (recommended for evaluation):** Manually dispatch
  **Build versioned media runtime candidate**
  ([.github/workflows/build-runtime-candidate.yml](.github/workflows/build-runtime-candidate.yml))
  on `main` with a new `MAJOR.MINOR.PATCH` version. Producer runs retain
  artifacts for 14 days and cannot publish releases directly.
- **Local Android build (Ubuntu 24.04 x86_64):** See
  [BUILDING.md#android-and-android-tv](BUILDING.md#android-and-android-tv) for
  prerequisites (`android.yml` packages, Meson, and `ANDROID_HOME` with NDK
  `30.0.16248370`), then run from a fresh checkout:
  ```sh
  bash android/build.sh
  ```
- **Local Windows x64 build (Linux container):** See
  [BUILDING.md#windows-x64](BUILDING.md#windows-x64) for container setup using
  the pinned image from [windows.yml](.github/workflows/windows.yml), mount a
  clean checkout at `/src` (`workdir /src`), and run:
  ```sh
  bash build.sh
  ```
  Output is written to `out/`. Use a fresh checkout for each build.
- **Verify downloaded artifacts:** Run `sha256sum -c SHA256SUMS` at the
  artifact root. For versioned release archives, verify the outer `SHA256SUMS`
  before extracting and run `sha256sum -c SHA256SUMS` again inside the
  extracted directory.

## Versioned evaluation releases & boundaries

1. Dispatch **Android media runtime** on `main` (fresh first-attempt run; keep
   the deprecated `publish_release` unchecked).
2. Invoke **Promote versioned media runtime**
   ([.github/workflows/promote-runtime.yml](.github/workflows/promote-runtime.yml))
   on `main` with the platform, run ID, and an unused `MAJOR.MINOR.PATCH`. Keep
   **publish** unchecked first to validate without writing a tag or release.
3. After reviewing binary, source, and license evidence, redispatch the same
   validated inputs with **publish** checked. The separate publish job
   re-verifies the original artifact and embedded checksums, creates and checks
   a tag pointing to the verified build commit, creates a draft release,
   verifies asset names and hashes on GitHub, and publishes the draft. It never
   rebuilds, overwrites existing tags, edits existing drafts, or moves tags;
   inspect any failed draft manually.

Important constraints:

- Consumers must pin an exact version, asset name, and expected SHA-256 rather
  than using `latest`.
- Existing `android-v0.1.0` and `windows-v0.1.0` tagged releases are unchanged.
  The original one-time archive workflow
  ([archive-existing.yml](.github/workflows/archive-existing.yml)) is
  historical. Film evaluation and attestation workflows are separate and are
  not accepted by the release workflow.
- **Evaluation only — not redistribution approval:** Artifacts and releases are
  evaluation pre-releases. Device/runtime testing is separate. The default
  Android recipe enables FFmpeg `GPL` and `version3`; the Windows container
  includes prebuilt libraries and partial source snapshots. Review all upstream
  licenses, corresponding source obligations, notices, toolchain redistribution
  terms, and relinking requirements before public distribution.

## Documentation & archived experiments

| Document | Purpose |
| --- | --- |
| [BUILDING.md](BUILDING.md) | Consolidated Android/TV and Windows x64 CI & local build guide, parameters, outputs, verification, and caveats |
| [docs/README.md](docs/README.md) | Full documentation index, including `windows/` staged-build notes |
| [FULL-MEDIA-CANDIDATE.md](FULL-MEDIA-CANDIDATE.md) | Unified candidate CI pipeline, caching rules, and end-to-end evidence |
| [UNIFIED-MEDIA-RELEASE-HANDOFF.md](UNIFIED-MEDIA-RELEASE-HANDOFF.md) | Read-only `review_unified_candidate` inspection and post-acceptance handoff |
| [ANDROID-SOURCE-EVIDENCE.md](ANDROID-SOURCE-EVIDENCE.md) | Android source inventory, notice candidates, configured graph, and `NEEDED` observations |
| [docs/experiments/windows-proof-and-link-evidence.md](docs/experiments/windows-proof-and-link-evidence.md) | Archived Windows container digest replacement, Vulkan patch, link-map/strip evidence, archive-member supplement, and reproducibility diagnostics |
| [docs/experiments/windows-offline-staging-and-archive-tools.md](docs/experiments/windows-offline-staging-and-archive-tools.md) | Archived `staged_source_manifest.py`, `archive_compare.py`, and forward same-run source-stage / consumer gate experiments |
| [docs/experiments/android-lgpl-candidate.md](docs/experiments/android-lgpl-candidate.md) | Archived experimental Android `android_profile=lgpl` candidate lane and read-only inspector usage |
