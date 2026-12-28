# Rillframe media runtime

Build native playback libraries (`libmpv`, `FFmpeg`, and the Android JNI
bridge) independently of the Rillframe client. No client checkout, signing key,
credentials, or Jellyfin server are required.

Repository scripts and documentation use the [MIT license](LICENSE).
Third-party sources, binaries, and toolchains retain their own licenses.

## Platform availability

| Platform | Current status | Build guide |
| --- | --- | --- |
| **Android / Android TV** (`arm64-v8a`, `armeabi-v7a`, `x86_64`) | Independent CI, local Ubuntu 24.04 build, and standalone evaluation release supported (default FFmpeg GPL + `version3`) | [BUILDING.md#android-and-android-tv](BUILDING.md#android-and-android-tv) |
| **Windows x64** (`libmpv-2.dll` + static FFmpeg) | Independent full-graph CI and reviewed ordinary package release supported ([Windows 0.6.0](https://github.com/blastmann/rillframe-media-runtime/releases/tag/windows-v0.6.0)); source, notice, link closure and relink review remain mandatory for each new candidate | [BUILDING.md#windows-x64](BUILDING.md#windows-x64) |

## Quick start

See [BUILDING.md](BUILDING.md) for complete CI workflows, local prerequisites,
inputs, outputs, and troubleshooting.

- **Local Android build (Ubuntu 24.04 x86_64):** Install the dependencies and
  NDK `30.0.16248370` listed in
  [BUILDING.md#android-and-android-tv](BUILDING.md#android-and-android-tv),
  then run from a fresh checkout:
  ```sh
  bash android/build.sh
  ```
- **Local Windows x64 build (Linux container):** Mount a clean checkout at
  `/src` in the pinned `win64-lgpl` container from
  [BUILDING.md#windows-x64](BUILDING.md#windows-x64) and run:
  ```sh
  bash build.sh
  ```
- **Verify artifacts:** Run `sha256sum -c SHA256SUMS` at the downloaded
  artifact root (for versioned release archives, verify the outer `SHA256SUMS`
  before extracting and the inner `SHA256SUMS` after). Consumers must pin an
  exact version, asset name, and SHA-256 rather than `latest`.

## Evaluation releases & licensing

For Android, only an ordinary artifact from a fresh, first-attempt manual dispatch of
standalone [android.yml](.github/workflows/android.yml) on `main` with
`candidate_version` left blank and `publish_release` unchecked can be promoted
via [promote-runtime.yml](.github/workflows/promote-runtime.yml). Historical
unified candidates are inspection-only. The independent Windows whole-runtime
producer requires reviewed source, notice and relink evidence before ordinary
candidate intake and exact-ticket promotion. See
[BUILDING.md#android-evaluation-release](BUILDING.md#android-evaluation-release)
and [Windows reviewed release](BUILDING.md#windows-reviewed-release)
for the validation and promotion steps.

The active workflows are Android, Windows whole-runtime, and promotion.
Legacy proof workflows and their exact recipe bytes are preserved outside the
Actions workflow directory (see [archived workflows](docs/experiments/workflows)).
Runtime candidate artifacts are separate from published versioned releases;
published versioned releases
are dependency packages, not commercial/Store rights approval. Device/runtime
testing is separate; review all upstream licenses, corresponding sources,
notices, toolchain terms, and relinking obligations before public distribution.

## Documentation

- [BUILDING.md](BUILDING.md) — Consolidated Android/TV and Windows x64 CI &
  local build guide, verification, and release boundaries.
- [docs/README.md](docs/README.md) — Documentation index, archived experiments,
  historical proof records, and `windows/` staged-build notes.
- [FULL-MEDIA-CANDIDATE.md](FULL-MEDIA-CANDIDATE.md) — Unified candidate CI
  pipeline, caching rules, and end-to-end evidence.
- [UNIFIED-MEDIA-RELEASE-HANDOFF.md](UNIFIED-MEDIA-RELEASE-HANDOFF.md) —
  Read-only `review_unified_candidate` inspection and release handoff.
- [ANDROID-SOURCE-EVIDENCE.md](ANDROID-SOURCE-EVIDENCE.md) — Android source
  inventory, notice candidates, configured graph, and `NEEDED` observations.
