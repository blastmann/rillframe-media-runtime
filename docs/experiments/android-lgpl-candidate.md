# Experimental Android LGPL Candidate

> **Archive note:** Experimental Android LGPL candidate lane archived from the
> root [README.md](../../README.md). For standard Android/TV builds and
> promotion, see [BUILDING.md](../../BUILDING.md) and
> [README.md](../../README.md).

## Dispatching the experimental candidate

For a new unique candidate version, dispatch the existing **Build versioned
media runtime candidate** workflow
([.github/workflows/build-runtime-candidate.yml](../../.github/workflows/build-runtime-candidate.yml))
with `platform=android` and `android_profile=lgpl`.

- The default `gpl` profile preserves existing output.
- The `lgpl` experiment produces a separate artifact
  (`rillframe-media-android-candidate-lgpl-<version>-<sha>`) and manifest
  schema, intentionally not accepted by the existing review, promoter, or
  consumer lock flow.
- The existing exact `mpv-android` checkout is retained with the original
  source archive, then two exact hash-pinned upstream build-script changes are
  applied: FFmpeg disables GPL and nonfree while keeping `version3` (required
  by the pinned mbedTLS integration), and MPV uses `-Dgpl=false`.
- All 16 source groups, three ABIs (`arm64-v8a`, `armeabi-v7a`, `x86_64`),
  MediaCodec/JNI, GL/EGL/MPV, and 30-library digest gates remain.
- The new profile also records the compiled configuration headers and applied
  patch.

## Read-only inspection and limitations

The experimental LGPL candidate may be explicitly reviewed using the existing
read-only inspector, adding `--android-profile lgpl` to its Android selection
with the exact run ID, head, unique candidate version, artifact ID, and
SHA-256. The inspector checks all three profile configurations and the exact
retained source-script transforms, including the patch, and emits a distinct
validation-only receipt.

These checks demonstrate configured capabilities, **not** successful playback,
full corresponding source, license clearance, or relinkability. The ordinary
promoter and lock update do not accept this receipt; no distribution or relink
rights have been established. Test real Android/TV hardware decoding, HDR/tone
mapping, subtitle, and streaming behavior before release or adoption decisions.
