# Experimental Android LGPL Candidate

> **Archive note:** Experimental Android LGPL candidate lane archived from the
> root [README.md](../../README.md). For standard Android/TV builds and
> promotion, see [BUILDING.md](../../BUILDING.md) and
> [README.md](../../README.md).

## Dispatching the experimental candidate

Use the existing **Android media runtime** workflow on main, with a unique
`candidate_version`, `android_profile=lgpl`, and `publish_release=false`.
The historical unified dispatcher below is archived; do not dispatch it.

- The default `gpl` profile preserves existing output.
- The `lgpl` experiment produces a separate artifact
  (`rillframe-media-android-candidate-lgpl-<version>-<sha>`) and manifest
  schema. Current read-only review is explicitly available; ordinary publish
  and consumer lock flows still refuse versioned candidates.
- The existing exact `mpv-android` checkout is retained with the original
  source archive, then two exact hash-pinned upstream build-script changes are
  applied: FFmpeg disables GPL and nonfree while keeping `version3` (required
  by the pinned mbedTLS integration), and MPV uses `-Dgpl=false`.
- All 16 source groups, three ABIs (`arm64-v8a`, `armeabi-v7a`, `x86_64`),
  MediaCodec/JNI, GL/EGL/MPV, and 30-library digest gates remain.
- The new profile also records the compiled configuration headers and applied
  patch.

## Read-only inspection and limitations

Use the existing promoter on main with `review_android_candidate=true`,
`review_android_profile=lgpl`, `review_unified_candidate=false`, and
`publish=false` with the exact run ID, head, unique candidate version,
artifact ID, and SHA-256. The current route checks the actual standalone run,
source/notice/native evidence and raw ELF/JNI gates; it never selects the
archived workflow or ordinary publication route. The inspector checks all three profile configurations and the exact
retained source-script transforms, including the patch, and emits a distinct
validation-only receipt.

These checks demonstrate configured capabilities, **not** successful playback,
full corresponding source, license clearance, or relinkability. The ordinary
promoter and lock update do not accept this receipt; no distribution or relink
rights have been established. Test real Android/TV hardware decoding, HDR/tone
mapping, subtitle, and streaming behavior before release or adoption decisions.

## Current source and feature boundaries

The producer now verifies the exact additive three-file JNI patch (event.cpp,
globals.h and main.cpp) before overlaying the two upstream profile scripts, and
checks that patch remains reversibly applied at final verification. The source
receipt still describes original upstream bytes and the separate declared and
applied diffs. Current profile review requires the reviewed helper bytes at the
candidate's official source, and all three mpv configs require HAVE_GPL=0 and
HAVE_DVBIN=0, without changing the historical archived receipt shape.

The current GPL 0.2.0 candidate observed GPLv3 FFmpeg with GPL-dependent filters
and mpv DVB input. The experimental LGPL profile is designed to preserve the
configured H.264, HEVC, AV1, VP9 MediaCodec and software decoders, AAC, dav1d,
Android JNI, EGL/GL, libass and libplacebo. It disables GPL-only code, e.g.
DVB input and GPL FFmpeg filters. Actual codec/device, HDR and subtitle behavior
must be tested; these configuration gates do not prove feature parity.

A standalone public runtime release and bundled distribution of a private
consumer are different licensing decisions. See [FFmpeg legal guidance](https://ffmpeg.org/legal.html)
and [Android NDK terms](https://developer.android.com/ndk/downloads).
Neither the GPL candidate review nor an experimental LGPL configuration
establishes consumer distribution clearance, complete corresponding source,
notice completeness, executed link closure, or clean relink evidence.
