# Documentation Index

Navigation index for Rillframe media runtime documentation, release handoff
records, and archived experimental/proof notes.

## Core Guides

- [Repository overview](../README.md) — Project scope, platform availability,
  quick start, and release/licensing overview.
- [Building guide](../BUILDING.md) — Consolidated CI and local build paths,
  prerequisites, inputs, outputs, verification, and caveats for Android/TV and
  Windows x64.
- [License](../LICENSE) — MIT license for this repository's own scripts and
  documentation (third-party sources, binaries, and toolchains retain their own
  licenses).

## Unified Candidate & Release Handoff

- [Full media runtime candidate CI](../FULL-MEDIA-CANDIDATE.md) — Unified manual
  candidate workflow, end-to-end evidence, caching rules, and promotion
  boundaries.
- [Unified media candidate review and release handoff](../UNIFIED-MEDIA-RELEASE-HANDOFF.md) —
  Validation-only `review_unified_candidate` inspection mode and fixed
  post-acceptance release handoff steps.
- [Whole Android candidate source and link observation](../ANDROID-SOURCE-EVIDENCE.md) —
  Source inventory, notice candidate collection, configured build graph, and
  dynamic `NEEDED` observation for the full Android producer.

### Historical release & recipe references

- Existing `android-v0.1.0` and `windows-v0.1.0` tagged evaluation archives
  remain unchanged; the original one-time archival workflow
  ([archive-existing.yml](experiments/workflows/archive-existing.yml)) is
  historical.
- Android pins upstream Git commits and archive hashes in
  [android/sources.lock](../android/sources.lock) and applies
  [android/end-file-reason.patch](../android/end-file-reason.patch)
  (`rillframe/end-file-reason`).

## Archived Experiments & Proof Records

Historical proof notes, diagnostic records, and offline verification/staging
experiments moved out of the root `README.md`:

- [Windows proof candidates, link evidence, and reproducibility diagnostics](experiments/windows-proof-and-link-evidence.md) —
  GHCR container digest replacement, Vulkan header compatibility patch,
  separate linker-map/strip evidence, archive-member candidate supplement,
  cross-build reproducibility diagnostics, and producer intake boundaries.
- [Windows offline staging, archive comparison, and forward source staging](experiments/windows-offline-staging-and-archive-tools.md) —
  `staged_source_manifest.py`, `archive_compare.py`, and reusable same-run
  source-stage/consumer gate experiments.
- [Experimental Android LGPL candidate](experiments/android-lgpl-candidate.md) —
  Opt-in `android_profile=lgpl` candidate lane and its read-only inspector
  validation scope.

## Windows Staged-Build & Provenance Notes

Existing component-level and whole-graph engineering notes under `windows/`:

- **Whole-graph provenance & handoff**:
  [WHOLE-STAGE-PROVENANCE.md](../windows/WHOLE-STAGE-PROVENANCE.md),
  [WHOLE-STAGE-OBSERVER.md](../windows/WHOLE-STAGE-OBSERVER.md),
  [WHOLE-SOURCE-NOTICE-INDEX.md](../windows/WHOLE-SOURCE-NOTICE-INDEX.md),
  [WHOLE-CANDIDATE-LOCAL-HANDOFF.md](../windows/WHOLE-CANDIDATE-LOCAL-HANDOFF.md)
- **Direct media staging & retained handoff**:
  [DIRECT-MEDIA-V1.md](../windows/DIRECT-MEDIA-V1.md),
  [DIRECT-MEDIA-MATERIAL-REVIEW.md](../windows/DIRECT-MEDIA-MATERIAL-REVIEW.md),
  [DIRECT-MEDIA-OFFLINE-ADAPTER.md](../windows/DIRECT-MEDIA-OFFLINE-ADAPTER.md),
  [DIRECT-MEDIA-RETAINED-DRIVER.md](../windows/DIRECT-MEDIA-RETAINED-DRIVER.md),
  [DIRECT-MEDIA-RETAINED-HANDOFF.md](../windows/DIRECT-MEDIA-RETAINED-HANDOFF.md)
- **Fresh FFBuild component & prefix experiments**:
  [FRESH-FFBUILD-FOUNDATION.md](../windows/FRESH-FFBUILD-FOUNDATION.md),
  [FRESH-FFBUILD-ZLIB-COMPONENT.md](../windows/FRESH-FFBUILD-ZLIB-COMPONENT.md),
  [FRESH-FFBUILD-ICONV-PREFIX.md](../windows/FRESH-FFBUILD-ICONV-PREFIX.md),
  [FRESH_ICONV_COMPONENT_SEAM.md](../windows/FRESH_ICONV_COMPONENT_SEAM.md),
  [FRESH-FFBUILD-LIBPNG-GROUP.md](../windows/FRESH-FFBUILD-LIBPNG-GROUP.md),
  [FRESH-FFBUILD-XZ-GROUP.md](../windows/FRESH-FFBUILD-XZ-GROUP.md),
  [FRESH-FFBUILD-PREFIX-NEXT.md](../windows/FRESH-FFBUILD-PREFIX-NEXT.md),
  [fresh_ffbuild_leaf_c_plan.md](../windows/fresh_ffbuild_leaf_c_plan.md),
  [FRESH-FFBUILD-FRIBIDI-DIAGNOSTIC.md](../windows/FRESH-FFBUILD-FRIBIDI-DIAGNOSTIC.md),
  [FRESH-FFBUILD-GUEST-SCRATCH-MONITOR.md](../windows/FRESH-FFBUILD-GUEST-SCRATCH-MONITOR.md)
