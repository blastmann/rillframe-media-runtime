# Full media runtime candidate CI

> Historical workflow and run record. The unified dispatcher has been archived
> byte-for-byte; use the independent Android and Windows whole-runtime workflows
> for new builds. Its inspection identity is retained for historical runs only.
> Statements below about blocked Windows promotion describe those historical
> candidates, not the separately reviewed ordinary Windows release route.
> See [current Windows release procedure](BUILDING.md#windows-reviewed-release).

Use the existing independent media-runtime repository and the canonical full
Windows and Android producers, not a different repository or component proof
per dependency. The unified `Build versioned media runtime candidate` manual
workflow runs the existing full pipeline for both platforms in parallel by
default, or one platform when selected. It requires first-attempt exact main
workflow_dispatch, numeric candidate version and read-only contents. No direct
release token, publish input or promotion job exists in this caller. Exact
version/head/run identities bind versioned output names and candidate receipts.

## Existing real end-to-end evidence

Windows full build run 51917340090 (head
`ba6a6faac6e6429b432dc4ef43f13b598fdefaa7`, version 0.2.0) succeeded with the
content-addressed official Win64 LGPL OCI dependency prefix. Original candidate
artifact 17899619713 (100128666 bytes, SHA-256
`3c68e8ab81290fc07ccc07e2f04c8b4e86b06bda2cbd7a9e8e2ed1c84943a029`) and original
link-evidence artifact 17900239809 (9244109 bytes, SHA-256
`ab9e50c61298125413a4db7459cc074eb2788289c01ebd697372eec975f3e9cd`) exist as
candidate evidence, not release authorization. This full lane reuses that pinned
upstream toolchain and precompiled dependency prefix, not rebuilding 93 FFBuild
stages per candidate. Current open source/notice/relink and actual link closure
review remains mandatory before release. Original direct Windows build pins and
checks its actual runtime, source archives, build recipe, link map and strip
reproduction; full forward offline direct-material experiments are separate and
not a prerequisite to dispatch the existing full candidate lane.

Android full standalone success run 49083525609 (head
`196f40184b2c2686a1dc66fce9a8f0d62cb6ac01`) produced original artifact
16663772776 (126630553 bytes, SHA-256
`06b66752b55687ecb7afbcb0fcfe3817454bcccc46daba89b4e7f54f8602e71f`), validating
three ABI native sets, ELF and LOAD alignment, and JNI export subset. The unified
candidate reuses the existing exact eight Git revision/eight SHA source locks,
NDK 30.0.16248370 and hashed Meson 1.12.1 wheel. It adds actual runtime ZIP and
30 native library digests, source and observed notice inventory, lock identity,
actual NDK package metadata and selected native tool bytes. Remaining hosted
runner/apt/SDK acquisition and native toolchain/source/notice/link/relink rights
are not claimed verified by these observations. Actual three-ABI build/runtime
and unified candidate pipeline have not been rerun in this source patch.

## Cache and promotion

Windows cache is the existing immutable OCI **digest**, not mutable `latest`
or a per-session rebuilt stack. Android candidate-only source cache reuses
public checksum-pinned archives, keyed by host OS, exact expected NDK/Meson
version and hash of lock/build/cache helper. The official cache action is pinned
at its exact immutable v4.3.0 commit, with no partial restore prefix. Every hit
and downloaded archive is independently rehashed, only the eight expected digest
filename entries can be saved, 64 MiB per archive, 256 MiB aggregate. A malformed
or unknown entry refuses; no cache of executable, checkout, NDK, Rust/Gradle,
compiled library, SDK or app state is accepted. Save only after the build has
succeeded and complete cache validation. Public source bytes already acquired
under the existing public Android workflow are cached; no secret-bearing files
or private source are eligible. Cache does not prove toolchain reproducibility
or target build output identity. No actual CI candidate cache was accessed or changed by this patch's tiny synthetic tests.

Standalone workflow_dispatch behavior and legacy artifact names retained when
no candidate version is supplied. The existing formal separate main-branch
promoter's workflow identity check is unchanged; it will not promote a unified
candidate run by accident, and Windows promotion remains blocked. After actual
candidate acceptance, independent release review must verify the original
same-run artifact IDs, timestamps, exact ZIP digests, runtime hash, source/build
manifest, required notices, source and actual runtime/link/relink gates. Only a
reviewed versioned release through a separately authorized promotion may become
an input to the Rillframe prebuilt lock update and its downstream acceptance PR;
no direct candidate adoption, automatic external publication or false release
claim is implied by this workflow. Any future unified promotion intake must bind
this exact new workflow identity and release rights, not relax legacy guards.
