# Rillframe media runtime

Build native playback libraries independently of the Rillframe client. The repository's own scripts and documentation use the [MIT license](LICENSE). Third-party sources, binaries and toolchains retain their own licenses.

## Versioned dependency releases

Windows fresh candidate builds are described below and cannot be promoted yet. The existing Android promotion lane remains unchanged.

1. Dispatch **Android media runtime** on `main`. Use a fresh successful run, not a retry of another run. Wait until it produces the platform artifact.
2. Invoke **Promote versioned media runtime** from `main` with the platform, the run ID and a new `MAJOR.MINOR.PATCH`. Keep **publish** unchecked to validate without writing a tag or release.
3. After reviewing the binary/source/license evidence, redispatch the same validated inputs with **publish** checked. The intentionally separate job checks the original Actions artifact and its embedded checksums again. It first creates and checks a new tag pointing to the verified build commit. Only then does it create a new draft, verify asset names and hashes on GitHub, and publish that draft. It does not rebuild or update an existing release. If verification fails after creating a draft, leave it unpublished for manual inspection; this workflow does not edit existing drafts or move tags.

Stable tags and filenames:

| Platform | Tag | Binary archive |
| --- | --- | --- |
| Windows x64 | `windows-vMAJOR.MINOR.PATCH` | `rillframe-media-windows-x64-MAJOR.MINOR.PATCH.zip` |
| Android / TV | `android-vMAJOR.MINOR.PATCH` | `rillframe-media-android-MAJOR.MINOR.PATCH.zip` |

The sibling `SHA256SUMS` covers the downloadable release archive; its own embedded checksum manifests cover contents. Consumers should pin a version, exact asset and checksum rather than use `latest`. Existing 0.1.0 tagged releases are unchanged. The original one-time archive workflow is historical. Film evaluation and attestation workflows are separate and are not accepted by this release workflow. Review any redistribution obligations before using the asset in a public application release.

## Android and Android TV

Run **Android media runtime** manually in Actions with the deprecated `publish_release` unchecked. The build produces the original Actions artifact only; use **Promote versioned media runtime** on `main` for separately validated versioned evaluation archives. For local development, use a fresh checkout on Ubuntu 24.04 x86_64 with the packages and Meson version in [android.yml](.github/workflows/android.yml). Set `ANDROID_HOME` to an absolute Android SDK path with NDK 30.0.16248370 installed. Run `bash android/build.sh` from the repository root.

The [source lock](android/sources.lock) pins Git commits and archive hashes. The build compiles mpv, FFmpeg, their dependencies and the mpv-android JNI bridge for arm64-v8a, armeabi-v7a and x86_64. It uses the NDK's shared C++ runtime. No APK, signing key or client checkout is needed.

The [JNI patch](android/end-file-reason.patch) forwards the libmpv end reason through the existing integer property callback as `rillframe/end-file-reason` immediately before the regular end event. This lets the Android host distinguish a decoder error from a natural end even without a known duration. The artifact includes the patch and the modified mpv-android source snapshot.

Run `sha256sum -c SHA256SUMS` from the downloaded artifact root. The artifact includes `android-runtime.zip` with 30 shared libraries under `lib/<abi>/`, per-library hashes, source snapshots, available top-level license files and build records. The packaging check verifies ELF architecture, load segment alignment and 17 JNI exports. Device testing is separate.

The Android recipe enables FFmpeg GPL and version3 options. Review all upstream licenses, source obligations and toolchain redistribution terms before shipping. The producer workflow creates evaluation artifacts only; the separate main-branch promotion workflow can create evaluation pre-releases after review.

## Windows x64

Build the Windows x64 libmpv DLL and its statically linked FFmpeg in the pinned LGPL variant of the FFmpeg-Builds container. No client code, credentials or Jellyfin server are required.

Run **Windows media runtime** manually in Actions with a new `candidate_version` (MAJOR.MINOR.PATCH). Keep the deprecated `publish_release` unchecked; Windows promotion is deliberately blocked until corresponding source, notice, link closure and relink evidence are reviewed. Blank candidate version retains the existing proof-only artifact naming.

A successful fresh dispatch uploads `rillframe-media-windows-x64-candidate-<version>-<revision>` and the separate existing link-evidence artifact. The runtime installs no private client code and includes `build/fresh-candidate.json` in its embedded checksums. The manifest binds the exact CI run/attempt/recipe, packaged and linked DLL hashes, pointer and producer intake digest. The output is a build candidate only; the current source snapshots are partial. It does not establish source assembly, full corresponding source, notices, actual link closure, relink, historical binary correspondence or release authorization. Actual artifact ID and ZIP digest are obtained after upload and must be verified in a separate review. No release or tag is created, and reruns of a versioned candidate are rejected. Use a fresh dispatch for replacement candidate evidence.

Next stage: stage and build the remaining actual FFbuild/link dependencies from pinned sources, retain toolchain/runtime and required relink inputs, map every map/LOAD/member and notice to that same-run material, verify independent rebuild/relink and review distribution obligations before implementing a new Windows promoter. Existing historical releases and the Android build recipe remain unchanged.

The Windows workflow The workflow checks out exact source revisions, applies the build-only changes in `build.sh`, runs upstream tests and records the dependency versions, link inputs, license texts and source snapshots. Download the artifact from the run and verify it with `sha256sum -c SHA256SUMS` in its root.

For a local build on Linux, run the same image listed in the workflow with a clean checkout mounted at /src, working directory /src and command `bash build.sh`. Build output goes into out/. Use a new checkout for each build.

Build artifacts are for evaluation. Before redistribution review the entire linked dependency set including prebuilt libraries in the container, corresponding sources and relinking requirements. The Windows workflow produces review artifacts only; it does not sign or publish binaries.

### Proof-only replacement of unavailable container digest

The prior Windows producer pin was
`ghcr.io/ffmpeg-builds/ffmpeg-builds/win64-lgpl@sha256:f6f70ebcec494c03999e923bd10755e359c7f33d43c7df827e9655a2dc809128`.
On 2026-12-26 public GHCR HEAD and GET returned HTTP 404 / MANIFEST_UNKNOWN;
producer run [51885654088](https://github.com/blastmann/rillframe-media-runtime/actions/runs/51885654088)
failed before checkout on that pull. This is not a retry of the old environment.

The replacement pin is the exact Linux amd64 **manifest**, not a mutable tag:

- Manifest `sha256:dab52ef55a953011d2b476462d16ca5948f982fad4f9c4cca2662b441ee6bedf`.
- Image config `sha256:8618bd6ba164ac73f566c1dd08914802943498e20ad1f5cdb33f489891e41f42`.
- Observed upstream index `sha256:5f6bea9ff6e81afcdda22c6d82f546d3a1aeec22260ed0794b01e2dc6c7e6716` selected that same sole amd64 manifest.
- Upstream recipe commit [a205323295fe2ab7b3b7c459c73cd5b025fdce48](https://github.com/FFmpeg-Builds/FFmpeg-Builds/commit/a205323295fe2ab7b3b7c459c73cd5b025fdce48),
  [run 51782610304, win64 LGPL image job 160087936341](https://github.com/FFmpeg-Builds/FFmpeg-Builds/actions/runs/51782610304/job/160087936341),
  logged these exact manifest/config SHA-256 values and the image push on
  2026-12-25 12:17:43 UTC. Registry response bytes matched both digests.

The replacement config reports Ubuntu 26.04, `TARGET=win64`, `VARIANT=lgpl`,
`FFBUILD_TOOLCHAIN=x86_64-w64-mingw32`, `FFBUILD_PREFIX=/opt/ffbuild`,
`FFBUILD_CROSS_PREFIX=x86_64-w64-mingw32-`, and MinGW GCC/AR tool names as
expected by the recipe. Its configure environment does not enable GPL or
nonfree; the actual FFmpeg configure checks and producer tests still must pass.
The unavailable previous config cannot be compared byte-for-byte. The changed
image identity means base/toolchain/dependency version equivalence to the old
producer is unproved, even if all in-repository source pins remain unchanged.
This is a new proof candidate, not reproduction of a prior runtime binary.

The upstream daily workflow rotates tags and deletes untagged images, and
sets `provenance: false` / `sbom: false`. Digest pinning therefore does not
establish permanent availability or full source provenance. Preserve the
exact OCI image in an independently authorized, immutable retention mechanism
before relying on long-term reconstruction. This patch does not mirror it,
change a consumer pin, approve dependency closure, or authorize a release.
Dispatch this candidate with `publish_release=false` and retain the separate
review artifact. Actual compatibility, source/notice/relink completeness,
binary identity and distribution review remain open until evidence is reviewed.

### Vulkan header compatibility for the proof candidate

Proof-only run [51886270480](https://github.com/blastmann/rillframe-media-runtime/actions/runs/51886270480)
reached compilation but failed at `libavutil/hwcontext_vulkan.c:763` because
`VK_KHR_PORTABILITY_SUBSET_EXTENSION_NAME` is absent. The replacement FFbuild
recipe [pins Vulkan-Headers v1.4.372](https://github.com/FFmpeg-Builds/FFmpeg-Builds/blob/a205323295fe2ab7b3b7c459c73cd5b025fdce48/scripts.d/47-vulkan/40-vulkan-headers.sh)
(commit `b32b336a4e540ca06c830c48deee337b6f5bca20`). Khronos had permanently
disabled the extension in its registry and removed the header macro in 1.4.370.
The pinned FFmpeg 6821e70fc6c4ed591f2772de32eb5f3796fe7dd7 predates FFmpeg's
[exact upstream compatibility fix](https://github.com/FFmpeg/FFmpeg/commit/8538c65284488a4d6fb16e1a2f1624269b98e7bc).

The vendored patch `windows/ffmpeg-vulkan-portability-subset.patch` is that
single upstream hunk: spell the identical extension name as a string literal
and explain why existing portability implementations still require it when
advertised. This does not disable Vulkan, remove the optional-extension entry,
change codec options or update the FFmpeg revision. The build checks the patch
against the exact fetched source, applies it before compilation, retains the
original source archive plus the exact patch in the checksum-covered output,
and fails if `CONFIG_VULKAN` is not enabled. New build/decoder compatibility
and the producer evidence gates still require an actual proof-only run.

### Separate Windows producer link evidence

The Windows recipe instruments only the pinned upstream libmpv Meson target
with a GNU linker map/cross-reference option. The checked-in recipe refuses
an unexpected upstream target/compile step; Ninja retains response-file
bytes and logs actual verbose commands. The producer captures the single
libmpv target link command only if seen in the actual build log, the exact
response-file bytes, raw linker map, parsed selected archive-member and LOAD
records, archive/input-file hashes, unrecognized/ambiguous input rows, the
unstripped DLL hash and final stripped DLL hash. It independently repeats
the exact strip executable on the unstripped DLL and requires matching
packaged bytes. Capture precedes Meson tests; the post-test gate rejects any
change to linked or packaged binary or captured evidence before uploading.
The pointer gate requires the exact intake schema and canonical artifact
name/recipe/run identity, all required link and configuration files, the exact
retained response index, raw-map-to-input row agreement, and explicit
unresolved input records. A self-consistent smaller material list is blocked.
Ninja query, archiver listing, tool version and PE dump outputs are bounded
before buffering; these are controlled, pinned producer tools, not a general
parser for untrusted executables. It also retains PE header evidence, generated MPV/FFmpeg
configuration, Meson target/dependency/build options, cross configuration,
and relevant toolchain executable identities. The verbose build log is
not uploaded wholesale.

Proof-only run [51887749471](https://github.com/blastmann/rillframe-media-runtime/actions/runs/51887749471)
completed the Windows compile/link and packaging (133,823,488-byte libmpv DLL)
but did not pass the map capture; neither runtime nor complete evidence was
uploaded. GNU ld's [archive-member callback](https://gnu.googlesource.com/binutils-gdb/+/refs/heads/master/ld/ldmain.c)
prints the selected archive/member at column zero; long names wrap the causal
reference onto a separate line with 30 leading spaces, and short names pad to
column 30. Causal archive names are not selected records. The parser now checks
these distinctions strictly, blocks missing/ambiguous/unsupported selections,
and reports line numbers without logging raw paths. The original and retained
raw map must still match their frozen SHA-256 before the producer intake and
after tests; malformed section headers and bare causal archives are rejected. On proof-only failure the
workflow may upload only the already bounded raw linker map from the public
producer source and toolchain paths under a distinct failed-map artifact name
(no binary or release). Raw paths are retained there for review integrity;
those are not private client paths. A failed-map artifact is diagnostic only,
not a valid producer intake or a distribution receipt.

Proof-only run [51889971571](https://github.com/blastmann/rillframe-media-runtime/actions/runs/51889971571)
passed link-map capture (the actual retained map verified offline: 9,434 archive
member records and 452 LOAD records), then failed exact strip reproduction.
The [pinned FFbuild toolchain recipe](https://github.com/FFmpeg-Builds/FFmpeg-Builds/blob/a205323295fe2ab7b3b7c459c73cd5b025fdce48/images/base-win64/ct-ng-config)
selects Binutils 2.47. In that exact source [objcopy.c](https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_47/binutils/objcopy.c)
sets PE timestamp to -1 unless preserving dates, and [peXXigen.c](https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_47/bfd/peXXigen.c)
then writes current time. This explains a plausible nondeterministic difference
between separately run strip commands; the failed DLL was not retained to prove
that timestamp was the only difference. The exact pinned MPV packaging command
is now instrumented to use `--preserve-dates`, and both invocations use the same
absolute strip executable and flag, with pre-build digest, post-build digest and
captured tool version/hash checks. The packaged and independently stripped DLL
must still be byte-for-byte equal; no PE field or other bytes are normalized or
ignored. Any further mismatch retains only small digest/size diagnostics along
with the bounded raw map, not the failed DLL. Proof-only, no release approved.

### Archive-member candidate supplement (proof only)

Successful proof run 51891779357 established 9,434 selected-name records; 162
records had duplicate names across 11 archives and 451 of 452 LOADs resolved.
The other literal LOAD `dll stuff` is generated by Binutils 2.47
[`build_filler_bfd`](https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_47/ld/pe-dll.c).
The new mandatory `archive-member-intake.json` records every candidate under
an independently hash-verified regular archive with a stable ordinal, header
and payload offsets, size and SHA-256. It compares each selected-name count to
the existing `ar t` observation. No member extraction or thin archive guessing;
malformed/unsupported archives block the candidate. Duplicate names retain
all possible payload identities, explicitly no selected occurrence assertion.
Limits count every emitted row, including aliases of one physical archive,
and separately bound long-name table entry counts.

The supplement separately classifies `dll stuff` only for verified matching
configured/GCC-selected GNU ld 2.47.20260726 in this pinned public producer,
with no detected compiler linker override or wrapper and the exact source reference.
Unknown LOAD names stay unresolved; the old raw unresolved list stays intact.
Archive/source mappings remain `not_reviewed`. Candidate hashes/offsets do not
establish the actual chosen occurrence, final retained sections, corresponding
source/notice or relink sufficiency. Next review must map exact component
sources/modifications and notices for every selected candidate and load,
including FFbuild prebuilt dependencies and compiler runtime, retain required
relink objects/environment, and independently rebuild or relink. Dynamic loads
and native compatibility remain separate. No closure or publication approval.

### Cross-build reproducibility diagnostics (not a completed reproducibility claim)

Proof runs 51891779357 (f95bd16) and 51893549071 (90906e58) each reproduced
strip output byte-for-byte within that build. They did **not** produce identical
DLLs across runs. Exact map comparison isolated 42 changed lines to Rust
raw-dylib import head/iname symbols in `libsubrandr.a` with random `rustcXXXXXX`
path suffixes. The only changed archive hash was libsubrandr.a (135 selected
records); the other changed LOAD was MPV `common_version.c.obj`. PE metadata
showed different COFF and export timestamps/checksum. Actual map selections
and response/config/toolchain were otherwise identical.

The pinned MPV `common/version.h.in` uses `__DATE__` and `__TIME__`; preserve
that feature and use immutable `SOURCE_DATE_EPOCH=1796309951` (commit
97f1d50712d2f1256a6a99a5031a91ba9804e65b, 2026-12-03 14:59:11 UTC).
GCC honours that for those macros; [Binutils 2.47 bfdio.c](https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_47/bfd/bfdio.c)
uses it in `bfd_get_current_time`, called for PE COFF and export timestamps by
`bfd/peXXigen.c` and `ld/pe-dll.c`. The producer validates the actual MPV version
object string and the captured PE COFF/export dates before proof, without date
feature removal or modifying/normalizing any resulting binary field. Record
both observed configured and GCC-probed ld tool identities on mismatch (only
pinned toolchain paths); classification remains denied unless they agree.
Record post-build rustup-selected real Rust executable identities/versions,
and the before/after matching Cargo.lock SHA-256, not rustup proxy versions.
These are diagnostics: Cargo environment overrides and wrappers may affect
execution, and actual Rust tool invocations are not verified. This is targeted
date stabilization and diagnostics,
not a claim all dependency builds honour the epoch.

Rust raw-dylib still requires a distinct fix. Rust's
[archive implementation](https://github.com/rust-lang/rust/blob/master/compiler/rustc_codegen_ssa/src/back/archive.rs)
passes a temporary absolute output path to GNU dlltool `-l`;
[Binutils 2.47 dlltool.c](https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_47/binutils/dlltool.c)
derives internal labels from that name. Do not simply use a DLL basename:
different crates/DEF import sets could collide. No wrapper or compiler flag
change is introduced. A future targeted change requires the actual Rust
version and invocation evidence, stable unique import identities, collision
checks and another bit-for-bit comparison. Source/relink/distribution remain
blocked; no proof-only artifact may be promoted by this change.

The runtime archive contains build/link-evidence-identity.json, which
binds the exact runtime DLL and recipe to the independent
rillframe-media-windows-link-evidence-<revision> artifact using the
SHA-256 of producer-link-intake.json. Verify every listed evidence
material digest before relying on it. The separate artifact does not
silently add link maps, object files or other large review material to the
runtime ZIP. Retain the actual evidence independently of Actions' 14-day
retention. The workflow remains manual workflow_dispatch only: push and PR
cannot trigger it. For a proof-only run leave `publish_release` false;
Windows branches cannot publish, and uploading Actions artifacts is not publishing
a release. Existing historical releases and Android promotion remain distinct.
A local build has no authenticated Actions run identity; its
intake records null for run ID and attempt.

This is **producer intake only**, not the final distribution receipt.
GNU map parsing records selected archive member names and exact archive
bytes, flagging absent/duplicate names; it does not hash every individual
member or establish that a member appears in the final DLL's retained
sections. LOAD records and PE headers cannot resolve runtime dynamic
loading. Review the raw map, complete output/member selections, toolchain
runtime versus platform-import objects and additional dynamic loader
paths independently. The main build's FFbuild prebuilt dependencies,
Windows metadata and Rust/static dependency sources, notices, modifications,
object/relink materials and a real reproducibility/relink test remain to
be gathered and reviewed. Do not infer license or source completeness from
component names or container image digest.

After the producer run, obtain the actual uploaded runtime archive
digest and artifact ID from the verified release workflow. They cannot be
known or honestly embedded in the archive before upload. A separate reviewed
producer receipt can then bind those identities to the final link map,
commands/response files, link/member inventory, PE import inventory, dynamic
load inventory, toolchain environment, component source/notice manifest,
build/relink manifest and reproducibility material, with every actual link
input classified and mapped to its exact component. This intake deliberately
sets producer_receipt_shape_complete, actual_link_closure_verified and
release_authorized to false. It does not claim that any new candidate has
been built, legally reviewed or released.

## Explicit staged input manifest (offline-build prerequisite only)

`windows/staged_source_manifest.py` records and verifies exact content of a
caller-provided, isolated Linux staging directory with only these three
nonempty roles:

- `sources/`: materialized source inputs and source-side generated inputs
  explicitly chosen by the staging workflow;
- `recipes/`: actual recipe, patches, configuration and assembly instructions
  explicitly staged for that build;
- `tools/`: materialized toolchain/runtime inputs explicitly staged for that
  build (not merely tool names or a container label).

For an already prepared local staging tree (no acquisition or build happens
here), capture a canonical manifest **outside** it:

```sh
python3 -B windows/staged_source_manifest.py capture /absolute/stage \
  --recipe-revision <exact-40-hex-label> > /absolute/review/staged-input.json
```

The review must pin the manifest SHA-256 independently. A later build lane
can then verify the same explicit tree against that trusted digest:

```sh
python3 -B windows/staged_source_manifest.py verify /absolute/stage \
  --manifest /absolute/review/staged-input.json \
  --sha256 <independently-reviewed-64-hex-digest>
```

Verification requires the exact canonical manifest and all staged relative
paths, directory/file modes, file lengths and SHA-256, plus the exact text
and SHA-256 of internal relative symlinks. Missing/extra paths, unknown roles,
changed executable bits/bytes/link targets, dangling/cyclic/escaping links,
VCS metadata directories, hardlinks, special files and nested mounts are
refused. The staging root and every named component are traversed through
Linux descriptor-relative no-follow opens, with opened/named identity and
metadata comparisons during reads and a second metadata pass. Each absolute
ancestor mount is preflighted against known mount records and independently checked before further traversal. The namespace is not atomically locked. Linux O_PATH anchors
are classified before reopening the exact held inode through /proc/self/fd;
no device or special object is opened for payload I/O. A fixed local
mount allowlist excludes unknown/network filesystems. Bounds: 2 GiB/file,
16 GiB total regular files, 200,000 nodes, 64 MiB manifest, 64 levels,
bounded symlink names/hops/resolution and 15-minute cooperative operation
budget checked between syscalls (not a hard-blocking kernel I/O timeout).
No file is executed or extracted by the tool, and output is stdout only.

A verified manifest means **these staged paths matched these reviewed bytes
at observation time**. No automatic source fetching, tool selection, package
installation, compiler or linker invocation occurs. The recipe revision is
an explicit label, not verified against Git by this primitive; a later
isolated offline runner must prove the recipe identity, mount/retain the
verified inputs immutably through actual execution, bind the manifest digest
to the observed link/strip receipt and prove actual tool invocations and
relinkable outputs. Separate provenance/licenses/component coverage review
must establish that the staged tree includes everything required. Capture or
verify is not an atomic filesystem snapshot, and no read-only build interval
is claimed. Do not infer complete corresponding source, actual binary
correspondence, assembly, relink, or release authorization from this receipt;
all those flags remain explicitly false.

This prerequisite does not replace the existing online `build.sh` path.
This is a prerequisite for a future offline producer lane, not an option
that silently trusts or substitutes prebuilt materials for those actual
inputs.
## Reusable exact GNU ar / ordinary AMD64 COFF comparison

The offline verification command is intentionally separate from the
existing selected-member linker-candidate intake and build workflows:

```sh
python3 -B windows/archive_compare.py \
  --left /absolute/new/raw/libz.a --left-sha256 <independently-pinned-64-hex> \
  --left-role raw_install \
  --right /absolute/new/post/libz.a --right-sha256 <independently-pinned-64-hex> \
  --right-role postprocess_install --historical-sha256 <optional-reference-64-hex>
```

The command takes only explicit Linux local regular files through the
existing held-descriptor/no-follow staged-input guard. It reads bounded
bytes, checks both caller-pinned exact SHA-256 digests, and never extracts
members or invokes archive/object tools. It supports ordinary GNU ar,
including GNU 32/64-bit symbol indexes and long-name tables, and regular
AMD64 COFF objects. It verifies member boundaries, numeric metadata,
padding, index offsets, safe basenames, file type and basic COFF header,
section, symbol, string and relocation structural ranges. Thin/BSD
archives, unsafe names, nonregular members, short import-object headers,
PE images, bigobj, relocation-overflow extensions and malformed/trailing structures
are out of scope and fail closed. This is not a full linker/COFF semantic
validator. Ordinary AMD64 COFF import-thunk semantics (for example,
objects using .idata$ sections) are not classified by this structural
parser; the explicit classification flag remains false.

The canonical JSON reports archive and member exact hashes, header and
payload offsets, archive timestamp/uid/gid/mode, COFF timestamp and
architecture/section metadata, regular member order, and per-occurrence
diffs (duplicate names are paired by occurrence, not guessed unique).
A metadata-only change is not an exact archive match. It does not
normalize timestamps, symbols, names, or any bytes. The optional historical
reference is only a caller-supplied digest equality observation; caller role
labels and historical provenance remain unverified. Full historical
correspondence, source assembly, toolchain source, link closure, relink and
release authorization remain explicitly false, even when exact archives
match. Limits are 128 MiB per archive, 32 MiB per member, 16 MiB combined special metadata per archive,
4,096 regular members and 32,768 aggregate COFF sections per archive,
bounded symbol/name parsing, 16 MiB receipt and a shared 120-second
cooperative operation budget (not a hard kernel I/O timeout).
No workflow trigger, download, producer build or release is added.

## Versioned evaluation archives

Both producer workflows retain 14-day Actions artifacts and cannot publish directly. The existing `windows-v0.1.0` and `android-v0.1.0` archives remain unchanged. To archive a successful Android build in GitHub Releases, use the separate **Promote versioned media runtime** workflow on `main` with `platform=android`, the original first-attempt run ID, and an unused numeric `MAJOR.MINOR.PATCH` version. Validate without publishing first.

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

### Forward source staging for a future same-run candidate

The reusable .github/workflows/fresh-ffbuild-source-stage.yml has no direct
push, PR, or manual trigger. A separately reviewed candidate orchestrator
can call it only from the approved feat/windows-link-evidence-20261226
producer ref in the same fresh manual dispatch, supplying the same explicit
candidate version. This initial group acquires only zlib, libiconv and
gnulib from fixed public Git commit/tree pairs, validates full tracked
Git blobs and canonical root trees, includes two exact pinned FFBuild
recipes and the staging tools, and verifies a bounded immutable staged
source archive. It records the candidate version, producer revision,
ref, run ID and attempt, per-blob hashes, manifest digest and archive digest.
The generated plain USTAR gzip is independently streamed against every
manifest path, type, mode, byte digest and approved internal symlink; no
archive extraction or extended/hidden member is allowed.
The reusable job exposes the actual artifact ID/digest, name and staged
manifest digest to a future caller. No previous proof/source artifact is
consumed, no historical digest comparison is made, and no source build or
toolchain/image acquisition runs in this stage.

The initial input group does not replace any /opt/ffbuild library and
does not change the existing candidate workflow. A future offline
component build must independently authenticate the exact same-run
artifact ID, ZIP digest, receipt/manifest, all archive entries and recipe
bytes before materializing a read-only source stage; then bind actual
fresh installed archive hashes and toolchain/configuration to that input.
Scale the staged groups, eliminate opaque cached library inputs, validate
actual final link/member provenance and corresponding-source/notice/relink
closure before introducing a Windows promoter. This source-only scaffold
is neither a complete source bundle nor release authorization.

#### Same-run source consumer gate (proof-only caller)

The reusable fresh-ffbuild-source-consumer.yml requires the caller to grant
contents:read and actions:read and accepts only exact outputs
from the source-stage job in the same fresh manual candidate run, matching
candidate version, fixed producer branch, run ID/attempt and revision.
It independently reads GitHub run/artifact metadata, checks actual ZIP bytes
against the digest, validates all six ZIP members, strict receipt and source
manifest, canonical Git trees and all actual Git blob bytes, then materializes
the already validated USTAR archive under an owned temporary directory.
No archive extraction API is used; only explicit paths and verified regular
files are created, with safe internal symlinks last. The actual materialized
tree is reverified against the producer manifest. The proof CLI emits only
receipt metadata and discards the temporary source tree. The separately
registered manual source-stage proof caller sequences source and consumer
jobs via exact artifact outputs in the same run. The production/runtime
workflow still does not invoke this consumer. It never loads,
executes, configures, compiles or links any staged input.

For a future same-job offline component builder, prepare_group returns the
verified receipt and materializes the original-mode stage and its external
manifest in caller-owned scratch. The builder must independently inspect and
enforce a read-only guest bind plus network isolation and reverify the stage
before/after; no mount or build verification is claimed here. The source artifact v2 includes original libiconv commit-body/shallow bytes
captured directly from the same actual depth-one Git fetch. The consumer
verifies their pinned Git object/tree and parent list, reconstructs authentic
objects, detached HEAD and the tracked index on a separate owned local copy,
runs only local Git plumbing and diff checks with all external protocols,
hooks, templates, global config and textconv disabled, and independently
reverifies the original stage. No .git metadata is added to the immutable
input tree. This local proof does not establish a network-isolated guest or
any build; its temporary index copy is discarded after the proof. No
invented Git metadata, previous-run proof artifact or historical digest may
substitute for the original same-fetch input. A future offline zlib build
must verify the exact stage, toolchain and recipe before actual configure/
make/install/postprocess; libiconv additionally needs this authentic index,
then original autogen and verified generated inputs inside a pinned,
network-none read-only-stage guest. Both must record fresh output identities
and actual material use before replacing any opaque FFBuild inputs.

### Experimental Android LGPL candidate
For a new unique candidate version, dispatch the existing Build versioned media runtime candidate workflow with platform android and android_profile=lgpl. The default gpl preserves existing output; the experiment is a separate artifact and manifest schema, intentionally not accepted by the existing review/promoter/consumer lock flow. The existing exact mpv-android checkout is retained with the original source archive, then two exact hash-pinned upstream build-script changes are applied. FFmpeg disables GPL and nonfree while keeping version3 (required by the pinned mbedTLS integration); MPV uses -Dgpl=false. All 16 source groups, three ABIs, MediaCodec/JNI, GL/EGL/MPV and 30-library digest gates remain. The new profile also records the compiled configuration headers and applied patch. These checks demonstrate configured capabilities, not successful playback, full corresponding source, license clearance or relinkability. Test real Android/TV hardware decoding, HDR/tone mapping, subtitle and streaming behavior before release/adoption decisions.

The experimental LGPL candidate may be explicitly reviewed using the existing read-only inspector, adding --android-profile lgpl to its Android selection with the exact run ID, head, unique candidate version, artifact ID and SHA-256. The inspector checks all three profile configurations and the exact retained source-script transforms, including the patch, and emits a distinct validation-only receipt. The ordinary promoter and lock update do not accept this receipt; no distribution or relink rights have been established.
