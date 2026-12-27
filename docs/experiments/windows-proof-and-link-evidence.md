# Windows Proof Candidates, Link Evidence, and Reproducibility Diagnostics

> **Archive note:** Historical proof-only records and producer-intake design
> notes archived from the root [README.md](../../README.md). For current build
> workflows and local build instructions, see [BUILDING.md](../../BUILDING.md)
> and [docs/README.md](../README.md).

## Next-stage scope before Windows promotion

Windows promotion remains blocked until corresponding source, notice, link
closure, and relink evidence are reviewed. Next stage: stage and build the
remaining actual FFbuild/link dependencies from pinned sources, retain
toolchain/runtime and required relink inputs, map every map/LOAD/member and
notice to that same-run material, verify independent rebuild/relink, and review
distribution obligations before implementing a new Windows promoter. Existing
historical releases and the Android build recipe remain unchanged.

## Proof-only replacement of unavailable container digest

The prior Windows producer pin was
`ghcr.io/ffmpeg-builds/ffmpeg-builds/win64-lgpl@sha256:f6f70ebcec494c03999e923bd10755e359c7f33d43c7df827e9655a2dc809128`.
On 2026-12-26 public GHCR HEAD and GET returned HTTP 404 / `MANIFEST_UNKNOWN`;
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
binary identity, and distribution review remain open until evidence is reviewed.

## Vulkan header compatibility for the proof candidate

Proof-only run [51886270480](https://github.com/blastmann/rillframe-media-runtime/actions/runs/51886270480)
reached compilation but failed at `libavutil/hwcontext_vulkan.c:763` because
`VK_KHR_PORTABILITY_SUBSET_EXTENSION_NAME` is absent. The replacement FFbuild
recipe [pins Vulkan-Headers v1.4.372](https://github.com/FFmpeg-Builds/FFmpeg-Builds/blob/a205323295fe2ab7b3b7c459c73cd5b025fdce48/scripts.d/47-vulkan/40-vulkan-headers.sh)
(commit `b32b336a4e540ca06c830c48deee337b6f5bca20`). Khronos had permanently
disabled the extension in its registry and removed the header macro in 1.4.370.
The pinned FFmpeg `6821e70fc6c4ed591f2772de32eb5f3796fe7dd7` predates FFmpeg's
[exact upstream compatibility fix](https://github.com/FFmpeg/FFmpeg/commit/8538c65284488a4d6fb16e1a2f1624269b98e7bc).

The vendored patch [windows/ffmpeg-vulkan-portability-subset.patch](../../windows/ffmpeg-vulkan-portability-subset.patch)
is that single upstream hunk: spell the identical extension name as a string
literal and explain why existing portability implementations still require it
when advertised. This does not disable Vulkan, remove the optional-extension
entry, change codec options, or update the FFmpeg revision. The build checks
the patch against the exact fetched source, applies it before compilation,
retains the original source archive plus the exact patch in the
checksum-covered output, and fails if `CONFIG_VULKAN` is not enabled. New
build/decoder compatibility and the producer evidence gates still require an
actual proof-only run.

## Separate Windows producer link evidence

The Windows recipe instruments only the pinned upstream libmpv Meson target
with a GNU linker map/cross-reference option. The checked-in recipe refuses
an unexpected upstream target/compile step; Ninja retains response-file
bytes and logs actual verbose commands. The producer captures the single
libmpv target link command only if seen in the actual build log, the exact
response-file bytes, raw linker map, parsed selected archive-member and `LOAD`
records, archive/input-file hashes, unrecognized/ambiguous input rows, the
unstripped DLL hash, and final stripped DLL hash. It independently repeats
the exact strip executable on the unstripped DLL and requires matching
packaged bytes. Capture precedes Meson tests; the post-test gate rejects any
change to linked or packaged binary or captured evidence before uploading.
The pointer gate requires the exact intake schema and canonical artifact
name/recipe/run identity, all required link and configuration files, the exact
retained response index, raw-map-to-input row agreement, and explicit
unresolved input records. A self-consistent smaller material list is blocked.
Ninja query, archiver listing, tool version, and PE dump outputs are bounded
before buffering; these are controlled, pinned producer tools, not a general
parser for untrusted executables. It also retains PE header evidence, generated
MPV/FFmpeg configuration, Meson target/dependency/build options, cross
configuration, and relevant toolchain executable identities. The verbose build
log is not uploaded wholesale.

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
after tests; malformed section headers and bare causal archives are rejected.
On proof-only failure the workflow may upload only the already bounded raw
linker map from the public producer source and toolchain paths under a distinct
failed-map artifact name (no binary or release). Raw paths are retained there
for review integrity; those are not private client paths. A failed-map artifact
is diagnostic only, not a valid producer intake or a distribution receipt.

Proof-only run [51889971571](https://github.com/blastmann/rillframe-media-runtime/actions/runs/51889971571)
passed link-map capture (the actual retained map verified offline: 9,434 archive
member records and 452 `LOAD` records), then failed exact strip reproduction.
The [pinned FFbuild toolchain recipe](https://github.com/FFmpeg-Builds/FFmpeg-Builds/blob/a205323295fe2ab7b3b7c459c73cd5b025fdce48/images/base-win64/ct-ng-config)
selects Binutils 2.47. In that exact source [objcopy.c](https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_47/binutils/objcopy.c)
sets PE timestamp to `-1` unless preserving dates, and [peXXigen.c](https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_47/bfd/peXXigen.c)
then writes current time. This explains a plausible nondeterministic difference
between separately run strip commands; the failed DLL was not retained to prove
that timestamp was the only difference. The exact pinned MPV packaging command
is now instrumented to use `--preserve-dates`, and both invocations use the same
absolute strip executable and flag, with pre-build digest, post-build digest,
and captured tool version/hash checks. The packaged and independently stripped
DLL must still be byte-for-byte equal; no PE field or other bytes are
normalized or ignored. Any further mismatch retains only small digest/size
diagnostics along with the bounded raw map, not the failed DLL. Proof-only, no
release approved.

## Archive-member candidate supplement (proof only)

Successful proof run `51891779357` established 9,434 selected-name records; 162
records had duplicate names across 11 archives and 451 of 452 `LOAD`s resolved.
The other literal `LOAD` `dll stuff` is generated by Binutils 2.47
[`build_filler_bfd`](https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_47/ld/pe-dll.c).
The mandatory `archive-member-intake.json` records every candidate under an
independently hash-verified regular archive with a stable ordinal, header and
payload offsets, size, and SHA-256. It compares each selected-name count to the
existing `ar t` observation. No member extraction or thin archive guessing;
malformed/unsupported archives block the candidate. Duplicate names retain all
possible payload identities, explicitly with no selected occurrence assertion.
Limits count every emitted row, including aliases of one physical archive, and
separately bound long-name table entry counts.

The supplement separately classifies `dll stuff` only for verified matching
configured/GCC-selected GNU ld `2.47.20260726` in this pinned public producer,
with no detected compiler linker override or wrapper and the exact source
reference. Unknown `LOAD` names stay unresolved; the old raw unresolved list
stays intact. Archive/source mappings remain `not_reviewed`. Candidate
hashes/offsets do not establish the actual chosen occurrence, final retained
sections, corresponding source/notice, or relink sufficiency. Next review must
map exact component sources/modifications and notices for every selected
candidate and load, including FFbuild prebuilt dependencies and compiler
runtime, retain required relink objects/environment, and independently rebuild
or relink. Dynamic loads and native compatibility remain separate. No closure
or publication approval.

## Cross-build reproducibility diagnostics (not a completed reproducibility claim)

Proof runs `51891779357` (`f95bd16`) and `51893549071` (`90906e58`) each
reproduced strip output byte-for-byte within that build. They did **not**
produce identical DLLs across runs. Exact map comparison isolated 42 changed
lines to Rust `raw-dylib` import head/iname symbols in `libsubrandr.a` with
random `rustcXXXXXX` path suffixes. The only changed archive hash was
`libsubrandr.a` (135 selected records); the other changed `LOAD` was MPV
`common_version.c.obj`. PE metadata showed different COFF and export
timestamps/checksum. Actual map selections and response/config/toolchain were
otherwise identical.

The pinned MPV `common/version.h.in` uses `__DATE__` and `__TIME__`; preserve
that feature and use immutable `SOURCE_DATE_EPOCH=1796309951` (commit
`97f1d50712d2f1256a6a99a5031a91ba9804e65b`, 2026-12-03 14:59:11 UTC).
GCC honours that for those macros; [Binutils 2.47 bfdio.c](https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_47/bfd/bfdio.c)
uses it in `bfd_get_current_time`, called for PE COFF and export timestamps by
`bfd/peXXigen.c` and `ld/pe-dll.c`. The producer validates the actual MPV
version object string and the captured PE COFF/export dates before proof,
without date feature removal or modifying/normalizing any resulting binary
field. Record both observed configured and GCC-probed ld tool identities on
mismatch (only pinned toolchain paths); classification remains denied unless
they agree. Record post-build rustup-selected real Rust executable
identities/versions, and the before/after matching `Cargo.lock` SHA-256, not
rustup proxy versions. These are diagnostics: Cargo environment overrides and
wrappers may affect execution, and actual Rust tool invocations are not
verified. This is targeted date stabilization and diagnostics, not a claim all
dependency builds honour the epoch.

Rust `raw-dylib` still requires a distinct fix. Rust's
[archive implementation](https://github.com/rust-lang/rust/blob/master/compiler/rustc_codegen_ssa/src/back/archive.rs)
passes a temporary absolute output path to GNU dlltool `-l`;
[Binutils 2.47 dlltool.c](https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_47/binutils/dlltool.c)
derives internal labels from that name. Do not simply use a DLL basename:
different crates/DEF import sets could collide. No wrapper or compiler flag
change is introduced. A future targeted change requires the actual Rust
version and invocation evidence, stable unique import identities, collision
checks, and another bit-for-bit comparison. Source/relink/distribution remain
blocked; no proof-only artifact may be promoted by this change.

## Producer intake boundaries and receipt scope

The runtime archive contains `build/link-evidence-identity.json`, which binds
the exact runtime DLL and recipe to the independent
`rillframe-media-windows-link-evidence-<revision>` artifact using the SHA-256
of `producer-link-intake.json`. Verify every listed evidence material digest
before relying on it. The separate artifact does not silently add link maps,
object files, or other large review material to the runtime ZIP. Retain the
actual evidence independently of Actions' 14-day retention. The workflow
remains manual `workflow_dispatch` only: push and PR cannot trigger it. For a
proof-only run leave `publish_release` false; Windows branches cannot publish,
and uploading Actions artifacts is not publishing a release. Existing
historical releases and Android promotion remain distinct. A local build has no
authenticated Actions run identity; its intake records `null` for run ID and
attempt.

This is **producer intake only**, not the final distribution receipt. GNU map
parsing records selected archive member names and exact archive bytes, flagging
absent/duplicate names; it does not hash every individual member or establish
that a member appears in the final DLL's retained sections. `LOAD` records and
PE headers cannot resolve runtime dynamic loading. Review the raw map, complete
output/member selections, toolchain runtime versus platform-import objects, and
additional dynamic loader paths independently. The main build's FFbuild
prebuilt dependencies, Windows metadata, and Rust/static dependency sources,
notices, modifications, object/relink materials, and a real
reproducibility/relink test remain to be gathered and reviewed. Do not infer
license or source completeness from component names or container image digest.

After the producer run, obtain the actual uploaded runtime archive digest and
artifact ID from the verified release workflow. They cannot be known or
honestly embedded in the archive before upload. A separate reviewed producer
receipt can then bind those identities to the final link map,
commands/response files, link/member inventory, PE import inventory, dynamic
load inventory, toolchain environment, component source/notice manifest,
build/relink manifest, and reproducibility material, with every actual link
input classified and mapped to its exact component. This intake deliberately
sets `producer_receipt_shape_complete`, `actual_link_closure_verified`, and
`release_authorized` to `false`. It does not claim that any new candidate has
been built, legally reviewed, or released.
