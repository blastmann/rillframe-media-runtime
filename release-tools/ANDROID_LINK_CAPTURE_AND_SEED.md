# Dormant Android link capture and retained-source seed

Status: **source-only prototype, not admitted to the Android build**. This
directory has no workflow entrypoint, launcher installation, release/publish
hook or consumer-lock action. Current GPL and LGPL workflows are unchanged.

## Existing exact seam

The current producer android/build.sh pins upstream mpv-android, runs its
buildscripts/buildall.sh --arch {arm64,armv7l,x86_64} mpv; it then runs ndk-build
once for the JNI player. The retained upstream buildall.sh explicitly clears
ambient compiler/link flags and prepends the selected NDK toolchain bin.
Consequently setting ambient LDFLAGS or adding an ordinary shell PATH hook is
not proof that the actual linker was invoked through a capture wrapper.

The prior exact GPL 0.2.0 candidate 53130002552/164524138946 and its independent
validation-only review 53131926279/164530195996 preserve the current source
archive and tool identities. Actual producer logs show FFmpeg links
libavutil.so.61, libswresample.so.7, libavcodec.so.63, libswscale.so.10,
libavformat.so.63, libavdevice.so.63 and libavfilter.so.12 for each ABI.
The same logs show libmpv.so and the three player shared-library/install
steps. The proposed expected player output spelling, obj/local/<abi>/libplayer.so,
is source-derived rather than proven raw linker output. A later actual capture
must fail closed unless every expected role is observed at its canonical
selected location. The three libc++_shared.so outputs are separate NDK prebuilt
roles and must not be falsely counted as links.

The prototype's exact role table is deliberately finite: 27 selected outputs.
All other observed invocations are not evidence; a future owner must prove
that there are no unknown relevant links or unobserved alternate paths rather
than relying on the pass-through behavior of this prototype.

## Current pure tooling

- android_link_capture_v2.py: private observation contract only. Selects exact
  expected output roles, rejects unsupported response grammar and diagnostic
  option collisions, records unchanged raw original argv and response bytes,
  and records output and four LLD diagnostic file digests. The Linux helper is
  not reachable from the program entrypoint. Per-invocation file caps and
  aggregate response/argument caps are not a global job quota.
- android_link_seed.py: binds exact independently reviewed historical GPL
  manifest/source/receipt identities. The actual retained metadata fixture
  binds 16 archives, 76,860,938 bytes, but does not re-read archive bytes,
  reconstruct a Git checkout, or assert complete source. An LGPL seed remains
  deliberately unsupported until its own actual profile-bound review.
- Separate android_link_evidence validator: normalized pure schema and fixtures.
  Passing synthetic schema tests is not evidence of an actual capture or relink.
  Raw capture-to-normalized adapter, actual selected archive members and
  source-origin attribution are distinct future work.

All authority fields remain false. The raw capture helper receives a claimed
seed digest; it does not itself establish or hold original source material.
Rehashing tool/response paths pre/post is not a physical handle hold across a
subprocess. No actual source, runtime, raw object, SDK or link input leaves the
owner machine. No raw reproduce archive is a publishable artifact.

## Activation prerequisites (all NOT_RUN)

1. Explicit separately reviewed invocation mode in the existing Android
   workflow, default off, attempt-one/main/exact candidate/seed and profile,
   read-only permissions, no publishing. No additional workflow is required.
   Validate exact official original artifact and review receipt; retrieve only
   it in isolated owned work. Rehash all source archives and replay normalized
   source inventory and TAR link validation before extraction. Keep historical
   Git receipt identity distinct from new archive extraction; do not fake
   missing .git objects. Bind declared/applied JNI patch and profile overlay.
2. Freeze a reproducibility recipe. The old candidate's source archives omit
   Git metadata and generated mpv version.h; exact upstream common/meson.build
   vcs_tag fallback and common/version.h.in __DATE__/__TIME__ are inputs.
   Use explicit exact locked-version material and deterministic source date
   or reviewed no-build-timestamps patch, retaining generated version header.
   A changed recipe may yield new raw bytes; never normalize or reclassify it
   as the original. If any of 30 shipped raw digests differ, the evidence
   build is a new candidate, not supplementary proof for the old one.
3. Qualify an owned private NDK overlay with pinned actual original ld.lld and
   clang, no installed toolchain mutation, actual driver selection/recursion
   check, exact original linker bytes and relevant toolchain/SDK identities.
   Research actual GNU response grammar and all output paths: this pure
   prototype supports only a strict bounded subset and refuses everything
   else. Prove source/tool/response physical identity and content holds across
   every subprocess, actual no-escape process/handle ownership, complete
   independently enforced global byte/disk/time/role quota, and fail closed on
   unknown selected outputs. No raw object, trace, RSP or SDK export.
4. On each of the 27 selected real final links acquire actual private evidence
   with --reproduce/--Map/--why-extract/--trace, reconcile selected/direct and
   discarded/archive member identity and origin. The future normalized
   adapter must use exact recovered bytes and complete tar/member closure,
   not filenames alone. For each link run the exact pinned original linker
   in fresh isolated same-job replay with only a reviewed output relocation;
   require exact raw prestrip output SHA before/after. Exact reviewed strip
   transform must reproduce the shipped runtime-library SHA. Independently
   verify the three SDK libc++ roles as prebuilt, not linked. Require all 30
   roles and complete coverage, no extrapolation from smaller fixtures.
5. Keep raw capture and replay input private/ephemeral, bounded and rights
   reviewed. Retain sanitized evidence and approved corresponding-source/
   notice material only; account for exact selected SDK/components and
   obligations separately. No release or private consumer default until
   actual source, notices, link closure, relink and distribution decisions are
   independently qualified.

This is source-only preparatory tooling that provides deterministic pure
validation contracts. It does not shorten or replace the required actual
native evidence run. It must not be added to the active build or release
guard until the prerequisites above are separately reviewed and authorized.
