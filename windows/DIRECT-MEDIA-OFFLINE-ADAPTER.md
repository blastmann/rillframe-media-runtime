# Direct-media offline target adapter

The ordinary Windows producer remains unchanged. This pure adapter derives
an exact forward modification of the original producer and
three small upstream build scripts. It does not materialize a guest, acquire
sources, execute any script, build or authorize distribution.

The retained exact small metadata inputs (producer `build.sh`, mpv's two CI
scripts, subrandr xtask `build.rs` and `command_context.rs`, and the existing
Vulkan patch) are digest checked before any transformation. The new source
bytes, deterministic forward patch and receipt are produced in memory. With
the observed actual original inputs, forward patch SHA-256 is
`46ad4485cfb5ea9be0f9a7a300fe3e728fb583554e83736e0df84473a98016db`, and
original Vulkan patch SHA-256 remains
`7598698c9b69d364464671e78f98d0cfbfd7aaac20da084ec67d729088485726`.

The producer recipe is now independently re-pinned to tracked revision
`2016db5553d3d244ebc3bfba0b1732a8b2d154eb` (5,543 bytes, SHA-256
`b4e20d2fbc7b4fd16657f96310d70439aefcaaaa545c01f66052df5f5e770987`).
The original metadata observation at `b670371cb88516420d54138609befb6737e7ac8b`
remains historical evidence for input source pins; it is not reattributed to
the current producer. The old 5,343-byte producer is not accepted. The derived
current producer (9,700 bytes, SHA-256
`364be8336510cc28e1e6f9e6f52377f54a4fd15a2b31d357dd35f868eb1457b6`)
retains the newer post-test actual link-material inventory and fresh candidate
manifest in their original order before final checksums. The forward patch
hash is unchanged because the producer change is outside its edited hunks.
Exact current producer and pinned upstream small inputs were read and
verified; the three derived shells passed syntax-only `bash -n`. This is not
re-execution of the historical materialization proof or a target build.

The derived producer verifies exact original local Git HEAD/tree and tracked
cleanliness instead of fetching; authentic mpv metadata keeps its exact source
epoch. It retains original configure/build/link/strip checks, LGPL/nonfree/Vulkan
configuration assertions, wine and Meson tests. It checks and copies only the
exact read-only derived script bytes into the owned guest worktrees, preserving
original source projections for private evidence. It removes all six upstream
clone seams including the separately moving windows-rs sparse clone and removes
C++/WinRT wget/tar extraction: require the verified raw archive plus its already
validated extracted tree. MuJS exact wrap/source/patch files are prepopulated
in Meson packagecache; no wrap-install or subproject-download commands remain,
and Meson setup uses `--wrap-mode=nodownload`.

Subrandr uses the original alias-equivalent outer `cargo run --locked --offline
--package xtask -- install`, adds explicit locked/offline flags to nested
`cargo rustc`, and validates the original `cargo metadata` implementation
already uses `--locked --offline --no-deps`. Fresh isolated cargo home has
fixed source replacement to the verified 255-crate vendor directory and
network offline configuration. Exact committed lock digest checked before and
after. No arbitrary cargo home, user config, source override or ambient secret
may enter the future guest; the wrapper must enforce that boundary, not trust
a shell environment flag or a claim in JSON.

The mapping in `material_handoff_contract` is a required future contract, **not**
a validator of untrusted receipt assertions. The current direct material review
is metadata-only and deletes each partition scratch; its receipt cannot supply
actual source bytes. A reviewed follow-up same-run orchestrator must hold all
five verified partition stages in owned storage until guest intake, or use
separately authorized durable source material. It must independently rehash
exact manifest/file/commit/shallow bytes, reconstruct authenticated Git
worktrees, safely materialize C++/WinRT and Cargo vendor archives with verified
registry checksum/index metadata and generated `.cargo-checksum.json`, and
validate actual vendor graph with locked offline Cargo before invoking the
adapter. MuJS raw archives and preverified patch should remain in fixed local
cache; additional upstream build-time/generated assets and LFS pointer usage
must be inventoried from actual selected features, never fetched in the guest.

The existing retained driver is still limited to its prior proof workflow,
opaque pinned image, masked prefix and bounded materialization-only guest.
Its optional Cargo metadata probe pins `/usr/local/rustup/...`, whereas the
current producer's actual link-evidence check requires `/opt/rustup/toolchains`.
The future whole-graph target wrapper must bind the actual fresh image and
its tool identities, use a private writable freshly built prefix (without
reusing or exposing host mutable source), and preserve these actual
post-build receipts. Do not dispatch the old proof driver as that target.

A fixed verified OCI image manifest and config, read-only adapter bind, no
network, no writable host bind, bounded guest scratch/output, controlled
process/env/tool identities, writable copy of the already pinned prebuilt
prefix, and actual pre/post source/receipt identity are all separate required
runtime gates. The first direct target candidate may use that pinned prebuilt
prefix as an explicitly unresolved dependency lineage. Do not route generated
`out/` through the legacy workflow's broad source/runtime artifact upload until
independently approved output policy and corresponding-source/notice/relink
requirements are satisfied. No raw source, archive, SDK, DLL, or logs are
uploaded by this adapter.

## Opt-in same-run whole-graph target

After the exact fresh prefix image has been built, a separately reviewed
Python caller can select `fresh_whole_prefix.run(direct_offline_runtime=True)`.
The existing whole-graph workflow and command-line default still select the
ordinary candidate path. An explicit manual Boolean dispatch input
`enable_direct_offline_local_review` (default false) selects the fixed
`run-direct-offline-review` CLI mode only for hosted Linux main/first-attempt.
This mode has not yet been dispatched or run in a native container. It must
not be presented as an accepted offline runtime.

The distinct hosted main/first-attempt identity retains all five authentic
source partitions until after runtime verification and bounded copy-out. It
reconstructs the exact producer and source trees in the same fresh-image
container, reuses the retained adapter and vendored offline Cargo metadata
check, verifies that the actual image has its pinned Windows GNU Rust target
and cross linker/ar, and runs the derived build under `--network none` with
a private writable container layer (zero writable host binds, no credentials).
The original candidate, pointer and post-test link material checks remain in
the derived script. Host reads only seven exact bounded quarantine files from
the stopped container, verifying all copied digests; source acquisition is
still network-enabled in the same job. No raw bytes are uploaded or released.

The explicit protected caller may also supply `local_handoff_review` to retain
actual observed raw material from the same run. The guest request binds this
choice to its verified input digest (not an unchecked guest environment flag).
It uses a separate exact offline output allowlist for the derived producer,
adapter receipt, forward patch, subrandr patch and pinned MuJS wrap, verifies the
actual derived Rust source and local patch, and stages the runtime from its
actual `/work/producer/work/mpv/build` link root. The stopped guest's full local
stage is copied to runner-owned scratch and rehashed before container removal.
The host also retains all five original partition manifests and their complete
regular bytes, plus the authenticated producer snapshot and exact adapter, in a
content-addressed local store; original manifests preserve every file path,
mode and directory. The final graph binds both stage digests and the exact
source plan, including all original partition receipts, and enforces the shared
aggregate bound. The seven-file default quarantine cannot substitute for this
complete observed local stage. The fixed review callback rehashes all three
local inventories, checks the exact receipt digests and cross-stage runtime
and adapter identities, and returns only counts/digests to the existing JSON
quarantine upload. Actual full local staging and source, notice, relink and
distribution gate approvals remain NOT_RUN. Raw upload is still disabled.

Unit tests are synthetic; exact actual retained small input derivation and
`bash -n` syntax checks of all three output shells are source-only. Actual
retained source, vendor extraction, network isolation, compiler/link/runtime,
source correspondence, notice rights, relink and release remain NOT_RUN.
