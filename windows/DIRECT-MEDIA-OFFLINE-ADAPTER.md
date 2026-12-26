# Direct-media offline target adapter (disconnected)

The existing Windows producer and all workflows remain unchanged. This pure
adapter derives an exact forward modification of the original producer and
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

Unit tests are synthetic; exact actual retained small input derivation and
`bash -n` syntax checks of all three output shells are source-only. Actual
retained source, vendor extraction, network isolation, compiler/link/runtime,
source correspondence, notice rights, relink and release remain NOT_RUN.
