# Whole dependency graph: observed install-delta ownership

This is an **opt-in, source-reviewed** observer for the existing single whole
fresh-prefix graph. It does not dispatch workflows. It
neither builds libraries separately nor marks any source, notice, link-closure,
relink or distribution gate complete. No production/native run has used it.

## Integrate observations into the same existing graph

`whole_stage_provenance.stage_plan()` accepts the original Dockerfile already
checked by `fresh_whole_prefix.graph`, the same run's actual verified host
`recipe_records` and acquisition `sources` (including source archive hashes,
original download command hashes and canonical acquisition receipts), and the
exact candidate revision/run/attempt/version. It derives one ordered
descriptor per original stage recipe mount. It matches source-cache mounts to
their recipe and rejects missing, duplicated or mis-associated inputs. A
cache-less stage is explicit. A stage can become an observed owner only when
its alias also has an exact canonical `COPY --link --from=...`
`$FFBUILD_DESTPREFIX/.` → `$FFBUILD_PREFIX` in the combine layer and the final
image imports that prefix. Canonical-copy aliases without an observed recipe
descriptor are refused. Unknown/custom output mechanisms remain unproven:
pinned FFBuild's mingw root copy can target the prefix, so a potentially
overlapping COPY scope is carried as an explicit unresolved operation and
otherwise unique or base-inherited candidates are downgraded until the
actual scope is measured. Known disjoint literal tool destinations (e.g.
`/usr/bin/glslc`) do not target the prefix.

In the explicit observed mode of the pinned whole graph, mount
each exact descriptor, acquisition receipt and observer script read-only.
Around the existing one execution of each pinned `run_stage.sh` (not a second
build), call `before_stage()` with the actual stage destination prefix, the
mounted effective recipe and, if applicable, its mounted source cache/receipt.
Write its canonical observation outside the destination prefix. Call
`after_stage()` only after upstream install, archive strip and cleanup return
success, with the same expected inputs and prior observation. Both calls hash
actual mounted recipe/cache/receipt bytes. They inventory bounded regular
link-candidate files (`.a`, `.o`, `.obj`, `.lib`, `.dll`, `.res`, `.def`, `.ld`,
`.syms`) by canonical relative path, exact size and SHA-256; symlinks/reparse
aliases are never followed. This is deliberately not the full source/header or
install inventory. Copy each exact stage receipt via an explicit alias/ordinal
path into a separate final-image receipt directory, not into the dependency
prefix. Reject unknown/missing receipts. Preserve BuildKit network isolation,
the original and separately validated transformed graph identities and the
existing acquisition/compile boundaries. The actual native integration remains NOT_RUN until the observed hosted candidate succeeds.

`resolve()` uses the complete ordered descriptor set, actual delta receipts,
the three frozen base/before-runtime/after-runtime prefix inventories, and the
same run's exact post-test `link_material_preservation` receipt. It re-derives
added/changed and removed paths from both stage snapshots rather than trusting
a claimed delta. Grouped sub-stages may carry a prior owner only through byte-
identical unchanged intermediate outputs. A later write/removal or unobserved
change invalidates stale ownership. The final snapshot of each alias is still
considered if its matching bytes have no observed owner: a known owner plus an
unobserved identical copy is ambiguous, and solely unobserved matching copied
aliases are unresolved. Base-equal bytes with an unobserved matching alias
also remain ambiguous. Every resolved prefix input must match the
post-runtime prefix by canonical path, size and digest. It classifies before-
runtime changes separately, keeps base-equal/stage collisions ambiguous and
requires a unique observed stage output with a bound source-cache archive to
return `unique_observed_stage_output`. Even this status is evidence of a
same-run install delta, not proof of selected individual archive occurrences
or complete corresponding source. Other material domains remain explicit
unresolved rows. Preserve these receipts in the local handoff with the actual
DLL, archives, artifacts and unmodified link-input map. The fixed observed producer mode consumes it locally; no release caller consumes it.

The same existing manual workflow now has an additional default-false Boolean
`enable_stage_ownership_observation`, which requires `enable_direct_offline_local_review`
and selects one fixed `run-direct-offline-observed-review` invocation. The
ordinary and prior offline modes are unchanged. BuildKit executes exactly once
using a distinct instrumented Dockerfile. A stopped owned image container
provides preflight-checked receipt bytes; they and the exact observer context,
resolution and original/instrumented graph remain in local Stage scratch.
The single existing JSON artifact receives only bound digests/count/status,
not the raw receipts or candidate assets. No release, rights or consumer lock
authorization is added.

## LGPL profile correction: Little-CMS

The pinned FFmpeg-Builds recipe `scripts.d/45-lcms2.sh` (blob
`9be342e46d13abb037cef6966d43d39f46b12b79`) enables Little-CMS's optional
fast-float and threaded plugins. At Little-CMS commit
`98220431139b5d71a9543fa8505e94846dc8fcdf`,
[Meson options](https://github.com/mm2/Little-CMS/blob/98220431139b5d71a9543fa8505e94846dc8fcdf/meson_options.txt)
explicitly make both choices conditional on GPL-3.0 being acceptable. Both
plugin build definitions append their targets to the core package's
pkg-config `extra_libraries`. This is an LGPL-profile risk even if FFmpeg's
own `CONFIG_GPL` is zero; discarded original link maps do not prove
whether any plugin code entered an earlier DLL.

For the existing whole-graph producer only, the exact recipe is rewritten
with `-Dfastfloat=false -Dthreaded=false` before acquisition/build. Its original
Git blob and effective SHA are independently bound; all other bytes,
source revision, core color-management library and configure enablement remain
unchanged. The actual before/after-runtime prefix inventory must contain the
static core and no separately named plugin products. Actual recorded
resolved and unresolved linker-input paths must contain no plugin names.
These checks are not general license, symbol or selected-occurrence proof.
This preserves LCMS2 color management, potentially without optional
acceleration; verify actual HDR/ICC and playback before adoption. No claim
is made about historical candidates, component-only experiments or the
separate opaque producer.

## Remaining engineering before a release review

1. Verify original selected source-cache archives and their actual source
   acquisition receipts by streaming member inventories (bounded, no unsafe
   extraction or filename-only license selection). Map Git source identities,
   nested gitlinks, archives and effective patches/configuration to each
   uniquely observed install delta, including combined archive constituents,
   generated code/headers and exact vendored sources. Inventory actual notice
   bytes and their digest-qualified source paths; a top-level LICENSE file
   alone does not establish complete notices. Keep unresolved paths explicit.
2. Extend the same-run direct offline producer path, not the old opaque
   prefix mapping: seven producer Git source archives are insufficient by
   themselves. Retain exact windows-rs material, all locked subrandr registry
   crates, MuJS wrap/source/patch, C++/WinRT source, upstream and derived
   recipes, build-generated input provenance and notices. Attribute direct
   overlays to exact install observations as above. Every dynamic/platform
   import needs actual PE and loader evidence, not a filename exception.
3. Resolve the base/toolchain inputs to the exact pinned OCI recipe and
   actual compiler/runtime/SDK sources and notices. Distinguish selected
   import stubs from embedded CRT, GCC/MinGW runtime and support code by
   actual member-level evidence and applicable reviewed terms. Named
   archives alone do not prove system-library treatment. Preserve unknown
   linker-generated/duplicate selection rows and untested dynamic load paths.
4. Reproduce/relink with exact retained bytes, command/response, toolchain,
   source/patch/configuration and verified applicable material. Include
   successful usable DLL acceptance and review a replacement/relink mechanism
   for the intended package. Never upgrade an observed install delta, a source
   archive receipt, or the existing map's duplicate-name candidates to proof
   of rights or actual selected-member closure. Only independently reviewed
   durable complete corresponding-source, notice and relink evidence can
   inform the separate formal release gate.

All validation here uses source-only fixtures, including real tiny files,
mounted input byte changes, grouped-stage overwrite/removal, duplicate owner,
base and runtime overlay separation and mismatched receipts. The traceable
source/candidate output and actual native build/relink evidence remain NOT_RUN.
