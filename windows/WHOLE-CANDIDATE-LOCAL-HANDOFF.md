# Windows whole fresh-prefix local candidate handoff

The public whole-graph workflow remains a **metadata-only quarantine**. It
still uploads exactly its bounded JSON, never a DLL, source archive, static
library, object, link map or any other staged bytes. Its default producer
receipt additionally binds the original producer's verified SHA256SUMS and
fresh candidate manifest. The new preflight uses only small synthetic files.

The local handoff is in `windows/whole_candidate_handoff.py`. The manual
Boolean `enable_direct_offline_local_review` (default false) selects the fixed
`run-direct-offline-review` CLI mode on the same existing hosted workflow,
first-attempt main only. It installs a fixed Python callback; no arbitrary
command, callback, environment selector, output path or release action is
accepted. Exporting the staged candidate requires separate approved storage
and distribution boundary. The callback is for local review within the
existing owned runner scratch, not permission to upload or publish. Do not
add the scratch path to the public workflow upload.

When the reviewed local callback is selected, the existing whole
build runs once. Before its final runtime container is removed, the module
reuses the original `candidate_manifest.manifest`, `link_evidence.verify_pointer`
and `link_material_preservation.inventory` to assemble actual observed bytes:

- Exact original producer output and SHA256SUMS membership: stripped DLL,
  seven direct Git source archives, the pinned CppWinRT and MuJS source/patch
  archives, observed top-level notices for each direct project, original
  producer recipe/patch/config and candidate/pointer/material receipts.
  Reject unknown output paths, even if independently checksummed.
- The unstripped linked DLL and all producer link evidence, including the
  captured map and response files.
- Every resolved link input from the actual map-based inventory, classified
  into direct build, fresh prefix and cross-toolchain roots. Each original
  archive or object is copied byte-for-byte; ambiguous member occurrences,
  unresolved inputs and other unknowns remain explicitly blocked. Capturing
  these bytes is not proof of complete link closure or successful re-linking.

The host then re-derives runtime member coverage from the exact original
producer receipts, matches the packaged and unstripped hashes, rehashes every
staged member and verifies run/revision/attempt/version/image identity. While
the same whole-graph source scratch still exists, it stages all and only the
selected acquisition cache archives and their receipts, all selected effective
stage recipes, pinned graph utility scripts, original pinned upstream and
producer Git recipe archives, original generated and effective Dockerfiles and the frozen
base/before/after prefix inventories. It independently reconstructs graph
membership and compares the original prefix receipt hashes. Source and staged
files are streamed with size/identity/digest checks; aliases, unexpected
membership and changed bytes fail closed. The optional stage requires at least
25 GiB of extra runner space at the runtime boundary and is capped at 24 GiB
aggregate; public default does not copy these bytes or need that extra space.
The review receives all three verified local stage receipts (runtime, graph,
direct input) before the owned temporary directory exits. It rechecks exact
receipt digests and every file inventory, aggregate bound and run identity, and
returns bounded counts/digests only in the same metadata quarantine JSON.
No successful final metadata is emitted if any part fails. Raw storage is not
retained after scratch cleanup.

This is an **observed-byte handoff foundation**, not a distributable package.
Direct input acquisition still uses network access
(`runtime_direct_source_acquisition_network_isolated:false`), but in the
opt-in lane both pinned whole dependency graph and final runtime compile
with network disabled (`runtime_build_network_none:true`). The original direct-producer archive
set is not a complete corresponding-source bundle: in particular sparse
windows-rs build inputs, exact subrandr/vendor inputs and actual base toolchain
source, complete per-input component/source/notices, and redistribution/relink
rights require independent evidence. The explicitly selected direct offline
adapter uses its separate exact output allowlist; actual fresh-prefix plus
offline runtime validation remains NOT_RUN until a successful hosted build.
The local handoff does not replay linker commands, infer selected archive
occurrences, validate rights, publish a release or authorize consumer pins.

Next release gate: independently verify exact same-run source/license/notice
completeness, actual link closure and relink/rights evidence; preserve reviewed
original candidate bytes through an approved distribution mechanism; verify
native runtime/consumer acceptance; and only then use the existing separate
formal release and lock-file update process. Current Windows promotion
remains hard-blocked. No native or real CI run of this new seam has occurred.

## 0.5.8 actual successful candidate and durable handoff gate

Run 52039496252 at producer 8492cb92 completed the offline native build
(133,820,416-byte DLL, SHA-256
`39841534ca36e68f2b654b0e5b3e01977f21eac56f8db90fca7558f2ed546a60`).
The same-run local inventory reverified 3,386,909,526 bytes across graph, runtime
and direct stages; the sole public metadata ZIP is artifact 17950228994
(44,708 bytes; digest
`fbbe58c3d725937a96efb2e1e76dd3b9dd8f06a59e9fe34b4ee69367609d0e13`).
It does not contain the DLL, original sources, link objects, map, response files,
raw source notice index or other staged bytes. The owned ephemeral runner
scratch was removed on exit. These historical receipts verify a successful
producer invocation, not an available package or independently rehashable raw
material for later review. Do not update Rillframe's lock to this candidate.

Before another intended release-candidate build, establish an approved durable
private handoff, not another metadata-only success. Prefer preserving the
existing independent `rillframe-media-runtime` CI producer and existing
separately reviewed formal release workflow. Do not create per-library repos,
add write credentials to this public build by default, or upload actual raw
materials to its publicly visible Actions artifact. An existing verified
private candidate storage/release destination (for example a specifically
authorized restricted project repository) could receive a same-run owned
quarantine bundle only after its actual audience, access path, retention,
capacity, immutable digest/membership, transfer authorization and credential
scope have been confirmed. A GitHub draft release is not assumed private just
because it is a draft. If no approved destination exists, preserve the current
metadata-only boundary and report the missing gate instead of publishing.

A future authorized handoff should preserve the exact raw runtime, graph, direct
input and source-notice-index bytes from that **one** observed producer run,
bind each receipt and actual byte digest to immutable run/attempt/revision,
validate exact permitted membership before transmission, and allow a separate
reviewer to download and independently reverify those original bytes. It must
not retain tool credentials or arbitrary scratch/workspace contents. No public
formal release until source/notice/link-correspondence, selected occurrences,
relink and redistribution review plus consumer acceptance have passed. This
paragraph is a design recommendation, not authorization or an implemented
transfer path; the current workflow remains read-only metadata-only.

## Offline intake verification for a future authorized private handoff

The new independent reviewer entry point can reverify **already retained**
original bytes without overwriting the original raw source-notice index or
enabling any export. Retain the original public quarantine JSON independently
of the approved private bundle and obtain its exact SHA-256 from the original
authenticated CI artifact. Do not substitute a digest generated by the storage
provider or by reading the supplied private bundle.

The proposed private directory must contain exactly:

- `local-handoff/` with its original three stage directories and
  `local-handoff.json`, all receipt/member identities and bytes unchanged;
- the original sibling `source-notice-index.json` from the same run.

After the storage/access/transfer boundary is separately authorized and an
independent reviewer obtains its original bytes, run locally:

```sh
python3 -B windows/whole_private_handoff_verify.py \
  --package /absolute/private/intake \
  --metadata /absolute/independent/ci-original.json \
  --metadata-sha256 ORIGINAL_AUTHENTICATED_JSON_SHA256
```

The entry point refuses unobserved, non-offline, incomplete, mismatched or
modified inputs. It binds the exact original CI metadata bytes, historical
run/attempt/revision/version/image, original inventory receipts and actual
runtime byte identity; rehashes the full staged inventories; recomputes
the original stage ownership, exact observation and source-notice locator
summary; and requires byte identity of the original raw index plus exact
equality to the original metadata review. It neither overwrites nor produces
a replacement raw index. It emits only a bounded identity/count summary.
The historical CI metadata's acquisition and publication proof limitations
remain unchanged. This read-only tool does not independently authenticate
GitHub (the operator must pin the original JSON SHA), authorize any future
private storage or transfer, validate distribution rights, prove source/notice
correspondence, identify exact archive-member occurrences, replay linking,
publish or change a consumer lock. The process still needs the approved
same-run raw material handoff; historical 0.5.8/0.5.9 raw bytes were discarded
and cannot be retrospectively recovered or marked verified by this tool.


## Conventional package staging (local-only, public egress blocked)

`stage_consumer_package=true` is an opt-in extension of the existing offline
observed whole-graph build. It is not a second build. The old modes and
metadata artifact stay unchanged. Once original local handoff verification
passes, stage a fixed runner-owned versioned runtime ZIP and numbered source
ZIPs (each below 1,900 MiB). The public upload flag is hard-disabled before any
expensive build and no package upload steps exist. Do not dispatch another
expensive graph solely to discard these incomplete packages.

The runtime ZIP retains the existing app's exact required runtime files,
mpv/FFmpeg source snapshots, `build/recipe.txt`, `build/config.h`,
`build/intro-dependencies.json`, observed direct license files (including LGPL
2.1/3 and GPL 3 text), a bounded identity and root `SHA256SUMS`. It excludes
raw maps/response files/prefix/scratch. Actual config requires `GPL=0`,
`NONFREE=0`, `VERSION3=1`, `LCMS2=1`, `VULKAN=1`; each ZIP member is read back.
The raw pinned mpv/FFmpeg Git snapshots still need independent nested archive
and license review before permitting public delivery.

### Initial verified source-selection cohort

`public-source-origin-pins.json` records 58 ordinary single-root Git stages
with no custom acquisition or Gitlinks and 32 explicit exceptions, derived
from exact historical 0.5.9 run `52050678436` artifact `17955107757` digest
`4bd4776fbb5cf2e3d8379742d70907b9a5433fed0f4342acb525eb1276d857ba`
and original upstream recipe commit `a205323295fe2ab7b3b7c459c73cd5b025fdce48`.
The package mode binds actual checkout policy bytes and exact selected recipe/
download hashes; after acquisition, witness exact public Git commit/tree and
Git blob bytes, file modes and symlinks before the cache archive is created.
Only explicitly selected tracked or verified special-acquisition paths plus
parent directories enter the new TAR; actual resulting member identities
must match the same-run witness. No unknown untracked file is selected; secret-looking
names and unknown nested archive signatures/filenames are withheld. Link
chains must resolve within the selected archive (including `..` *after*
symlink expansion); escapes, cycles and unresolved targets fail closed.

### Recursive Gitlink source selection

Seventeen additional pinned Git acquisition strategies now verify the
actual acquired Gitlink hierarchy, with GLib's separately checked wrap
source also selected. Every Gitlink is bound to its parent commit's exact tree
listing and tracked `.gitmodules` Git blob, whose public HTTPS URL is
parsed with Git optional includes disabled. Relative URLs must stay on
approved public origins; unknown acquired origins, wrong child commit/tree,
extra unattached repository, nonempty unobserved Gitlink directory or
unsafe link traversal fail closed. Child paths are recursively selected
from their own exact acquisition-observed Git blob identities. Missing
Gitlinks are recorded with exact parent-bound path and commit, recognized
public origin if any, and update declaration; they are neither fetched nor
inserted into the actual build tree. That would change its inputs. A missing
link is **not** proof that its source is unused or optional.

Seven of these strategies have all previously observed Gitlinks acquired
(25-/50-freetype, OpenSSL, Mbed TLS, Kvazaar, libplacebo and zimg). Ten have
partially acquired or absent Gitlink source; selected tracked root/child
material is retained but omissions stay unresolved in the source index.
Pinned public-origin/tree metadata audit matched all observed child commits
for sixteen of the seventeen strategies; libbluray's public raw endpoint
was unavailable for independent inspection, so its absent-link URL is
validated at acquisition without fetching it or trusting an unknown URL.

Two Rust vendor strategies (rav1e and librsvg) additionally bind the already
verified historical effective Cargo.lock and registry/file manifest
inventory. Selected vendor bytes must originate in that lock/checksum set;
`.cargo/config.toml` is the exact validated offline vendor configuration.
The two known librsvg Gitlinks (`librsvg-rebind/gir` and `gir-files`) are
pinned in `.gitmodules` with `update=none` and were not acquired in the prior
actual build. Their paths/commits/public origins are now explicitly checked
as absent, not silently ignored and not injected into the build. The GIR
generator itself has a public MIT notice; the gir-files repository contains
generated GIR data from multiple libraries and no top-level license at the
pinned commit. Further independent source-obligation review is needed before
including any detached optional source. FFBuild's pinned librsvg recipe
disables introspection, Vala, docs and tests; this is evidence of scope,
not a complete corresponding-source finding.

Unresolved or escaping tracked symlinks and any dependents are explicitly
withheld by the acquisition witness; emitted TARs still re-verify actual
link-chain containment. Unknown nested material and sensitive-looking names
remain excluded. Overall 90 of 90 acquisition strategies now have implemented
selected-source policy (58 ordinary Git, rav1e, 17 recursive including
librsvg, two AMF/gnulib pre-deletion capture strategies, GLib's verified wrap,
eight explicit fixed custom Git strategies, shaderc DEPS, and the Opus
model and LAME SVN source helpers). Ten recursive strategies still have
missing Gitlinks; two explicit Gitlink overrides record original parent
commits not acquired. Known generated material, optional/missing
corresponding-source inputs, nested source archives and applicable terms
remain separate unresolved release gates. This counts implemented policy
strategies, not a completed same-run full package or public distribution
rights.

### Fixed custom Git root selection

Eight exact historical custom recipes acquire thirteen public Git roots:
mingw, libpsl/list, OpenCL headers/loader, Vulkan-Shim-Loader/headers,
three FFmpeg nv-codec-headers trees, OpenAPV, SVT-AV1 and uavs3d. The reviewed
pin file binds each exact recipe blob and download command plus repository
path/origin/recipe revision/actual observed commit/tree/listing. Actual
acquisition witnesses must match the whole root tuple set; no unbound or
unexpected root is selected. The original mingw recipe changes shell cwd
into `mingw` during acquisition, so the upstream TAR is written from that
subdirectory rather than the WORKDIR used for Git observations. Its exact
policy checks actual inherited cwd and remaps only the witnessed `mingw/`
paths to archive-relative names, then rechecks symlink containment. The
other seven custom strategies require WORKDIR itself as TAR root.

Two recipes intentionally clone a different public commit at an existing
Gitlink path. libpsl's parent Gitlink `list` is `e1b8015c...`, while the
actual recipe explicitly clones `fb7b2f6c...`; Vulkan-Shim-Loader's
`Vulkan-Headers` parent Gitlink is `b5c8f996...`, while its recipe pins
`v1.4.372`, observed actual commit `b32b336a...`. The exact upstream parent
Gitlink and `.gitmodules` origins were reviewed against the public pinned
source. Require both the original parent identity and actual explicit
recipe override origin/commit; record the parent Gitlink as not acquired
instead of fabricating source correspondence to it. The actual override
source tree is selected from exact witnessed Git blobs. No feature or
build input is altered, and this provenance does not establish distribution
rights or the original parent's source obligation.

### Fixed shaderc DEPS source selection

The pinned `50-shaderc` recipe runs the public parent checkout's
`utils/git-sync-deps`. Exact parent commit `3a6c74a0bd91523d55f9b7a134a5e87a353743c1`
contains DEPS blob `2af69007118207968399b02842038ba5cfeb4904` and driver
blob `14b069aa446e51fcf9d9b6e6bc96c33b003be8db`. Both are reverified against
actual acquired tracked Git bytes. The fixed DEPS parser reads only the
literal assignments, string variables, concatenation and `Var()` references
needed by this declaration, and never executes Python. Its seven public URL/
commit pairs (abseil-cpp, effcee, glslang, googletest, re2, SPIRV-Headers,
SPIRV-Tools) must exactly match the pinned historical acquisition root map.
The ordinary multi-root witness verifies all eight actual Git repositories
and archive root; no source fetch, build recipe or feature changes are added.

The AMF `57ee0cfb...` and gnulib `8682727b...` pre-deletion witnesses
are handled by the separate special-source capture (no modification of
post-deletion build inputs). LAME SVN revision 7175 + autoreconf, Opus model archive SHA
`a5177ec6...`, and GLib proxy-libintl wrap SHA `f7a1cbd7...` now have explicit
separate source helpers; see LAME-SVN-POLICY.md, OPUS-MODEL-POLICY.md and
GLIB-WRAP-POLICY.md. Their exact URLs, full digests and
pending source-policy conditions are recorded in the pin file. No codec or
HDR feature is removed to avoid source-policy work.

The source ZIP parts now carry selected graph archives, narrowly selected
public recipe scripts/acquisition receipts, direct source TARs reconstructed
from explicit verified public source blob roles, exact known direct crate/
wrap archive checksums, selected producer recipes, direct notice/configuration
and patch materials. Broad direct recipes/tools/admin, original recipe TAR dumps,
raw maps/link/prefix/scratch and unknown nested archives are not copied to the
source ZIP indiscriminately. The source index records excluded or unresolved
graph material. Raw pinned nested archives that are explicitly selected (such
as direct vendor and wrap inputs) require independent content/terms review.

`public_source_policy_complete=false` is mandatory in these local package
receipts. The local verifier is diagnostics only. Source correspondence,
complete notices, generated inputs/base toolchain source, relink/replacement,
rights and consumer-lock authorization remain false. Only after the remaining
actual source policy and rights review passes may a future reviewed workflow
change re-enable exact versioned public candidate ZIP upload. Release promotion,
actual playback and Store delivery remain separate gates.
