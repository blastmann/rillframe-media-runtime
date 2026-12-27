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
Only selected tracked paths plus parent directories enter the new TAR, and
its actual resulting member identities must match the same-run witness. No
untracked file is selected even if it is not named `.git`; secret-looking
names and unknown nested archive signatures/filenames are withheld. Link
chains must resolve within the selected archive (including `..` *after*
symlink expansion); escapes, cycles and unresolved targets fail closed.

One explicit vendor exception (rav1e) additionally binds the
already verified historical effective Cargo.lock and registry/file manifest
inventory. Selected vendor contents must originate in that lock/checksum
set; `.cargo/config.toml` is the exact validated offline vendor configuration.
The pinned librsvg source has two Gitlink rows and no acquired submodule
repository observations in the historical run: it remains unresolved even
though the lock/vendor inventory pins are recorded.
Unknown nested material or secret-looking names remain excluded. This is
source identity, not a review of every crate's license or test-data rights.

Remaining 31 stage strategies are unresolved, not blindly copied. The
highest priority known fixed identities are AMF `57ee0cfb...` tree
`4161712c...` (source acquisition deletes `.git`/Thirdparty), gnulib
`8682727b...` tree `a1939b31...` (deleted Git admin after clone), LAME SVN
revision 7175 + autoreconf, GLib proxy-libintl wrap with SHA
`f7a1cbd7...`, and Opus's fixed `opus_data-a5177ec6...tar.gz` model archive.
Their exact URLs, full digests, and remaining proof conditions are recorded in
the pin file; those exceptions still require explicit pre-deletion/source
archive/BASE/generated-input policies. Others contain Gitlinks, recursive or
extra Git repositories or custom acquisition and must receive corresponding
exact origin+tracked/source-member coverage. No change to codec or HDR feature
set has been made to remove unsupported source-policy work.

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
