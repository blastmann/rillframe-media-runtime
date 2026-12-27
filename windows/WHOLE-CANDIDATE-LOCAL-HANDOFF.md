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


## Conventional package staging (local-only)

`stage_consumer_package=true` is an opt-in extension of the existing offline
observed whole-graph build. It is not a second build and does not upload bytes.
The old modes and metadata artifact stay unchanged. Once original local
handoff verification passes, create a fixed runner-owned candidate directory
with an ordinary versioned runtime ZIP and numbered versioned source ZIPs
(each below 1,900 MiB). The default-false separate input
`upload_reviewed_candidate_package=true` is available only with the staging
mode, and must not be selected until the exact candidate distribution scope
has been independently approved (including nested public archive contents).
It reverifies fixed asset membership and digests immediately before narrowly
retaining the runtime and source artifacts; no raw scratch or release. Do
**not** dispatch another expensive graph solely to discard these packages.

The consumer ZIP contains the existing app's exact required runtime, direct
source snapshots, `build/recipe.txt`, `build/config.h`, `build/intro-dependencies.json`,
observed direct license files (including LGPL 2.1/3 and GPL 3 text), a bounded
candidate identity and exact root `SHA256SUMS`. It excludes link maps,
response files, raw locator paths, prefix dumps and scratch. Config requires
`GPL=0`, `NONFREE=0`, `VERSION3=1`, `LCMS2=1`, `VULKAN=1` from the same build.
The existing Little-CMS core-only guards remain mandatory. Every ZIP member is
actually read back and compared with its source digest/size.

The separate source ZIP parts carry ordinary filtered source-cache TAR/XZ
archives, exact public original/effective recipes and acquisition receipts,
ordinary TAR/XZ direct source+vendor trees reconstructed from exact retained
manifest-addressed blobs, original direct manifests and offline adapter,
producer source snapshots and relevant configuration/patch/notice material.
The strict archive parser removes only exact `.git` administrative members and
proves the emitted non-admin member observation matches the retained original;
unsafe modes/escaping links or unsupported archive formats fail closed. No
files are extracted during staging. An emitted source index records original
and transformed archive identities; every ZIP part has exact checksums.

This remains a **candidate source assembly**, not complete corresponding-source,
notice, rights or relink proof. The package excludes raw unreviewed build/link
scratch, and cannot assert historical source equivalence, nested source archive
rights, required generated inputs, base toolchain completeness or successful
rebuild/relink. The intended package permits replacement of the independently
built `libmpv-2.dll`; verify a source rebuild/replacement plus actual playback
and HDR/ICC on the existing app before adoption. Uploading the candidate ZIPs is itself public distribution; this code does
not authorize it. Independent review must approve exact material selection and
applicable obligations before opting in. A local `bytes_uploaded=false` is the
pre-egress staging receipt state; verify actual Actions artifact metadata and
original downloads to determine retention. No release, consumer lock or
promotion authorization is provided. In particular,
no one should misinterpret a locally present candidate runtime ZIP as a
published, formally cleared dependency.

For the one later independently approved first-attempt run on current main,
select `enable_whole_fresh_prefix`, `enable_direct_offline_local_review`,
`enable_stage_ownership_observation`, `stage_consumer_package`, and (only after
independent candidate-distribution approval) `upload_reviewed_candidate_package`.
Choose a new version. Expected artifacts:

- `windows-consumer-runtime-candidate-<version>-<sha>`: only the actual inner
  versioned runtime ZIP (the Actions download has an outer ZIP wrapper).
- `windows-consumer-source-candidate-<version>-<sha>`: only numbered versioned
  source ZIPs and their `package-set.json` binding original inner digests.
- Existing `windows-whole-fresh-prefix-review-<version>-<sha>` metadata.

These are candidate artifacts, not GitHub Releases. The existing Windows
promotion gate remains blocked; a reviewed release must pin exact original
artifact identities and the inner runtime ZIP SHA/checksums before a versioned
release/consumer lock can be updated. Actual playback/source replacement and
Store delivery remain separate gates.
