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
