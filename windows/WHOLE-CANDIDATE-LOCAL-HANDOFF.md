# Windows whole fresh-prefix local candidate handoff

The public whole-graph workflow remains a **metadata-only quarantine**. It
still uploads exactly its bounded JSON, never a DLL, source archive, static
library, object, link map or any other staged bytes. Its default producer
receipt additionally binds the original producer's verified SHA256SUMS and
fresh candidate manifest. The new preflight uses only small synthetic files.

The source-only local handoff seam is in `windows/whole_candidate_handoff.py`.
`fresh_whole_prefix.run()` has an optional Python-only review callback; it is
not exposed by the CLI, a workflow input, an environment flag or a release
script. No current caller supplies a callback. Wiring or exporting a staged
candidate requires a separate protected, reviewed workflow and approved
storage/distribution boundary. The callback is for review in the existing
owned runner scratch, not permission to upload or publish. Do not add an upload
of its scratch path to the public workflow.

When a future reviewed local caller installs this hook, the existing whole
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
The future review receives the two verified local stage receipts before the
owned temporary directory exits. No valid final handoff receipt is written
when either half fails. There is no artifact upload or retention after scratch
cleanup in this change.

This is an **observed-byte handoff foundation**, not a distributable package.
Final runtime compilation still acquires direct inputs with network access
(`runtime_direct_source_acquisition_network_isolated:false`); only the pinned
whole dependency graph compiles offline. The original direct-producer archive
set is not a complete corresponding-source bundle: in particular sparse
windows-rs build inputs, exact subrandr/vendor inputs and actual base toolchain
source, complete per-input component/source/notices, and redistribution/relink
rights require independent evidence. The separately prepared direct offline
adapter must be explicitly wired and validated against the new fresh prefix
in a subsequent reviewed lane; its additional output files must receive their
own exact allowlist, not be admitted by broadening the current legacy profile.
The local handoff does not replay linker commands, infer selected archive
occurrences, validate rights, publish a release or authorize consumer pins.

Next release gate: independently verify exact same-run source/license/notice
completeness, actual link closure and relink/rights evidence; preserve reviewed
original candidate bytes through an approved distribution mechanism; verify
native runtime/consumer acceptance; and only then use the existing separate
formal release and lock-file update process. Current Windows promotion
remains hard-blocked. No native or real CI run of this new seam has occurred.
