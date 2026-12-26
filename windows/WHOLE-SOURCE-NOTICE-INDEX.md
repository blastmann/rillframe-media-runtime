# Whole source / notice / relink locator review

The new local-only helper `whole_source_notice_index.review(root, run, plan,
receipts)` consumes the already verified same-run runtime and graph staging
root and the original actual stage-observer receipts obtained from the same
fresh image. Invoke after both existing staging and observer checks, inside
the owned scratch lifetime. It rehashes staged bytes and derives stage
ownership again from the staged original graph, Git archive original recipes, effective recipe identities and exact acquisition receipts. The offline root is fixed to the actual /work/producer path only when the direct stage and adapter identities match; no path captured inside the container is opened on the host.

All actual selected archive-member and LOAD records are joined against the
exact retained material path, size and SHA, including known-but-unproven
single/duplicate archive-name candidates, unresolved paths, direct build and
cross-toolchain materials. The retained archive members are not presented as
the selected occurrence. The complete input archive/object bytes already
exist under the staged relink-inputs directories, and the original link map
and response files in review-evidence. This helper neither executes a linker
nor claims a successful replay.

Every selected acquisition cache archive is read from the verified graph
stage, matching its actual observer descriptor and acquisition receipt SHA.
A bounded streaming tar/xz scan indexes candidate notice-named regular
file bytes by path, occurrence and digest without extracting or following
links. Duplicate path records, nested archive records, link records and
notice-like nonregular/oversized entries are visible uncertainties. The
notice locator deliberately does not treat a name match as a license
determination, count repository-internal Git notices, inspect every nested
archive, or claim full tar extraction/complete source verification. The
original stage archive and exact original/effective recipes are retained
for further review; no per-library build is required. Candidate ownership
ordinals refer to the corresponding source inventory; custom root COPY
scope remains unresolved even if underlying observed outputs match.

The direct runtime staged top-level notice file identities are included,
but direct build object/third-party source correspondence, generated
sources, base/overlay source, toolchain and actual link replay remain
unresolved. A successful locator must not turn any release/source/license/
rights/relink authorization or completeness flag true. This returns a
bounded local index only; no new workflow, automatic invocation, upload,
native build, public artifact or release permission is added. The index
requires a separately reviewed caller with actual instrumented run evidence;
unavailable/unsupported actual graph or source input is NOT_RUN, not a pass.

Limits: 48 GiB aggregate expanded tar data, 500,000 entries, 20,000
candidate notice names, 2 MiB per notice or GNU/PAX extension and 32 MiB
index metadata, with streaming pathname and notice metadata limits, plus per-selection output budget. The xz decoder processes only trusted runner-produced exact staged archives (not arbitrary untrusted input). Unknown archive formats/escaping paths, changed bytes,
incomplete stage identities or mismatched link counts fail closed.
