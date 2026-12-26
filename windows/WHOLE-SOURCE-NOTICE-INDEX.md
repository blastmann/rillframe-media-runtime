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
bounded local index only; no new workflow, default invocation, upload,
native build, public artifact or release permission is added. The index
now has the opt-in observed offline caller with actual instrumented run evidence;
unavailable/unsupported actual graph or source input is NOT_RUN, not a pass.

Limits: 48 GiB aggregate expanded tar data, 500,000 entries, 20,000
candidate notice names, 2 MiB per notice or GNU/PAX extension and 32 MiB
index metadata, with streaming pathname and notice metadata limits, plus per-selection output budget. The xz decoder processes only trusted runner-produced exact staged archives (not arbitrary untrusted input). Unknown archive formats/escaping paths, changed bytes,
incomplete stage identities or mismatched link counts fail closed.

## Actual opt-in host call

When both existing offline-local and stage-observer workflow flags are
explicitly selected, the fixed existing local callback loads the observer
plan, context, copied stage receipts, collection and resolution from the
verified graph stage. It re-collects the exact receipt bytes and recomputes
the observed resolution from material/prefix receipts, requiring equality
before calling the index. It rechecks all three retained stages through the
index helper. No new build, Docker run, extraction or network request occurs.

The canonical raw index is written exclusively to the existing job-owned
scratch directory beside (not inside) the frozen handoff, at
source-notice-index.json. The extra file is limited to 32 MiB and counts
against the same 24 GiB aggregate handoff cap; no archive is recopied for
the index. A disk free-space fence requires 64 MiB before indexing.
After writing, the exact index and observed receipt members are rehashed
and the stage receipt identities are compared again. The scratch owner
removes all raw bytes on exit.

Only a <=128 KiB count/hash/status summary is returned inside the existing
metadata-only local review. It contains per-stage ordinal counts, link
selector and unresolved counts, source-archive/notice counts and all
negative proof flags. It does not include source, notice text, member
paths, raw maps or archives. Default and non-observed offline invocations
do not run the index. No new workflow flag, release authorization or raw
upload is introduced. The actual instrumented hosted run remains NOT_RUN
until executed; historical uninstrumented work is not reclassified.
