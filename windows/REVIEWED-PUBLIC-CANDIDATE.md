# Reviewed public ordinary Windows candidate lane

No default public distribution decision is checked in. The explicit
`upload_reviewed_candidate_package=true` dispatch requires a SHA-256-pinned
`windows/reviewed-public-candidate-scope.json` independently reviewed before
the expensive build starts. Only the actual same-run ordinary runtime ZIP,
numbered matching source ZIP parts, and package-set.json are then eligible
for Actions artifact upload; the local graph, cache, raw map, original
scratch, modified smoke DLL, and unknown inputs are never included.

The reviewer scope file schema is windows-reviewed-public-candidate-scope-v2:
candidate_version, source_pins_sha256 (exact public-source-origin-pins.json
bytes), reviewed_producer_tree_sha256 (canonical NUL-delimited complete Git tree
listing digest excluding exactly this tracked regular scope file), review_status (must be INDEPENDENT_SCOPE_REVIEWED),
source_and_notice_scope_reviewed, required_corresponding_source_reviewed,
replacement_or_relink_route_reviewed (independent scope decisions, all true
only after review), source_replacement_route (concrete documented route),
reviewed_omission_categories (stage to known recipe-pruned/regenerable or
proven-unused omission reason list), reviewed_exact_omissions (stage to
SHA-256 identity list of specific canonical omitted member/unresolved role
records), reviewed_notice_absence_roots (exact reviewed source-root identity SHA-256s
of canonical stage/root/origin/revision locator; a parent notice cannot cover
an omitted nested root), reviewed_linked_source_roles (exact
reviewed stage/direct/pinned-toolchain component source role strings). Unknown
linked required source and unknown acquisition payload remain blocked; stale
scope decisions cannot be reused after any unrelated producer tree change. Unknown acquisition payload remains
blocked; a count or generic category is not approval for unknown required
source.

All actual source strategies, selected notice bytes, ordinary exact SDK and
uncombined archive identities, actual linked component source roles, clean
SDK original/modified libmpv representative smoke,
toolchain and GME/Opus profile proofs must pass the same-run validator.
The package set metadata records the local generation boundary, not a formal
release or an assertion of complete companion-only rebuild or legal rights.
The scope decision must address the actual required-source and usable
replacement/relink route and unresolved rights before dispatch; no blanket
approval is implied by these fields.

Once the scope file and exact review are present on main, the single
candidate invocation is:

    gh workflow run windows-whole-fresh-prefix.yml --ref main \
      -f enable_whole_fresh_prefix=true \
      -f enable_direct_offline_local_review=true \
      -f enable_stage_ownership_observation=true \
      -f stage_consumer_package=true \
      -f upload_reviewed_candidate_package=true \
      -f candidate_version=<new reviewed version> \
      -f reviewed_scope_sha256=<reviewed scope file SHA-256>

The output is windows-reviewed-consumer-candidate-VERSION-COMMIT. If any
mandatory gate fails, no candidate artifact is uploaded. A failed real
package attempt can retain only a bounded sanitized source-scope gap report
(omission IDs, public source roots/notice counts, actual component roles);
no original raw paths, source cache, map or binary is included. Following successful
Actions, independently reverify exact downloaded asset digests and consumer
compatibility before formal repository release or Rillframe lock integration.

## Promote one independently accepted ordinary package set

The existing `promote-runtime.yml` workflow accepts Windows ordinary candidates
only with an exact reviewed ticket: original successful first-attempt manual
Windows whole-graph producer run ID, exact producer commit, original outer
Actions artifact ID and SHA-256, exact contained `package-set.json` SHA-256,
and the historical reviewed scope SHA-256. Obtain these values from the actual
same-run candidate and independent review; do not infer them from a similar
run or use the legacy single runtime ZIP. The promoter binds the accepted
producer Git tree and scope, verifies the official job's required successful
steps, authenticates the original artifact and each ordinary inner asset, then
rechecks the same-run source, notice, linked component, clean representative
SDK/relink and synthetic playback gates. It does not execute candidate code
or repack the inner ZIPs. The Android standalone promotion lane is unchanged.

Validate without publishing first (the CLI also supports this read-only mode
with the same `--expected-head`, `--artifact-id`, `--artifact-sha256`,
`--package-set-sha256` and `--reviewed-scope-sha256` arguments):

    gh workflow run promote-runtime.yml --ref main \
      -f platform=windows -f version=<accepted-version> -f run_id=<producer-run-id> \
      -f expected_head=<producer-commit> -f artifact_id=<original-artifact-id> \
      -f artifact_sha256=<original-outer-sha256> \
      -f package_set_sha256=<reviewed-package-set-sha256> \
      -f reviewed_scope_sha256=<historical-scope-sha256> -f publish=false

Only after actual independent package acceptance and successful validation,
repeat the exact ticket with `publish=true`. The main first-attempt promoter
creates the version tag at the original producer commit and a draft release
with the unchanged runtime ZIP, all numbered source ZIPs, `package-set.json`
and release `SHA256SUMS`. It publishes the draft only after verifying every
remote asset identity. An interrupted Windows upload can resume only by a new
first-attempt promoter dispatch with the exact same reviewed ticket, tag,
draft metadata and already uploaded asset hashes. Each large upload has a
30-minute bound; unexpected, partial or mismatched draft assets are never
clobbered or deleted. A fully matching already-published release is verified
read-only. Existing unrelated tags/drafts are never overwritten. This is a
repository dependency package and representative verified replacement route,
not a claim that every library was rebuilt from the companion alone, nor
commercial/Store/patent-rights approval or Rillframe consumer lock acceptance.
