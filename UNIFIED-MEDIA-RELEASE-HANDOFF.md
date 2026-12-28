# Unified media candidate review and fixed release handoff

> Historical workflow and run record. The unified dispatcher has been archived
> byte-for-byte; use the independent Android and Windows whole-runtime workflows
> for new builds. Its inspection identity is retained for historical runs only.
> Statements below about blocked Windows promotion describe those historical
> candidates, not the separately reviewed ordinary Windows release route.
> See [current Windows release procedure](BUILDING.md#windows-reviewed-release).

The existing `Promote versioned media runtime` workflow now supports a
**validation-only** `review_unified_candidate` mode. Select exact platform,
version, original run ID, expected head, original runtime artifact ID and its
hex SHA-256; Windows also requires the distinct original link evidence artifact
ID and its hex SHA-256. `publish` must remain false. The inspector has
read-only Actions/contents permissions, no release or lock-writing code.
All existing standalone promoter paths remain unchanged; Windows promotion
remains blocked even if this candidate inspection passes.

The exact unified producer is workflow ID 469151561,
`.github/workflows/build-runtime-candidate.yml`, repository
`blastmann/rillframe-media-runtime`, main, manual dispatch, first attempt.
Review requires a terminal run, successful `validate`, the selected exact
`windows / build` or `android / build` job, and its actual build/tests/upload
steps completed successfully. An overall failed run is admissible for review
only if the exact *other* platform child job failed and the selected slot passed.
Exactly three job entries are mandatory: validation, selected build and one
sibling. Successful runs require either an actual successful sibling build
or the bare skipped sibling caller; a missing sibling or skipped child build
is refused.
Canceled, incomplete, rerun, missing jobs, wrong head/identity or ambiguous
artifact names are refused. The latest official run and attempt-one identity
must agree before transfers and after validation; a prior successful attempt
from a rerun is never accepted. Every exact artifact must have been created
within its selected job's start/end window; direct and run-wide listing
metadata must agree before and after acquisition. Android 0.4.0 and Windows 0.4.1 are separate slots;
no candidate pairing, same-version claim or automatic replay of either slot
is allowed. Source version is taken from the actual candidate manifest, not
an operator renaming a successful old artifact.

The original official Actions metadata and original ZIP hash/size are
verified using the existing bounded artifact intake; no repack, execution or
archive extraction. Exact outer checksum set and inner identities are
rederived. Windows compares actual DLL bytes to the same-run candidate,
link-pointer and separate raw link-intake/material digests. Android checks
actual nested runtime 30-library digest coverage and ELF architecture,
16 source inventory entries and locked archive digests, exact observed notice
files, NDK and Meson metadata; NDK binary hashes are producer observations,
not rehashed toolchain binaries. No claim that a Git archive is complete or
that observed notice files are sufficient. The output is a bounded metadata
review receipt (printed, no raw paths/source/logs) with explicit false release,
rights, source, actual link closure, relink and consumer-lock authorization.
This inspection cannot convert a build candidate into a publishable package.

## Fixed handoff after actual acceptance and independent release approval

1. Candidate inspection binds repo/workflow ID/path/run/attempt/head/platform/
   version/selected job/exact original artifact IDs, ZIP digests, manifest,
   runtime SHA and outer checksums. Preserve this receipt and actual native
   and playback validation evidence. Candidate artifact retention is 14 days;
   do not substitute a new artifact if the original has expired.
2. Independent release gate must bind those identities to actual approved
   complete corresponding source, notice/rights, actual link/relink and
   platform runtime acceptance evidence. A future protected promotion must
   verify an independently authenticated reviewed receipt tied to the exact
   candidate bytes, not a self-asserted Boolean from the candidate or caller.
   Windows existing hard blocker is not lifted here. Android existing standalone
   promotion remains separate and unchanged. No direct raw candidate release.
3. After that gate exists and passes, create immutable versioned per-platform
   tag/release using original artifact ZIP unchanged, canonical asset name
   `rillframe-media-windows-x64-<version>.zip` or
   `rillframe-media-android-<version>.zip`, SHA256SUMS and a durable authenticated
   release-provenance receipt. The approved receipt must record original partial
   run status and selected job success (if relevant), exact producer workflow ID,
   artifact SHA, release tag/ref/asset identity and review evidence hashes.
   Preserve no-overwrite and draft -> reverify -> publish behavior of existing promoter.
4. Rillframe already has `.github/workflows/update-prebuilt-lock.yml`, with
   exact approved stable release tag and independent `media-windows` or
   `media-android` slot, dry-run by default and lock-only PR on explicit
   `open_pr=true`. Its existing `scripts/update-prebuilt-lock.py` intentionally
   accepts only standalone producer workflows and unique legacy artifact name /
   digest matches. Do not weaken it to accept candidate artifacts or arbitrary
   failed runs. A follow-up private importer extension must require the exact
   new authenticated published release-provenance receipt, immutable published
   release asset SHA, original unified workflow/run/attempt/selected-job/
   platform/version/manifest identity and original artifact digest. Legacy
   standalone releases stay on their existing verification path. Once valid,
   current automation opens only the appropriate platform lock PR; application
   acceptance and merge remain separate. Never write version 0.4.1 into Android
   merely because Windows was built later, or vice versa.

No actual review download, candidate-run rerun, publish, or consumer lock
update is executed by this source-only change. The two actual full producers
continue independently.
