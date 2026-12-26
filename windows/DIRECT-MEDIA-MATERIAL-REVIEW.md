# Hosted direct material review (no target build)

This is an explicitly enabled, first-attempt, review-only workflow on the exact
`proof/windows-direct-media-material-20261226` branch of this public repository.
The boolean is false by default and no push/PR/schedule automatic trigger is
registered. Existing workflows and producer release rights are unchanged.

After review and separate activation, `review_direct_material=true` and a
numeric candidate version run the five fixed direct-media-v1 partitions in one
GitHub-hosted Linux job. Each partition gets fresh owned temporary storage and
the existing Runner's deadline, per-file, command, sampled scratch and strict
Git transfer limits. The producer checkout HEAD/tracked cleanliness is checked
before and after each partition. No common user cache, local SDK or credential
is accessed. Git URLs are fixed, SHA-1 commit/tree/blob identities and observed
sizes checked, no recursive moving submodule fetch. Actual commit-body and
shallow data retained only in the private stage alongside tracked full-tree
bytes, and the manifest hashes are independently recaptured before scratch exit.

The exact same-run subrandr Cargo.lock from the direct-libs partition derives the
255 registry package identities. The actual crate archive bytes, checksums,
compressed aggregate and chunk-expanded bounds, and safe entry inventories are
verified. The archives are not extracted into a vendor directory and Cargo is
not invoked. A future vendor extraction/index/source replacement validator and
locked/offline target acceptance are still needed.

MuJS source/wrap/patch and C++/WinRT archive use fixed reviewed identities. HTTPS
requests have a fixed endpoint from the plan, no credentials or proxy, bounded
reads, exact digest and optional exact size. Only one explicit official GitHub
CDN/codeload redirect is accepted for those fixed archives, none for crates.
Tar inspections stream actual gzip entries without extracting: only plain
regular/directory members, a single bounded GNU long-name extension for the
next exact matching header, and optional Git archive global comment (only for
pinned source archives; C++/WinRT must match pinned commit if present). Other
PAX metadata, symlinks/hardlinks/sparse/special members, traversal, alias or
colliding paths, hidden names, nonzero padding/trailing entries, oversize and
excessive counts refuse. ZIP patch files bind exact five observed SHA-256
values including `LICENSE.build`, plus the expected two directories. All raw
archive bytes are rehashed after inspection and their stage manifest recaptured.
This is an inventory and bounded byte observation, not archive extraction,
complete source validation or legal clearance. Real upstream package format,
aggregate sizes, Git path or transfer failures may refuse by design; no hidden
fallback, automatic retry of other origins or runtime cap escalation.

Each partition's scratch is removed when that partition finishes (including
failure). All five must complete successfully before the one bounded sanitized
JSON receipt can be written, containing run/head/version, canonical plan digest,
source tree/blob inventory and authentic metadata digests, archive inventory
counts and hashes. No raw source trees, archives, .crate payloads, Git commit
bodies, notices, binaries or source file names from archived entries are uploaded.
The single artifact has seven-day retention and read-only repository permissions.
There is no source/binary distribution or release step. The raw material is not
retained for a later workflow run; the eventual offline final target lane must
consume verified stages before their owned scratch exits in that same reviewed
orchestration, or use separately authorized durable corresponding-source storage.

Synthetic tests prove fixed workflow identity, exact partition sequence and no
receipt on partial failure, bounded download without network, path/collision/link
refusals and bounded archive extensions. Actual hosted acquisition, actual crate
vendor extraction, offline build, source correspondence, relink, notices and
rights review, clean runtime and publication remain NOT_RUN in the source patch.

## Vendor refusal classification (no retry or acceptance relaxation)

A failed vendor partition now emits one fixed `direct-media-vendor-refusal-v1`
JSON log record before the original nonzero refusal. The phase identifies
partition setup/checkout, exact lock plan, download, tar inventory, aggregate
bounds, archive rehash, final stage rehash or cleanup. The only package fields
are ordinal and public name/version/checksum from the digest-verified lock;
malformed diagnostic identities are omitted. Counters are bounded integers for
completed crates, compressed/expanded bytes and entries so far (compressed
bytes include a current successfully downloaded archive). The reason is a fixed
allowlisted code, including HTTP/redirect/network, compressed or expanded
cap/size, checksum, path/alias/collision, tar mode/type/header/longname/PAX,
physical identity, lock and deadline refusals. Unknown error details are
collapsed to a fixed category. No exception text, arbitrary path, URL, HTTP
body, credential, raw archive bytes, source name from archive entries or
traceback is printed. No partial digest artifact, altered cap/format acceptance,
source fallback or retry is enabled. The prior observed vendor failure had no
specific rejected-package evidence; these diagnostics intentionally do not
speculate about its cause.


## Fixed vendor inventory batches, receipt v2

The actual first diagnostic run 51943020193 at exact head
a0f5261975683faf86cc8f4d182cc6fc20ac873f verified the four preceding
partitions but refused at canonical registry ordinal 226,
windows_x86_64_gnu 0.42.2, expanded_cap. It completed 225 crates,
48,509,654 compressed bytes and 394,052,608 expanded bytes; the old
single 384 MiB expanded inventory cap left insufficient room for the
next archive. No accepted material receipt exists for that run.

The immutable v1 source plan (and its exact lock digest, sorted registry
identity order and plan digest) remains unchanged. A separately versioned
v2 material receipt interprets that original unpacked cap as the fixed
per-crate and per-chunk budget; it records explicit inventory policy
fixed-lock-ordinal-inventory-v2 with four contiguous ordinal ranges:
1–128, 129–192, 193–224, 225–255. Every chunk independently retains the
384 MiB expanded bound, no archive may exceed its chunk's remaining
budget, and the derived total expanded ceiling is 4 × 384 MiB. This is
not an adaptive retry or globally unbounded expansion. The global 192
MiB compressed and 200,000 entry caps, original per-crate compressed
cap, one existing scratch and deadline, physical stage checks and
streaming no-extraction policy are unchanged. Raw archives are rehashed
before and after inventory; no duplicate download or additional stage.

Each ordered chunk reports exact first/last ordinal, count, compressed
and expanded bytes, entry count and digest of the canonical inventory
rows in that range. The original global inventory digest is still
computed from all ordered 255 rows. The v2 receipt is emitted only on
full exact lock coverage, summed counters and final rehash; it must not
be treated as a v1 receipt by downstream validators. Failure emits the
existing fixed diagnostic with global ordinal and cumulative accepted
progress, no partial result. This remains transient metadata-only
observation, not vendor extraction, offline Cargo, a target build or
release. Actual corrected hosted verification remains NOT_RUN.
