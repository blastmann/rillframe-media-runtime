# Direct media input stage v1 (plan only)

This is one fixed forward material profile for a future **single** candidate
orchestrator. It neither downloads nor builds when imported. Existing producer
and component workflows are unchanged. Only after separately reviewed same-run
source staging may an offline final target build consume all five partitions.

The producer observed at `b670371cb88516420d54138609befb6737e7ac8b` fetched seven
Git roots at pinned commits but used archive projections and ran upstream CI
with network available. Its upstream scripts also cloned windows-rs branch 73
and checked HEAD only after build, downloaded C++/WinRT, installed a moving
MuJS WrapDB entry and ran Meson subproject download, and ran `cargo xtask` without
locked/offline inputs. The existing Vulkan patch and `SOURCE_DATE_EPOCH`
1796309951 are retained. The new plan freezes forward identities, not claims
about historical source material or byte equivalence.

Official metadata observations are represented by the fixed digest in
`direct_media_profile.py`. Seven GitHub recursive tree listings were complete,
with zero gitlinks and symlinks. Uchardet's GitLab root was reconstructed from
top-level names/modes/object IDs at the pinned commit and its recursive listing
was complete; the metadata did not expose the raw commit object or blob byte
counts. The actual Git fetch must independently validate its root, and its
unknown payload is capped rather than guessed.

| Fixed partition | Sources | Tracked payload cap |
| --- | --- | ---: |
| core | mpv + FFmpeg | 128 MiB |
| direct-libs | LuaJIT + libsixel + libarchive + uchardet + subrandr | 64 MiB |
| windows-rs | complete pinned tree (not only the historically sparse metadata subtree) | 256 MiB |
| wraps-and-cppwinrt | exact MuJS wrap/source/patch and producer-pinned C++/WinRT tarball | 16 MiB C++/WinRT + exact MuJS sizes |
| subrandr-crates | exact Cargo.lock registry graph, 255 `.crate` packages and 9 workspace packages, no Git dependencies | 32 MiB per crate, 192 MiB compressed aggregate, 384 MiB unpacked aggregate |

These caps are refusal boundaries, not measured future aggregate archive or
scratch usage. Existing stage Runner file, deadline, raw USTAR, compression,
path, aggregate scratch limits remain mandatory. Windows-rs's observed tracked
payload alone is 245,841,048 bytes; independent partitions avoid increasing
existing source-stage caps. A real stage may still fail closed due pack/archive
or scratch sizes, long paths, or vendor extraction limits.

`prepare_git_partition` is an uninvoked seam reusing the existing exact Git
fetch/tree/blob inventory and real same-fetch commit-body/shallow metadata
helpers. It checks exact observed blob counts, modes, tree and known total
bytes. It does not yet write the staged trees or reconstruct build indexes.
The later orchestrator must use bounded blob materialization and verify every
staged byte before and after transport, emit authentic original commit metadata
for all eight Git roots, then recreate only the required exact local Git
objects/index in a writable guest copy. No synthetic Git history or moving
clone should enter the target build.

`canonical_plan` requires the exact committed 62,600-byte subrandr Cargo.lock
and derives all 255 immutable registry name/version/checksum/URL records (no
Git dependencies); no actual crate is fetched. All five partition receipts
must later be bound to the same producer revision, run ID, attempt and version,
with distinct artifact IDs and exact digests, before a final target build.

MuJS official WrapDB tag `mujs_1.3.8-1` has exact release source, wrap and patch
assets. The observed small wrap and patch were digest-verified, and the patch
archive's four build files match tag packagefile bytes; it also contains
`LICENSE.build`, which must be retained unchanged. This is a forward pin,
not a claim the earlier dynamic wrap resolved the same exact payload.
C++/WinRT tag/tree metadata is separately pinned, but the archive has not been
fetched; require the original producer SHA-256 and a bounded safe regular-tree
extractor. Same for MuJS source. No source/archive extraction is implemented
by this plan.

Future offline target build must consume only verified same-run materials,
replace moving windows-rs clone with its exact local metadata subtree, remove
all archive/wrap downloads, prepopulate verified Meson packagecache with
`--wrap-mode=nodownload`, and stage every checksum-verified crate with strict
Cargo vendor manifest/source replacement. The original subrandr xtask invokes
nested `cargo rustc` and `cargo metadata`: enforce locked/offline on outer and
nested commands, not just compare lock bytes afterwards. An independent
read-only source audit must confirm any other generated assets or LFS pointer
material required by actual target features. Network-disabled guest build and
no writable host bind remain separate future acceptance gates. The existing
pinned OCI prefix is also a prebuilt dependency input, not a source-complete
or legally approved toolchain.

Tests are synthetic plan/identity regressions. Actual Git source acquisition,
archive/vendor materialization, target compile/link, notices and rights review,
relink, native runtime verification and release are all **NOT_RUN** here.
