# Retained direct material handoff (disconnected v2 seam)

The earlier hosted material review's JSON is not a source artifact. This module
is a future same-run handoff seam, not an executable workflow or a target build.
No current script/workflow calls it. A later separately reviewed hosted caller
must keep actual stage trees alive and consume verified materials before owned
scratch exits. The v1 monolithic vendor acquisition empirically hit its expanded cap.
The actual v2 metadata observation run 51943727360 at f6a89b38 verified all
255 archives with 56,278,069 compressed and 473,866,752 expanded bytes
(13,587 entries). This is a receipt of acquisition, not retained source bytes.
The handoff accepts **only** the v2 fixed-chunk receipt shape and rejects v1;
a new same-run acquisition must independently rederive every digest.

`acquire_and_retain` holds each existing five-partition acquisition context with
an owned `ExitStack`, exact first-attempt hosted identity and checkout checks.
Prior completed scratch (including command/spool files) is bounded at 768 MiB
while the active partition retains the existing 1 GiB sampled Runner cap. The
same-run exact subrandr lock is preserved in RAM; no raw artifact upload or
public source staging. It yields actual stage roots and digests only while
owned contexts remain active, then independently recaptures manifests before
normal cleanup. The future caller must also enforce true guest quotas and
process/timeout isolation: sampled storage checks are not physical quotas.

`verify_retained` requires exact same-run identity type/value equality, five
unique nonoverlapping absolute roots, exact v2 receipt field sets, and actual
recaptured manifest digests/counts, no symlinks and a retained byte cap. The
actual committed Cargo.lock re-derives the canonical material plan. The
metadata-only review receipt cannot satisfy this without its actual retained
stage bytes. The vendor receipt requires four exact contiguous ranges (1-128, 129-192,
193-224, 225-255), unique chunk digests, fixed per-crate and per-chunk 384 MiB,
global 192 MiB compressed, 200,000 entries and derived 1536 MiB expanded.
It rejects v1, ambiguous/duplicated chunks, malformed counters and cap changes
before any extraction. The offline adapter and its derived receipt now require
this exact v2 schema and fixed chunk policy; no v1 compatibility fallback.

The disconnected guest preparation seam assumes the external wrapper has
independently enforced the fixed Docker image digest/config, read-only mounts
`/stage/direct/<partition>` and `/stage/adapter`, no network, no writable host
bind, fixed guest scratch and trusted producer checkout/tree. It then verifies
actual retained manifests, independently derives and verifies the exact adapter
bytes and complete adapter path set, and materializes only fresh owned paths
under `/work/producer/work`, `/work/cargo-vendor`, `/work/cargo-home`.

* Direct Git roots: verified staged bytes only, regular file modes, each blob
  SHA-1/SHA-256 and independent exact tree/count/byte check against pinned
  profile and actual acquisition receipt. Original same-fetch commit body and
  shallow marker are reverified, local Git objects and detached shallow index
  reconstructed; no remote, hooks, external diff, textconv or source execution.
  HEAD/tree/shallow/index paths/modes/OIDs and strict fsck and tracked/cached
  quiet diffs checked. Single file copy has a conservative 64 MiB bound.
* C++/WinRT and MuJS: original exact archive/wrap/patch bytes copied and
  rehashed under the offline adapter's exact local names. C++/WinRT extraction
  is manual and limited to regular/dir entries after the independently checked
  strict raw tar inventory. The second parser's entire path/mode/size/hash
  inventory must match before acceptance. No extraction of links, hidden paths,
  aliases, collisions or root reserved vendor manifest components (all case
  variants, file or directory, including descendants). MuJS source and patch
  remain checked local packagecache inputs for the later Meson build.
* Vendor: each checksum-verified raw lock archive independently reparsed and
  manually extracted with bounded file/entry/expanded counts, no `extractall`.
  Exact crate Cargo.toml package name/version, each extracted file digest and
  Cargo.lock archive SHA determine the generated `.cargo-checksum.json` for
  directory-source replacement. Rehash before writing the manifest and compare
  the entire archive inventory receipt; 255 exact directory identities. Each completed chunk recomputes its exact
  cumulative ordinal inventory digest and all byte/entry counters from actual
  second archive inspection before moving to the next chunk. The independent
  final global digest and sums must also match. No partial directory source is
  accepted; all paths remain under the future owned guest scratch. This
  is **not** validation by Cargo; actual locked/offline metadata/target checks
  in a network-disabled guest remain a separate prerequisite.

Guest material preparation has a separate 2 GiB observed material cap; the
future Docker wrapper must supply an enforced guest quota and verify physical
read-only bindings, no network and exact trusted tool identities. The image
prefix must be independently validated and copied into a controlled writable
guest prefix as required by the actual producer; that is not implemented or
claimed here. The source-only helper does not invoke the generated script,
compiler/linker, actual Cargo, Docker, publishing or user data. Source closure,
corresponding source, notice rights and release remain false.

Tests include actual synthetic 255 tiny crate directory extraction/checksum
manifests, strict raw archive extraction match/refusal, retained wrong-run/v1
schema/collision, malformed counter/cap/duplicate-chunk and actual digest
mismatch negatives and index parser checks; the tiny full local Git
index reconstruction fixture is POSIX-only. No actual upstream sources or
archives are acquired by the tests. Actual guest wrapper/verification still needed before a final target build.
