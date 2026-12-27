# Opus exact public model source

The pinned FFBuild `scripts.d/50-libopus.sh` (Git blob
`0a19a47e778c59c4d69eb4c458a65db221df7d13`) downloads the Opus Git
checkout at commit `02ba31e11009478dfde4a0604f2e56a8cefd7548`, tree
`4a594a36d31d7bccd14f0d34b474af5edd223b64`. Its original download command
hash is `5770953017fb5eec4340cf7320e60fc67883131b702b5601578c443160cbfe75`.
It invokes tracked `autogen.sh` (blob
`672ee2d819cb81b47425cddfbad0c38e645954a5`), which downloads the exact
[public model archive](https://media.xiph.org/opus/models/opus_data-a5177ec6fb7d15058e99e57029746100121f68e4890b1467d4094aa336b6013e.tar.gz)
with SHA-256
`a5177ec6fb7d15058e99e57029746100121f68e4890b1467d4094aa336b6013e`.
The pinned public archive was streamed for SHA and member metadata only on
2026-12-27. It contains exactly 30 ordinary files, 134,674,421 compressed and
197,024,883 extracted bytes. No raw archive, model or extracted data was
saved to the developer computer during this inspection.

The producer verifies the original downloaded archive's checksum and size,
and each actual extracted file's SHA and size against the independently
derived exact member table. It retains:

- 21 C/H data files used by the native DNN build;
- 9 model checkpoint inputs to the public weight-export workflow, retained
  as opaque fixed path/digest bytes; all nine are ZIP-magic PyTorch
  checkpoints. No checkpoint is deserialized, executed or unpacked.

The checkpoints are intentionally eligible only for the local candidate
companion. `consumer_package.source_without_git` has an exact stage, source
archive identity, member path, size, SHA, mode and disposition exception for
these nine public model members; an arbitrary ZIP (including another .pth)
remains rejected. The original model TAR remains excluded. No general
nested archive policy has been weakened.

The pinned source itself includes COPYING (Git blob
`75711467a3eb220f35f72afdb55a4734ee5cdb47`) and dnn/README.md describing
the publicly downloaded model workflow, plus tracked PyTorch weight-export
scripts in dnn/torch. These source/license materials are retained by the
normal Git selection. The exact model TAR has no separate checkpoint
license file; checkpoint-specific distribution terms and full
corresponding-source/relink review remain explicitly unresolved. The local
candidate index records that gap, and the original no-egress guard remains.

The same pinned FFBuild build recipe explicitly reruns `autoreconf -isf`
before configure. The producer checks its original recipe blob and refuses
any effective recipe replacement before treating the finite known Autotools
outputs as regenerated inputs. These paths are limited to documented
auxiliary files/configure, m4 files, and ordinary recognized autom4te cache
members. The original acquisition TAR may contain those generated symlinks;
the filter accounts for their exact names without following any target.
An arbitrary unlisted generated file is *not* exempt and remains unresolved.

The necessary `package_version` is not discarded: the exact tracked
`update_version` template (blob
`a9999918d0f7e3cd52eb1c2cdbc70c1d85ccb226`) is bound to the actual
checkout's `git describe --tags --match 'v*' --dirty` result (or the actual
upstream no-tag "unknown" fallback) and hash-checked against the acquired
file. This preserves version data without including Git metadata.

Unit tests exercise the actual consumer filtered TAR, exact checkpoint
members and adversarial unknown nested archives, changed member bytes,
wrong stage/origin, tampered original TAR, generated version drift and
unlisted generated files. No actual native build, CI dispatch, package
egress, or release is performed by these tests. Unknown tracked nested
evaluation archives remain unresolved under the existing Git policy.

## Default-off ordinary playback candidate

The pinned Opus 02ba31e configure.ac (blob d8f8f9a41747770440e2797b52d5542cf791d931)
defaults optional DRED, Deep PLC, OSCE, OSCE training and Lossgen to off.
The consumer-package recipe now makes these existing defaults explicit. Standard
Opus SILK/CELT playback remains enabled (FFmpeg --enable-libopus unchanged).
Acquisition remains unchanged and verifies the exact publicly sourced model
archive; the effective build recipe digest is recorded separately.

The build writes the actual undefined config macro lines, config digest and
installed static archive member-list digest to a small prefix marker.
Before staging, the host reads the exact final fresh image without networking:
the original archive-member list must match after stripping, core Opus/CELT/SILK
decoder members must exist and the exact pinned optional-model source object
basenames must be absent. The actual archive and marker digests must agree with
both runtime prefix inventories. The source-companion stage repeats validation
against the frozen graph rows. Only after this verification may the 30 exact
model payloads be omitted; the source URL/hash and count remain in the companion
index, and original acquired payload identities are verified against the cache.
No native run, codec smoke, source/relink completion, or rights approval is
asserted by the source-level tests. Public artifact egress remains disabled.
