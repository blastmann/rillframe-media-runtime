# Offline source-archive member manifest and comparison

The successful whole-runtime 0.5.8 and 0.5.9 CI receipts reported distinct
compressed SHA-256 digests for every one of their 90 source-cache archives,
despite matching recorded Git provenance tuples. The raw bytes were not
retained. Neither compressed-hash differences nor matching Git tuples determine
whether the observed source members actually differed. Do not reclassify these
historical candidates using this new tool.

A future independently authorized, retained, exact same-run private handoff can
use `source_archive_member_manifest.py` on the original source-cache archive
members. Use a reviewer-controlled frozen directory with no concurrent writers,
and independently authenticated expected archive SHA-256 from the original CI
metadata/receipts (not a digest from the bundle's storage provider). The tool does
not defend against hostile concurrent pathname races, transfer material, or
extract an archive. With both raw files available:

```sh
python3 -B windows/source_archive_member_manifest.py manifest /absolute/left.tar.xz ORIGINAL_LEFT_SHA256
python3 -B windows/source_archive_member_manifest.py compare /absolute/left.tar.xz ORIGINAL_LEFT_SHA256 \
  /absolute/right.tar.xz ORIGINAL_RIGHT_SHA256
```

The full local manifest consists of path-sorted unique logical members with
normalized POSIX path, recorded file type, permission/special mode bits, byte
count, SHA-256 of every regular file's content, and exact unresolved link target
text. It only normalizes one leading `./`, the directory trailing slash and
the root directory convention; arbitrary aliases, duplicate normalized paths,
parent traversal, absolute/drive-like member paths, backslash and control
characters fail. Raw GNU/USTAR name/type fields are validated before any
normalization: GNU time fields are not a USTAR prefix, and AREG (NUL) denotes
an ordinary file only, never an implicit historical directory.
Link targets remain text, even if external; no extraction, resolution or
filesystem safety claim is made. Ownership/time metadata, TAR header ordering,
GNU/PAX extension bytes, TAR padding and raw XZ container digest are separate
from those logical member fields.

The scanner accepts a single XZ stream with valid zero stream padding and fully
decodes it to a strict supported GNU/USTAR TAR stream, rehashing the exact
ordinary file before and after. It checks TAR header checksums, exact payload
length and block padding, two zero end blocks and only zero block-aligned TAR
trailing padding. It supports ordinary regular files, directories, symlinks,
hardlinks, GNU long name/link and a strict bounded subset of PAX attributes:
local path/linkpath/size and ownership/time; global ownership/time only.
Unknown PAX, duplicates, invalid framing, concatenated XZ streams, nonzero GNU
continuation/sparse fields, reserved USTAR bytes, sparse or
special TAR members and unsupported encoding fail closed. No equality claim is
emitted when input cannot be parsed by this supported profile.

A separate digest groups records whose path contains a literal `.git` component.
Comparison distinguishes exact compressed identity, matching observed member
fields despite container/header differences, differences confined to observed
Git-admin paths, and other member-field differences; it reports bounded changed
path samples and counts. Matching non-Git-admin fields are **not** proof of
source equivalence: build behavior may depend on Git-admin data or on header
attributes/ordering and other source inputs. It does not infer the effect of
mode, ownership, timestamps, symlinks, hardlinks, nested archives or omitted
external/generated inputs on the actual build. Header identity is diagnostic
and not a complete package signature independent of the raw archive SHA.

Bounds per archive: exact compressed file <=2 GiB (existing handoff bound),
expanded TAR <=48 GiB, decoder <=256 MiB, <=200,000 logical members, <=400,000
headers, <=2 MiB per GNU/PAX extension, <=32 MiB cumulative path/link text,
<=64 MiB canonical member metadata, and a 900-second decoding deadline.
Reads/hash updates are bounded chunks; there is also bounded regular-file
rehashing before and after. The utility does not run across all archives in CI
or expand the existing quarantine summary. The existing workflow gains only a
tiny synthetic preflight covering decompression, logical content drift,
metadata/container drift, malformed inputs and the actual CLI. Integrating
per-stage digests in a future authorized handoff should impose **aggregate**
bounds across the entire graph and preserve exact raw inventory and notices.
No actual prior raw archives have been scanned using this new utility.

All source assembly, complete corresponding source, actual link closure,
distribution rights, notice completeness, exact selected member occurrence,
relink, release and consumer lock gates remain false. This is not permission
for any private storage or public artifact upload.


## Exact locked-vendor notice path bound

Normal candidate run 52203558656 / job 161430707051 built the complete
dependency graph (2,884 seconds), actual runtime, clean SDK relink, and
local verified copyout. Packaging then failed at the ordinary public notice
selector's 512-path bound. The failure log did not print the stage.
Independent checksum-verified replay of the pinned librsvg Cargo.lock
(350 registry packages) using 282 exact crates produced 518 eligible
ordinary notice paths, totaling only 2,524,994 bytes, and each exact
notice passed the existing text/hash check. The old selector rejects
this lower-bound set. Rav1e has 275 locked registry packages.

The ordinary 512 path limit remains unchanged. For the two individually
pinned acquisition stages, only the exact already checksum-verified vendor
witness (origin, commit, tree, acquisition recipe digest, exact effective
Cargo.lock digest) receives two additional path slots per locked registry
package, allowing 1,062 and 1,212 paths respectively. This is a count budget,
not a promise that every package has exactly two notices. The archive
reader accepts only those explicit fixed bounds or the default 512, with
the sole caller deriving the limit from the same verified witness. It
captures every selected path, preserving separate exact identities and
source locators; no license text is dropped or coalesced. The per-file
256 KiB limit, 24 MiB aggregate stage/total byte limits, exact archive/member
digest, ordinary file and text requirements are unchanged. Future logs
report only public stage name, selected count and bytes; errors distinctly
report count and byte caps. The same exact two vendor witness bounds are
also checked during existing acquisition, before starting the expensive
graph; actual later capture and byte verification still run. Scope,
relink/decode, full ordinary package
and actual publication gates remain mandatory. A successful local pinned
subset replay is not a successful next hosted candidate.
