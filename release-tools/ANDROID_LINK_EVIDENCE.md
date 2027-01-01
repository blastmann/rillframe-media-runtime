# Android link evidence structural validator (source-only, non-admitting)

Run the standalone synthetic fixture tests with existing Python:

    python -B -m unittest discover -s release-tools -p 'test_android_link_evidence.py'

This module does not run LLD, clang, a compiler, a subprocess, network or
device. It does not extract archives, copy SDK binaries, publish, or create
an actual evidence receipt. The caller may use it after an independently
reviewed capture implementation exists; no CI entry point is enabled here.

## Closed interface

validate(raw_json_bytes, evidence_root, expected_subject=...) returns only
android-link-evidence-structure-v1. The expected subject is independently
supplied by the reviewed intake owner, not copied from the untrusted
receipt. It binds the exact candidate profile (GPL or experimental LGPL),
recipe head/tree/artifact, three source/notice/toolchain receipt digests,
all 16 declared source archive/inventory/notice group identities, pinned
NDK/Meson/API, four tool binary identities, independently verified SDK
component provenance/notice digests, 30 shipped native library identities
and 3 exact SDK prebuilt binary identities. The validator does not assert
that the caller's subject or those external receipts have been admitted.

See the synthetic fixture in the test for complete closed JSON fields.
Every binary identity is exactly {"bytes":positive-int,"sha256":lowercase-hex}.
Duplicate JSON keys, unknown fields and roles, nonfinite numbers, identity
drift and any true claim flag are rejected.

Evidence directory is dedicated and read-only to this validator; receipt
bytes are passed separately. Exactly these paths are admitted:

* links/lib/<abi>/lib<role>.so/<leaf>: 27 constructed roles, seven FFmpeg
  components + mpv + player for each supported ABI. Leaves are fixed:
  argv.json, link.map, why-extract.txt, trace.txt, reproduce.tar,
  before-strip.so, relink.so, after-strip.so, relink-response.txt,
  relocation.json, strip-argv.json.
* sdk/lib/<abi>/libc++_shared.so: three exact pinned SDK prebuilts, no
  relink claim and no pretending they are built roles.

The role receipt binds every leaf's raw SHA and size, original/replay
response digest, input inventory digest, relocation record and linker
identity, strip command digest and pinned strip tool. Before-strip and
clean relink byte identities must be exactly equal. After-strip and SDK
prebuilt bytes must equal the independently supplied shipped identities;
ELF basic architecture/type is checked on actual stored binaries. No
normalization and no dynamic NEEDED-only substitute. File inventory is
exact; local absolute canonical root, ordinary file/link-count, parent
reparse/symlink, and held named/stat identity checks fail closed. Per-file,
per-reproduce and aggregate limits are fixed conservative development
bounds; increasing them needs review against real hosted disk measurements.

## Reproduce inventory

The uncompressed LLD TAR is read, never extracted. The proposed capture
uses fixed root reproduce/ and must retain response.txt and version.txt.
Every regular member is individually hashed; unknown, missing, duplicate,
case alias, parent-file alias, path escapes, symlink, hardlink, sparse and
other special objects are denied. Raw TAR block preflight requires exact
two-block end markers and zero-only trailing/member padding, rejects PAX
and other unsupported extension records, bounds GNU long-name records,
and compares the complete decoded census to raw logical names/types/sizes.
Each nonmetadata input is attributed to
an independently pinned source group or SDK component digest. Ordinary
GNU/BSD ar archives are read and hashed; thin archives are denied. Every
ordinary archive member is bound to its name, raw header offset, size,
hash and a declared selected/discarded/whole-archive category. Offsets
disambiguate same-name members. Metadata index/name-table entries are
not considered selectable objects. Unsupported actual tar/ar variants
fail closed; do not weaken the parser just to make a run pass.

## Deliberate limitations

This establishes stored byte and structural consistency only. Declared
selection categories are not independently inferred from map, why-extract,
trace, archive scan or DT_NEEDED. Those text roles and raw commands are
retained/hashed but not parsed for execution semantics here. Exact
response relocation and strip semantics must still be independently
proven, along with actual process identity, tool/SDK installation, source
object attribution, generated inputs, selected-member closure, held
native file identity, and separately controlled custody/retention.

No actual process, link closure, clean relink, full corresponding source,
complete notices, distribution rights, retention, release or dependency
switch is granted. All such flags are literal false in both required
receipt claims and result. A fixture that validates is NOT actual native
proof. Never upload SDK objects, raw reproduce TARs or commands to public
artifacts. This is a source milestone only, not an admission or licensing
decision. GPL and experimental LGPL results cannot be borrowed or mixed.
