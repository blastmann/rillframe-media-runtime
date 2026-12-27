# Windows Offline Staging, Archive Comparison, and Forward Source Staging

> **Archive note:** Offline verification prerequisites, reusable GNU ar / COFF
> comparison tooling, and forward source-staging experiments archived from the
> root [README.md](../../README.md). For current build paths, see
> [BUILDING.md](../../BUILDING.md) and [docs/README.md](../README.md).

## Explicit staged input manifest (offline-build prerequisite only)

[windows/staged_source_manifest.py](../../windows/staged_source_manifest.py)
records and verifies exact content of a caller-provided, isolated Linux staging
directory with only these three nonempty roles:

- `sources/`: materialized source inputs and source-side generated inputs
  explicitly chosen by the staging workflow;
- `recipes/`: actual recipe, patches, configuration, and assembly instructions
  explicitly staged for that build;
- `tools/`: materialized toolchain/runtime inputs explicitly staged for that
  build (not merely tool names or a container label).

For an already prepared local staging tree (no acquisition or build happens
here), capture a canonical manifest **outside** it:

```sh
python3 -B windows/staged_source_manifest.py capture /absolute/stage \
  --recipe-revision <exact-40-hex-label> > /absolute/review/staged-input.json
```

The review must pin the manifest SHA-256 independently. A later build lane can
then verify the same explicit tree against that trusted digest:

```sh
python3 -B windows/staged_source_manifest.py verify /absolute/stage \
  --manifest /absolute/review/staged-input.json \
  --sha256 <independently-reviewed-64-hex-digest>
```

Verification requires the exact canonical manifest and all staged relative
paths, directory/file modes, file lengths, and SHA-256, plus the exact text and
SHA-256 of internal relative symlinks. Missing/extra paths, unknown roles,
changed executable bits/bytes/link targets, dangling/cyclic/escaping links, VCS
metadata directories, hardlinks, special files, and nested mounts are refused.
The staging root and every named component are traversed through Linux
descriptor-relative no-follow opens, with opened/named identity and metadata
comparisons during reads and a second metadata pass. Each absolute ancestor
mount is preflighted against known mount records and independently checked
before further traversal. The namespace is not atomically locked. Linux
`O_PATH` anchors are classified before reopening the exact held inode through
`/proc/self/fd`; no device or special object is opened for payload I/O. A fixed
local mount allowlist excludes unknown/network filesystems. Bounds: 2 GiB/file,
16 GiB total regular files, 200,000 nodes, 64 MiB manifest, 64 levels, bounded
symlink names/hops/resolution, and 15-minute cooperative operation budget
checked between syscalls (not a hard-blocking kernel I/O timeout). No file is
executed or extracted by the tool, and output is stdout only.

A verified manifest means **these staged paths matched these reviewed bytes at
observation time**. No automatic source fetching, tool selection, package
installation, compiler, or linker invocation occurs. The recipe revision is an
explicit label, not verified against Git by this primitive; a later isolated
offline runner must prove the recipe identity, mount/retain the verified inputs
immutably through actual execution, bind the manifest digest to the observed
link/strip receipt, and prove actual tool invocations and relinkable outputs.
Separate provenance/licenses/component coverage review must establish that the
staged tree includes everything required. Capture or verify is not an atomic
filesystem snapshot, and no read-only build interval is claimed. Do not infer
complete corresponding source, actual binary correspondence, assembly, relink,
or release authorization from this receipt; all those flags remain explicitly
`false`.

This prerequisite does not replace the existing online [build.sh](../../build.sh)
path. It is a prerequisite for a future offline producer lane, not an option
that silently trusts or substitutes prebuilt materials for those actual inputs.

## Reusable exact GNU ar / ordinary AMD64 COFF comparison

The offline verification command is intentionally separate from the existing
selected-member linker-candidate intake and build workflows:

```sh
python3 -B windows/archive_compare.py \
  --left /absolute/new/raw/libz.a --left-sha256 <independently-pinned-64-hex> \
  --left-role raw_install \
  --right /absolute/new/post/libz.a --right-sha256 <independently-pinned-64-hex> \
  --right-role postprocess_install --historical-sha256 <optional-reference-64-hex>
```

[windows/archive_compare.py](../../windows/archive_compare.py) takes only
explicit Linux local regular files through the existing
held-descriptor/no-follow staged-input guard. It reads bounded bytes, checks
both caller-pinned exact SHA-256 digests, and never extracts members or invokes
archive/object tools. It supports ordinary GNU ar, including GNU 32/64-bit
symbol indexes and long-name tables, and regular AMD64 COFF objects. It
verifies member boundaries, numeric metadata, padding, index offsets, safe
basenames, file type, and basic COFF header, section, symbol, string, and
relocation structural ranges. Thin/BSD archives, unsafe names, nonregular
members, short import-object headers, PE images, bigobj, relocation-overflow
extensions, and malformed/trailing structures are out of scope and fail closed.
This is not a full linker/COFF semantic validator. Ordinary AMD64 COFF
import-thunk semantics (for example, objects using `.idata$` sections) are not
classified by this structural parser; the explicit classification flag remains
`false`.

The canonical JSON reports archive and member exact hashes, header and payload
offsets, archive timestamp/uid/gid/mode, COFF timestamp and
architecture/section metadata, regular member order, and per-occurrence diffs
(duplicate names are paired by occurrence, not guessed unique). A metadata-only
change is not an exact archive match. It does not normalize timestamps,
symbols, names, or any bytes. The optional historical reference is only a
caller-supplied digest equality observation; caller role labels and historical
provenance remain unverified. Full historical correspondence, source assembly,
toolchain source, link closure, relink, and release authorization remain
explicitly `false`, even when exact archives match. Limits are 128 MiB per
archive, 32 MiB per member, 16 MiB combined special metadata per archive, 4,096
regular members, and 32,768 aggregate COFF sections per archive, bounded
symbol/name parsing, 16 MiB receipt, and a shared 120-second cooperative
operation budget (not a hard kernel I/O timeout). No workflow trigger,
download, producer build, or release is added.

## Forward source staging for a future same-run candidate

The reusable [.github/workflows/fresh-ffbuild-source-stage.yml](../../.github/workflows/fresh-ffbuild-source-stage.yml)
has no direct push, PR, or manual trigger. A separately reviewed candidate
orchestrator can call it only from the approved
`feat/windows-link-evidence-20261226` producer ref in the same fresh manual
dispatch, supplying the same explicit candidate version. This initial group
acquires only `zlib`, `libiconv`, and `gnulib` from fixed public Git
commit/tree pairs, validates full tracked Git blobs and canonical root trees,
includes two exact pinned FFBuild recipes and the staging tools, and verifies a
bounded immutable staged source archive. It records the candidate version,
producer revision, ref, run ID and attempt, per-blob hashes, manifest digest,
and archive digest. The generated plain USTAR gzip is independently streamed
against every manifest path, type, mode, byte digest, and approved internal
symlink; no archive extraction or extended/hidden member is allowed. The
reusable job exposes the actual artifact ID/digest, name, and staged manifest
digest to a future caller. No previous proof/source artifact is consumed, no
historical digest comparison is made, and no source build or toolchain/image
acquisition runs in this stage.

The initial input group does not replace any `/opt/ffbuild` library and does
not change the existing candidate workflow. A future offline component build
must independently authenticate the exact same-run artifact ID, ZIP digest,
receipt/manifest, all archive entries, and recipe bytes before materializing a
read-only source stage; then bind actual fresh installed archive hashes and
toolchain/configuration to that input. Scale the staged groups, eliminate
opaque cached library inputs, validate actual final link/member provenance and
corresponding-source/notice/relink closure before introducing a Windows
promoter. This source-only scaffold is neither a complete source bundle nor
release authorization.

### Same-run source consumer gate (proof-only caller)

The reusable [.github/workflows/fresh-ffbuild-source-consumer.yml](../../.github/workflows/fresh-ffbuild-source-consumer.yml)
requires the caller to grant `contents:read` and `actions:read` and accepts
only exact outputs from the source-stage job in the same fresh manual candidate
run, matching candidate version, fixed producer branch, run ID/attempt, and
revision. It independently reads GitHub run/artifact metadata, checks actual
ZIP bytes against the digest, validates all six ZIP members, strict receipt and
source manifest, canonical Git trees, and all actual Git blob bytes, then
materializes the already validated USTAR archive under an owned temporary
directory. No archive extraction API is used; only explicit paths and verified
regular files are created, with safe internal symlinks last. The actual
materialized tree is reverified against the producer manifest. The proof CLI
emits only receipt metadata and discards the temporary source tree. The
separately registered manual source-stage proof caller
([fresh-ffbuild-source-stage-proof.yml](../../.github/workflows/fresh-ffbuild-source-stage-proof.yml))
sequences source and consumer jobs via exact artifact outputs in the same run.
The production/runtime workflow still does not invoke this consumer. It never
loads, executes, configures, compiles, or links any staged input.

For a future same-job offline component builder, `prepare_group` returns the
verified receipt and materializes the original-mode stage and its external
manifest in caller-owned scratch. The builder must independently inspect and
enforce a read-only guest bind plus network isolation and reverify the stage
before/after; no mount or build verification is claimed here. The source
artifact v2 includes original `libiconv` commit-body/shallow bytes captured
directly from the same actual depth-one Git fetch. The consumer verifies their
pinned Git object/tree and parent list, reconstructs authentic objects,
detached `HEAD`, and the tracked index on a separate owned local copy, runs
only local Git plumbing and diff checks with all external protocols, hooks,
templates, global config, and `textconv` disabled, and independently reverifies
the original stage. No `.git` metadata is added to the immutable input tree.
This local proof does not establish a network-isolated guest or any build; its
temporary index copy is discarded after the proof. No invented Git metadata,
previous-run proof artifact, or historical digest may substitute for the
original same-fetch input. A future offline `zlib` build must verify the exact
stage, toolchain, and recipe before actual configure/make/install/postprocess;
`libiconv` additionally needs this authentic index, then original autogen and
verified generated inputs inside a pinned, network-none read-only-stage guest.
Both must record fresh output identities and actual material use before
replacing any opaque FFBuild inputs.
