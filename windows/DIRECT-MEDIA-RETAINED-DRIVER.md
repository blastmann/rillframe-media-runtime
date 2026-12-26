# Retained same-run materialization proof (explicit opt-in)

The existing metadata-only review workflow is unchanged by default. The new
mutually exclusive materialize_retained input reacquires the five exact direct
material partitions and retains their actual bytes only in owned hosted scratch.
No historical metadata receipt is accepted as source bytes. The existing v2
255-crate, four-chunk and source hash/physical manifest gates remain active.
No raw archive, source tree, Git object, Cargo metadata, or binary is uploaded.

The producer checkout itself is not mounted: exact tracked blobs are copied
into a bounded manifest (32 MiB, 1024 files, no links), with an exact derived tools
marker binding the tracked driver digest, producer revision and tree. All
three manifest roles remain nonempty; the guest rederives marker and exact
file/ancestor-directory set. Git SHA-1 tree, authentic
original commit/shallow boundary are checked, and the actual guest reconstructs
a detached shallow index and verifies Git fsck and tracked/cached quiet diffs.
Eight pinned direct worktrees, the exact wrap/packagecache and C++ extraction,
and v2 vendor directory checksum manifests are then independently reconstructed
from the retained read-only roots. Runner and adapter are exact small-tree
material tables; runner bytes come from the verified producer snapshot.

The host pulls only the existing exact pinned Linux/amd64 OCI image digest
and checks its image config and size. Docker must be newly created, nonroot,
network none, readonly root, no writable host binds, all capabilities dropped,
no-new-privileges, fixed CPU2, memory/swap4GiB, PIDs128, /dev/shm16MiB, fixed
RO-bind list and tmpfs /work 2GiB, /tmp64MiB, /out32MiB. Physical root dev/inode/
mode and held path identities are compared host to guest, rechecked through
the run, guest mount table must show readonly exact roots and no nested mounts,
and actual content manifests are recomputed before and after. A separate empty
RO /opt/ffbuild mask prevents the opaque image prefix from acting as proof.
Host acquisition uses the previous per-partition limits, retained cap and
workflow 110-minute outer deadline; owned Docker execution is time-bounded,
cleanup uses only the exact owned container ID. Guest commands reuse private
PID1 process-group drain and kernel tmpfs allocation checks; ordinary file
copy loops use live allocation/deadline checks, with complete logical scan at
the final quiet boundary (not continuous logical-byte verification).

Optionally verify_cargo_metadata explicitly requests one direct fixed-image
Cargo metadata --locked --offline --format-version 1 invocation in the exact
reconstructed subrandr workspace. Direct stable toolchain Cargo/rustc binaries
must already exist in the immutable image; no rustup shim, installation or
other tool fallback. The target directory-source config is generated from exact
adapter bytes; only official lock registry package identities and local
workspace paths are accepted, lock unchanged, tool/output hashes and counts
retained, no package list or metadata raw output. Missing fixed executable or
failed metadata refuses the requested proof. Default false is NOT_RUN. This
does not invoke a target compiler/linker/build script or start a release;
metadata may make Cargo's normal rustc configuration queries. Actual tool
availability in this image is unverified.

Only one canonical sanitized JSON <=64 KiB is uploaded on full success,
after all owned retention and guest contexts have ended. Exact producer and
direct index receipts, v2 vendor chunk counters/digests, adapter/receipt hashes,
host boundary, actual guest binding and monitor are reported. No raw logs or
paths are exposed; fixed phase breadcrumbs only. Source completeness, FFBuild
prefix readiness, target build/link, notice rights, relink, release and raw
material upload remain false. An actual target build is a later separate gate.
This source patch has not been dispatched and has no release or consumer pin.
