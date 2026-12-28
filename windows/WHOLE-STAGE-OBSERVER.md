# Same-run whole graph stage observer wiring

The stage ownership helper now has an exact BuildKit graph transformation and
stage-side receipt entry points in `whole_stage_observer.py`. The existing
producer workflow has one explicit default-false observed-mode flag, requiring
direct offline local review. It invokes only the fixed observed CLI; no
component-specific build is introduced. The default producer remains unchanged.

After the existing whole graph has generated/verified its original Dockerfile,
original and effective recipe records, and actual acquired source archives/
receipts, call `prepare_context(upstream, producer, original,
pinned_generated, recipes, sources, run)`. The `run` object is the same exact
producer revision, run ID, first attempt and version. The upstream checkout
must be the exact pinned recipe; the fixed observer modules must match the
producer commit's tracked bytes. This returns the transformed Dockerfile,
ordered descriptor plan, and a frozen observer-context receipt. It stages only
the bounded, hash-checked modules, descriptors and actual acquisition receipt
JSONs in a new isolated context subtree. It does not copy source cache
archives again. Verify the actual context and transformed Dockerfile digest
before invocation and use the existing no-network/no-cache graph build.

The transformation refuses unsupported original stage RUN syntax instead of
altering arbitrary shell commands. Each recognized RUN keeps its original
recipe/cache mounts and original `run_stage /stage.sh` command, and adds only
fixed default-read-only Docker BuildKit bind mounts for observer files. The
same RUN observes before and after the original install/strip/cleanup. The
outer shell retains the before-receipt digest and the after hook refuses a
changed receipt. Guest entry points require POSIX and the actual fixed win64
LGPL stage environment (including `/opt/ffdest/opt/ffbuild`, stage name and
recipe path); no custom paths, phase commands or credentials enter the shell.
Both boundaries recheck actual mounted recipe/cache/receipt identities and the
fixed observer module index. This intentionally preserves both cache hashes
and observed output hashes rather than assuming unchanged metadata means
unchanged bytes. No separate build or per-library Docker run is added.

The exact pinned upstream source includes two extra recipe mount overrides
(`scripts.d/50-aom.sh` and `scripts.d/50-libaribb24.sh`). The transformation
allows only their exact `patches/aom` or `patches/aribb24` → `/patches` mounts;
the descriptor binds the actual complete tracked patch-tree blobs, modes,
sizes and SHA-256s, and the guest rechecks the mounted patch-tree membership
and bytes before and after. Other extra patch mounts are refused. These source
recipes were inspected without executing a local native build. The previously
observed hosted graph has executed the original stage commands and reached
image export. An unsupported actual graph must remain NOT_RUN rather than
relaxing the exact transformation.

Every stage receipt is written outside DESTPREFIX at its unique alias/ordinal.
The transformed graph assembles the disjoint alias-directory COPYs in a fixed
scratch stage immediately before the original anonymous final FROM. One regular
COPY transfers that merged tree to the same final image after the original
prefix/toolchain/native-tool COPYs and ENV instructions. The original graph,
stage descriptor ordering, runtime compiler/environment and image ID checks are
not replaced. The scratch stage is not the final image and has no inherited
compiler or prefix. All individual receipt bytes and membership still have to
pass the existing actual-container inventory and copy-out checks.
After the actual graph finishes, call `verify_context()` with the original
frozen context receipt to recheck its exact membership and hashes. Bind the
copy-out to the actual created final image identity and keep it in owned local
scratch; `collect_receipts()` accepts only the exact alias/ordinal file set,
rehashes each canonical receipt, checks the plan/run identities and re-derives
the stage deltas. Raw receipts are not uploaded. `whole_stage_provenance.resolve()` then
accepts those receipts and the actual same-run base/before/after prefix
inventories and post-test linked-material receipt. Custom root COPY scope
(e.g. the pinned mingw overlay) remains explicitly unresolved unless actually
measured; no unique source ownership is claimed from an unobserved overlap.

The module-provenance, patch-tree, before/after and receipt tests use actual tiny
local Git/file fixtures and an exact synthetic graph. This is a source-only
integration seam, not a successful hosted invocation or an actual linked
corresponding-source/notice/relink proof. The explicit observed mode integrates
with the existing same-run local handoff, retaining the exact receipts in owned
scratch and emitting only bounded digests/counts in the existing metadata JSON.
Durable external raw retention requires separately authorized storage. Existing public candidate and formal release permissions
remain unchanged. Do not activate raw artifact uploads merely to obtain
evidence. No release or lock update is performed by this helper.

## Hosted image export interruption (December 27, 2026)

Run 52004820624 (0.5.5) completed the previously observed image export in
0.7 seconds and then failed an independently diagnosed runtime compile step.
Run 52014237381 (0.5.6) completed all 74 final COPY operations but was canceled
129 seconds into `exporting layers`. Run 52026188612 (0.5.7) completed the same
74 operations but terminated with exit 143 about 142 seconds into that export.
Neither latter run reached the final offline runtime, and neither produced a
candidate artifact. Exit 143 is consistent with SIGTERM, not by itself proof
of who caused it, resource exhaustion, or a compiler defect. Logs contain no
OOM, disk-full or configured timeout indication. All three used the same hosted
runner version/image, with different regions.

Consolidating the 71 observed receipt directories changes the final image
filesystem COPY count on that graph from 74 to 4, while keeping evidence
membership and original compiler overlays intact. This is a targeted exporter
workload reduction, not a confirmed fix until the hosted run completes. The
existing no-cache, no-network `--load` build and exact final image config
identity are preserved, including native-toolchain environment/contents.
Exporting only `/opt/ffbuild` would lose the `/opt/mingw` root overlay,
`/usr/bin/glslc`, and final environment. A new BuildKit execution boundary or
flattened filesystem reconstruction would require separate review; neither is
introduced here.

The original graph/build command now emits `RF_WHOLE_GRAPH_RESOURCE` from a
bounded fixed-schema host observer at start, every 15 seconds and on ordinary
exit. Numeric filesystem availability/inodes, host memory and root-cgroup
memory/event counters are advisory, not per-build attribution or a kill
threshold. Conventions for the Docker filesystem and unavailable values are
explicit; no host paths, environment variables or raw file contents enter the
heartbeat. A hard runner termination may prevent a final sample. There is no
new retry loop, artifact, publication path, or release authorization.

## Actual 0.5.8 and exact root-copy scope witness

The 0.5.8 observed offline run 52039496252 completed the same 93 stages /
90 source caches and 71 alias receipt directories. Actual final COPY count
was four; the image export completed in 0.6 seconds and the subsequent
offline runtime compile exited 0. Metadata artifact 17950228994 is the only
published artifact. Its observer classified 100 matching fresh prefix
materials as `unresolved_custom_prefix_copy_scope` because the exact graph
contains these two ordered root copies:

- `COPY --link --from=mingw /opt/mingw/. /` in `combine-layer`;
- `COPY --link --from=combine-layer /opt/mingw/. /` in the final image.

Observe both exact source snapshots in the existing graph. Only when the
original validated graph has the exact SHA-256
`d67007030e178ea327b60f03014c95d306a3f42d51a67aad25371a8e2f26e79a` and
contains the two operations in those ordered destinations, create two separate
witness stages from the original pinned base. This pin is the independently
reproduced original generator output and the actual 0.5.8 receipt's original
graph digest. It covers the complete instruction stream, including the 73
ordered combine COPYs and three final COPYs followed by the six-field
FF_CONFIGURE/FF_CFLAGS/FF_CXXFLAGS/FF_LDFLAGS/FF_LDEXEFLAGS/FF_LIBS ENV
continuation. Any changed instruction (including injected RUN or ENV, base
alias mutation, altered ENV continuation or changed COPY order) remains
unresolved even if the root COPY text matches. No future graph is admitted
solely on the root COPY list. Each uses a fixed readonly BuildKit bind of its *entire source stage
root*, not a bind of the `/opt/mingw` child. This preserves visibility of any
alias at `/opt` or `/opt/mingw` before observing the copied overlay's `opt`
ancestor and `ffbuild` leaf. The guest requires the source mount-table entry
to be readonly, unshadowed and unambiguous. Only literal relevant whiteout
markers and overlay xattrs are considered; unrelated symlinks are not followed
or treated as prefix replacement. Unknown/aliased/special ancestors, relevant
whiteouts, possible opaque/redirect markers and present prefix entries remain
unresolved. The `/usr/bin/glslc` COPY is lexically disjoint under the original
`COPY --link` contract, and is unchanged.

Each witness runs outside the source/destination root overlays and binds the
operation ordinal, exact source/destination, original graph and descriptor
digest, producer/attempt/version identity and fixed observer module digest.
Their two tiny receipt files join the existing scratch bundle, so the actual
final image still has four COPYs and no additional RUNs. Exact final receipt
membership, readonly image reader, copied bytes, collection digest and staged
source/notice recomputation include both receipts. A missing/changed witness
fails the new supported observed path; unknown operations outside the exact
shape keep their original unresolved classification. When both observations
prove disjointness the existing stage-delta rule can classify matching bytes;
if either does not, retain the unresolved override. Both original operations
and new scope digest/disjoint count remain in the resolution. No source,
notice, selected occurrence, link closure, relink, redistribution, release or
consumer lock permission flag changes to true. Actual hosted witness build
remains NOT_RUN until this revision is reviewed and executed.

## Final prefix ownership for the actual clean relink guest

Normal candidate run `52189189970` / job `161384621765` (producer
`d3858deb0c7505169a6f904b1859a01205dc271a`) built the whole graph in
2,773 seconds and the direct runtime exited 0. During clean SDK prefix
concealment it failed with `PermissionError` moving
`/opt/ffbuild/include/AMF` to the hidden sibling's `include/AMF`.
The same run's acquisition executes with UID/GID 1001:1001, writes
its stage TAR with original ownership, and the AMF root stage extracts
that TAR and moves `amf/public/include` into the prefix without an owner
normalization. The direct guest has UID/GID 0 and `--cap-drop ALL`.
A foreign-owned 0755 directory requires write access to move across parents
in that boundary. This is a source- and log-supported cause, not a measured
UID/mode from the failed guest; actual values were not printed.

Normalize UID/GID to numeric `0:0` in the existing single anonymous final
`COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX` only.
This deterministic transform applies only to the exact independently
reviewed original graph SHA above, with the two ordered root COPY witnesses
unchanged. The original/pinned generated graph and all intermediate stage
paths, artifact bytes and material receipts remain unchanged, and the
actual instrumented graph digest records the exact new COPY. There is no
new layer, RUN, source archive modification, or added guest capability.
No mode normalization is requested; the guest checks all ordinary prefix
directories are UID/GID 0 and owner-rwx before retained reconstruction and
again before actual concealment. Aliases are not followed, incorrect modes,
foreign owners, special/cross-device entries or scan/size errors fail closed.
Existing exact relocation/rollback, source absence, restored prefix
inventory, clean linker input, modified runtime decode and artifact gates
remain mandatory. The bounded local tests prove graph transformation and
owner/mode acceptance; the next hosted image must demonstrate actual
prefix ownership and real SDK relink before publication.
