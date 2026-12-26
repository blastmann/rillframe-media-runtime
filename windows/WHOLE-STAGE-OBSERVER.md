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
recipes were inspected without executing a native build; the full original
Dockerfile generated on the hosted Linux runner has not yet been tested with
the observer. An unsupported actual graph must remain NOT_RUN rather than
relaxing the exact transformation.

Every stage receipt is written outside DESTPREFIX at its unique alias/ordinal.
Explicit disjoint alias-directory COPYs are appended after the original final
layer instructions, so the same final image carries the observed receipts.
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
