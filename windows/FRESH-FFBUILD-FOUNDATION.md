# Same-run four-component foundation candidate (source-only wiring)

Opt in only on the existing reviewed proof branch, first attempt, with
`candidate_version=0.2.6`, `foundation=true`, and the seven legacy
stage/build/capture switches all false. Other input combinations are refused.
Legacy base/base-libpng/base-xz profiles and default request remain unchanged.
No changes to the production Windows runtime workflow or release gate.

One source artifact now binds the five fixed Git trees and four exact existing
recipes. The existing aggregate stage limits (384 MiB raw / 192 MiB artifact /
1 GiB owned scratch / 60,000 blobs) and guest isolation and process-drain caps
are unchanged; if the combined fixed input does not fit, the run refuses. Zlib
and iconv build in parallel; libpng needs zlib, XZ needs zlib+iconv, then the
foundation job requires successful independent stage intake and all four jobs.
Every producer and aggregator checks current exact run/attempt/revision/ref,
source stage ID+ZIP SHA+manifest SHA; the four producer artifact IDs and source
ID are distinct, and their literal names/digests are checked through official
same-run artifact intake. No older artifact or opaque prefix fallback.

The final job independently reconstructs the zlib and iconv receipts and both
dependent base-prefix witnesses. It revalidates libpng and XZ guest records,
original source/recipe and tools, exact dependency receipts, OCI and bounded
container manifests, raw archive bytes, and recomputes both full candidate
receipts from actual archive members. Libpng contributes its five already
observed canonical regular files; relative install aliases are still excluded
and none are synthesized. The combined prefix contains only 31 fixed canonical
files (assuming current exact profiles) and rejects all collisions, even on
case-folded names. Combined payload retains the existing 16 MiB bound. It is
materialized in an owned temporary root, rehashed and emitted as deterministic
USTAR plus canonical manifest and receipt, only the three literal files uploaded.
The final receipt binds all four producer IDs, ZIP hashes, exact validated
receipt and per-component prefix manifest hashes, raw archive hashes, and the
final source-stage and material witnesses. No target build or execution occurs
in the aggregator; no claim of complete source, legal/notice, runtime, relink,
release or link closure. Any future downstream recipe requiring libpng aliases
must prove and explicitly admit those aliases separately.

First actual CI proof is NOT_RUN. Source-only fixtures cover same-run/role
mismatch, malformed ZIPs, raw material tamper, canonical four-way merge,
strict container dependency identity, exact iconv mask and fixed caller DAG.
The intended next layer should consume this exact same-run foundation artifact,
not prior independent proof artifacts or historical archive identities.
