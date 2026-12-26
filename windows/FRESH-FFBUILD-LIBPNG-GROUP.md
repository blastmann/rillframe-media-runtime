# First dependent component: zlib -> libpng

This patch adds an explicit **inert** same-run source profile (base-libpng)
to the existing stage and consumer functions. Default base profile/receipt
shape/CLI behavior unchanged; no workflow or component execution yet.
The additional exact source is fetched by the existing bounded full Git tree
pipeline, not a prior artifact, mirror or opaque cached image source.

Pinned evidence:
- Original canonical HTTPS Git source https://github.com/glennrp/libpng.git,
  commit cd08bc1a156bbea2a981977936c7405d985a06f6, tree
  3137b85cd39507443a082b17cec1f0fa7ee13e13; official GitHub exact recursive
  tree nontruncated 604 entries, 4,445,450 tracked blob bytes, no gitlinks or
  symlinks. These metadata counts are observations, not acquired source.
  Earlier public direct-source proof batch4 successfully used this exact
  original URL with redirects disabled. Current GitHub repository metadata
  reports canonical pnggroup/libpng; original Git endpoint HEAD returned
  HTTP405, so no current transport success is claimed. If fresh original
  no-redirect fetch is refused, stop rather than substitute a mirror.
- FFBuild recipe scripts.d/25-libpng.sh at
  a205323295fe2ab7b3b7c459c73cd5b025fdce48, exact Git blob
  2445b12c55660036a1e6b749a77f78ea41811205, 726 bytes SHA256
  7535392dee42f8f6fa68031a349598681a8277c34c93f85772bee5ad44f7d5b9.
  Requires base and zlib. Original build segment: autogen, target configure
  static/PIC+host, CPPFLAGS += prefix include, make, install DESTDIR.
- Exact source configure.ac blob 70a713917224c2c18390efb1c34ee5987a88a321
  declares version **1.8.0.git**, not a stable release. Planned linked
  archive libpng18.a (prior actual selected map, 15 member records);
  actual future configure and installed inventory still NOT_RUN.
- Original autogen.sh blob 4ac8f4b9e5d9515f533f933e6de45741942d07ec
  SHA256 32ae5bbb27d8a14408e66e70129cf41cd8c052071837725ba4933a09375f1a41.
  It selects autoreconf when all 11 generated autotools files absent; exact
  pinned tree metadata shows all 11 absent. Therefore no synthetic Git
  metadata or substitute autogen argument should be needed by this script.
  Actual autoreconf, aclocal, autoconf, automake, libtoolize,
  make and target tool versions, executable hashes and generated path
  diffs still must be observed in the same offline guest; fail missing
  tools, no installs or network, no assumption generated files identical.

Minimal next integration:
1. One explicit caller build_libpng flag, default false. When true require
   build_zlib=true; first proof build_iconv=false. Select base-libpng
   in stage/consumer/zlib calls via fixed reviewed parameter/environment
   mapping (NOT by trusting a string in incoming artifact). Stage artifact
   name remains uniquely bound to current run/head/version. Explicit
   extended receipt v3 and exact four-source list; base consumer rejects
   extended archive and extended consumer rejects base archive.
2. zlib component uses the same exact extended stage output ID/digest,
   still masks the original image prefix with authenticated empty RO bind.
   Its accepted raw development prefix must bind the **same** extended
   stage identity, not an earlier run or the old base-only artifact.
3. libpng reusable job depends on stage AND zlib outputs. Authenticate
   exact two artifact ZIPs and the current run/head/ref/version/attempt via
   existing intake helpers. Reparse zlib artifact/receipt/prefix and verify
   raw libz.a SHA, headers and .pc, exact upstream stage binding. Materialize
   *only* that verified zlib prefix, bind it RO rprivate at /opt/ffbuild and
   verify host inspect + actual guest mountinfo, before/after content hash.
   Unlike zlib leaf mask, this profile requires nonempty exact zlib prefix;
   never layer over opaque image libraries. Private writable /work/install
   DESTDIR separate; unchanged source stage RO.
4. Copy whole libpng tree into owned /work, verify its exact staged path/
   mode/size/hash tree; do not execute code from immutable mount. Original
   recipe's audited ffbuild_dockerbuild segment only. Pin original target
   flags from actual pinned image, CPPFLAGS exact original addition, fixed
   PKG_CONFIG_LIBDIR/PATH, no network, same existing resources and bounded
   trace. Observe actual configure probes and chosen zlib include/library
   paths; link a minimal target probe with validated libpng18.a and raw
   libz.a if separately reviewed, inspect actual link inputs. No arbitrary
   untrusted recipe selection. Capture installed libpng raw archive/header/
   pkgconfig inventory using exact reviewed profile; no postprocess
   adoption or release/complete-toolchain/semantic-link claim.
5. Then parallel iconv-dependent libxml2/xz (require separately accepted
   iconv raw development prefix in same extended run). zlib->OpenSSL is
   higher record coverage but requires recursive source assembly; defer until
   prefix consumer and exact nested assembly are proven. Avoid dozens of
   isolated archive-only jobs; group independent leaves by shared stage.

## Staged-group and verified dependency seam
The next reviewed caller may set stage_libpng=true with build_zlib=true
and build_iconv=false. This only stages libpng and builds its same-run
zlib raw development prefix; libpng itself is not built. The separate
fresh_ffbuild_libpng_dependency module authenticates the exact zlib
component artifact (bounded 35 MiB ZIP), recomputes its complete accepted
receipt using exact checkout runner bytes, verifies its raw prefix and
source-stage witness against the independently verified current extended
source receipt, and materializes only that zlib prefix in a fresh owned
root. No opaque prefix fallback; no artifact-provided profile selection.
The two local Git executable observations may differ across hosted jobs,
but all actual source/index/stage identity fields must match. Downstream
RO mount, original libpng target recipe, output capture and link acceptance
remain separate actual proof work; no libpng build or release claim.

## Optional full component proof (NOT_RUN)
Set stage_libpng=true, build_zlib=true, build_iconv=false and build_libpng=true
to exercise the separate same-run libpng candidate job. The job independently
authenticates the source and zlib artifact identities, mounts only the verified
zlib development prefix at /opt/ffbuild read-only, copies and rehashes the exact
libpng source, then runs the pinned original static target recipe. The raw
libpng18.a and canonical development headers/pc are observations only. The
target probe links the actual raw libpng and zlib archive bytes, rehashed before
and after linking; the exact GNU BFD causal rows and actual LOAD paths must
match independently parsed archive members. No target execution, prefix adoption,
binary equivalence, full runtime/link/source/legal closure or release claim.
The existing defaults remain unchanged.
