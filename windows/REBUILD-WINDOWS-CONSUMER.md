# Windows libmpv corresponding-source and replacement route (candidate)

The ordinary runtime ZIP contains exact original MPV and FFmpeg source TARs,
FFmpeg patch/config, build recipe revision and project/dependency notices.
The source companion includes the selected public graph origins and exact
source/cache member identities, effective recipe scripts, pinned direct
source/lock data, materialized public source TARs, original/effective patches,
same-run ordinary uncombined LGPL static library archives and notice index.
No host paths, raw link maps, scratch trees or test DLL are released.

## Source and build inputs

- Producer: checkout the revision in runtime `build/recipe.txt` from
  https://github.com/blastmann/rillframe-media-runtime.
- FFBuild: checkout the exact commit a205323295fe2ab7b3b7c459c73cd5b025fdce48
  from https://github.com/FFmpeg-Builds/FFmpeg-Builds. The source companion
  `recipe/Dockerfile` records the reviewed pinned base and stage graph,
  `recipe/scripts.d/` records effective selected stage recipes and
  `original-graph.Dockerfile` records the original graph. Apply these
  reviewed effective recipes to the pinned checkout.
- Each selected stage's source TAR identity, public root/commit or source
  revision, verified omitted scope and notice locator is recorded in
  `source-companion-index.json` / `licenses/third-party/index.json`.
  Where source tools require Git/SVN administrative metadata, obtain it
  from the exact public locator, not an arbitrary moving branch. The source
  files themselves are supplied; regenerate known Autotools output using the
  original `autoreconf` recipe and matching source/build tools.
- The direct producer's exact MPV, FFmpeg and auxiliary source manifests,
  source TARs, patches and offline adapter recipe are retained in `direct/`
  and `producer/`. Use the pinned cross toolchain described by the
  toolchain notice/identity receipt to build the dependency prefix and
  the producer's `build.sh` / recorded offline adapter. A source user can
  modify the LGPL component at this point and rerun those build/link targets.

## Representative tested replacement

In the same isolated candidate build, after original runtime output and
inputs were staged immutably, the producer verifies that the served FFmpeg
TAR's `libavutil/version.c` exactly matches the configured source. It
adds a harmless version/config marker to those served file bytes, then runs:

    make -j4 libavutil/libavutil.a
    # Install that archive to the configured FFBuild prefix's lib/libavutil.a.
    ninja -C build libmpv-2.dll

The original DLL and modified DLL are each dynamically loaded by the
included C smoke harness, using their actual public libmpv header.
Both must have the same API version, decode the synthetic PCM fixture to
EOF, and return the expected marker absence/presence. The original
candidate bytes remain unchanged. The modified DLL is never distributed.
The exact test inputs/outcome are in `rebuild/relink-smoke.json` and the
source of the smoke test is in the producer source TAR.

This is a representative same-run archive replacement/relink using the served
modified source member and the original configured build. It is not proof
of a complete clean rebuild from the served companion alone, every possible
library replacement, exact base toolchain build provenance, patent rights,
or any particular application/Store installation route. Do not construe
this candidate documentation as independent legal clearance. Required
corresponding source, notice and relink scope must be reviewed before any
public distribution.
