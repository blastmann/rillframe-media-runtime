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

## Executable ordinary relink SDK and representative replacement

The source companion supplies `rebuild/sdk/`: the exact ordinary non-system
linked archives and application object inputs; portable normalized original
driver arguments (no raw link map/RSP or host paths); the actual bounded
generated FFmpeg headers; exact served source-member dependency identities;
and public pinned cross-toolchain inputs and hashes. The ordinary uncombined
library index references the SDK archive paths rather than duplicating them.

In the same isolated candidate job the SDK reconstructs the required version.c
source/header dependency closure from the exact served FFmpeg archive and SDK
generated headers, recompiles a harmless version/config marker and substitutes
the resulting object into the ordinary libavutil archive. It executes the
portable actual link driver using only SDK ordinary inputs and the pinned
public toolchain. Both original WORK/mpv and original /opt/ffbuild are
physically hidden during this test. The actual clean GNU map must resolve
exactly the original ordinary and pinned toolchain inputs, with the one
modified archive, and no fallback. The original DLL and the modified clean
SDK DLL are dynamically loaded with the same public libmpv API version,
checked for expected marker absence/presence and decode a synthetic PCM
fixture to EOF. The original package remains immutable and the modified
test DLL is never distributed.

A recipient may independently reconstruct in a new output root using the
producer source TAR's `windows/relink_sdk.py` and module closure. Extract
the ordinary source ZIP parts into a common root and the matching runtime
ZIP's `sources/ffmpeg.tar.gz`. Run in the documented exact public pinned
base toolchain (the base OCI digest is in the SDK plan). For a modified
served FFmpeg version.c:

    python3 -B windows/relink_sdk.py \
      --sdk /served/rebuild/sdk \
      --ffmpeg-source /served-runtime/sources/ffmpeg.tar.gz \
      --version-source /modified/version.c --work /output/relink

For another independently rebuilt ordinary static archive, use its exact
`inputs/...` key and the replacement library (see uncombined/index.json):

    python3 -B windows/relink_sdk.py \
      --sdk /served/rebuild/sdk \
      --ffmpeg-source /served-runtime/sources/ffmpeg.tar.gz \
      --replacement-archive /modified/libgmp.a \
      --archive-key inputs/prefix/lib/libgmp.a --work /output/relink

The reconstruction validates every supplied SDK input and toolchain hash.
The output is the replacement libmpv-2.dll, not a signed Store package.
The included effective source/recipe material provides each component's
ordinary source-build route for independently rebuilding its library.

Candidate proof is a representative **clean SDK relink** from the served
source member and exact supplied non-system objects/libraries, no original
build/prefix fallback. It does not establish a full clean rebuild of every
source component from the entire companion alone, every possible library
replacement, exact base toolchain source provenance, patent rights, or
application/Store installation rights. Required source/notice/relink scope
and actual linked component roles require independent review before public
distribution.
