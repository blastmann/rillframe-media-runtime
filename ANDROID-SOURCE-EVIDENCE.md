# Whole Android candidate source and link observation

This adds evidence to the existing versioned full Android producer only. No
new workflow, component rebuild or repository; the same three ABI build and
runtime package remain. Legacy standalone build behavior stays unchanged.
No actual hosted execution or distribution approval is asserted by this patch.

The checked Android 0.4.0 candidate (run 51948832688 / job 160615925475,
artifact 17913516077, exact original ZIP SHA-256
`bef137e9889bbb5aae5a5338d4786dd3f7075920a3b9095fa502291171da55d3`) has 30
native libraries, 16 source archive observations, and 19 top-level notice
files covering only 13 source groups. It is byte-verified, not a formal
release. The missing source-group notices are gas-preprocessor, Lua, and
libunibreak. The pinned upstream libunibreak tag has British-spelling root
`LICENCE` (Git blob `6b4137ca2158ffb57a112d54726dd11b6a2a06db`), the exact
pinned gas-preprocessor script contains its embedded notice, and the Lua
archive's `doc/readme.html` is an embedded notice candidate. Actual future
source archive paths and bytes are validated at build time; missing paths
fail closed. Candidate notice observations are not legal determinations.

The exact upstream Android build recipe at pinned mpv-android revision
`fdf74f6830c47dbaa8a22ac79726e8303f1db5af` uses static dependencies and
shared FFmpeg/mpv. Its FFmpeg script explicitly passes `--enable-gpl` and
`--enable-version3`; actual previous candidate peer-reviewed configuration
confirms GPLv3. Do not infer LGPL-only redistribution rights from the Windows
variant or assume that packaging shared objects resolves static dependency
obligations. Actual license policy and source/relink rights review is separate.

## Evidence captured before, during and after the existing full build

- Each exact versioned source group is recorded before build, with original
  raw archive size/SHA and independently reconstructed logical TAR inventory
  (regular file content SHA/size/executable bit, directories, componentwise
  resolution of the complete internal symlink graph (no escapes, forbidden
  Git aliases, cycles or arbitrary dangling links), bounded hardlink projection). Release archives receive
  bounded preflight before original extraction, then exact extracted tree
  comparison. Git sources are archived before modification, their raw tracked
  file content and symlink blob hashes checked against the pinned HEAD/tree
  listing; recursive submodule gitlinks must match child raw commit identity
  and reconstructed tree. No new checkout download, source substitutions,
  archive extraction by the verifier, or component-specific builds. Existing
  unmodified original mpv-android source archive plus exact declared patch
  and actual applied diff retain the intentionally modified source separately.
  One exact upstream generated-output exception is bound to mpv-android
  commit `fdf74f6830c47dbaa8a22ac79726e8303f1db5af`: the tracked
  `app/src/main/jniLibs` symlink is the five-byte target `libs/` (Git blob
  `2f36f26d381a244aea335c0a8fa6f6d3c6ea5c38`), while `app/src/main/libs`
  is absent from its original source tree and created by ndk-build. Actual
  run 51953086436 failed early on this intentional dangling link. Only this
  exact pinned link itself may end at that absent terminal directory; alias
  traversal through it and all other dangling, escaping, cyclic or `.git`
  paths still refuse. After ndk-build, the target and all three ABI directories
  must be ordinary internal directories and the link must resolve to that
  exact target immediately before packaging, then again before and after the
  30-library dynamic observation (same directory/link physical identities).
  `source-evidence.json` binds the 16 source inventory hashes and recursive Git
  identities; actual raw archive contents are retained as before. The Git
  objects themselves are not separately published.
- Collect bounded recursive named notice candidates in all 16 source groups
  (license/licence/copying/copyright/notice), including the explicit embedded
  notice candidates. Original paths and byte SHA/size accompany the flattened
  unique output names. Source tree inventory is authoritative; no outside-tree
  read or claiming all embedded/third-party notices are found. Unknown or
  missing group notices fail; no synthetic notice substitution. Existing cap
  of 256 notice files and 32 MiB remains; an actual excess requires review.
- Preserve actual generated per-ABI crossfile, FFmpeg config.mak and Meson
  configuration metadata; capture the configured mpv Ninja command graph
  without running another build. This is configured graph evidence, **not**
  proof of every executed link invocation. Capture actual final 30 native
  libraries' dynamic `NEEDED` observations and bind each observation to the
  exact packaged library SHA. The source archives, notice candidates, patches,
  generated evidence files and native hash correspondence are rechecked after
  the build before the existing candidate manifest and outer checksums.
- Fixed group/file/entry/decompression and generated-command caps, with source
  path depth and implicit ancestor counts enforced before accumulation. Git
  metadata commands use fixed pinned source repositories, a timeout and a
  post-capture size check (not a pre-allocation streaming cap); no compiled
  caches or additional release publication. The whole runtime producer's
  existing immutable source cache key incorporates the changed recipe, so
  earlier cache entries are not assumed valid by a broad prefix. Existing
  candidate manifest schema remains unchanged; new evidence sidecars are
  covered by the exact outer `SHA256SUMS` and source-archive/artifact identity.

**Remaining separate gates:** actual candidate CI run and independent review,
complete corresponding source (including native/SDK/toolchain/generated inputs
and complete embedded notice interpretation), explicit license/distribution
rights review, actual executed static link/archive membership and relink
materials (configured command graph and dynamic dependencies alone are not
sufficient), real runtime acceptance, and independent release promotion. The
original buildall script already sets Meson `wrap_mode = 'nodownload'` and
refuses absent deps, but this is not full actual build network isolation or
complete toolchain provenance. All release/right/source-completeness/actual
link/relink booleans stay false. No Rillframe lock change from this candidate.

The declared historical JNI patch now includes the additive track snapshot API and exact three patched upstream paths (event.cpp, globals.h, main.cpp). Its full applied diff and declared patch are bound by the unchanged evidence digest fields.
