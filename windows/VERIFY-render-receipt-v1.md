# Isolated cross-build and native verification plan (not dispatched)

1. Use an already-provisioned disposable runner with access to the existing
   recipe image by its exact digest:
   ghcr.io/ffmpeg-builds/ffmpeg-builds/win64-lgpl@sha256:f6f70ebcec494c03999e923bd10755e359c7f33d43c7df827e9655a2dc809128
   Use the stock Windows recipe on commit 7ce3702 or its reviewed successor.
   A disposable task copy may add these commands immediately after 'cd mpv'
   and before its existing dependency fetch/configuration:

       git apply --check "$root/windows/mpv-render-receipt-v1.patch"
       git apply "$root/windows/mpv-render-receipt-v1.patch"
       install -m 644 "$root/windows/render-receipt-v1.h" video/out/rillframe_render_receipt.h

   Keep all current upstream pins, locked Windows x64 target and LGPL gates.
   For traceability retain the tracked patch and its hash, header hash, runner
   digest and output DLL hash. No tags, Release, upload step or write token
   needed for an isolated workstation cross-build. Do not overwrite the
   staged production DLL. Keep the compiled evaluation DLL in the one-off
   build root for native tests. Nightly troubleshooting is not a substitute
   for compiling the exact patch.

2. On the Windows verification machine compile the no-window test against
   the exact pinned headers:

       cl /nologo /std:c11 /W3 /I work\mpv\include /Fo:work\probe-d3d11.obj /Fe:work\probe-d3d11.exe windows\probe-d3d11-receipt-v1.c d3d11.lib

   Run one invocation for each of these lanes, passing absolute DLL and
   clip paths plus the mode:
   * Stock pinned DLL, local synthetic clip, stock: draw and advance,
     no receipt, invalid target rejected.
   * Candidate DLL, immutable audited explicit 709 MP4, clear-sdr: draw
     and advance, nonzero receipt with monotonically increasing frame IDs,
     matched source-generation/nonce/actual target, invalid target rejected.
   * Candidate DLL, immutable audited explicit PQ and HLG clips separately,
     clear-hdr: decode and advance but no receipt.
   * Candidate DLL, same immutable 709 clip but deliberately no provenance,
     unknown: draw and advance but no receipt.

   Then add and execute pause/stale/redraw, seek, source replacement and
   SDR-to-HDR reconfigure tests against the actual patched engine. The
   existing probe does not exercise all those transitions. Validate the
   visible optical on/off region separately at the integrated app boundary.

Local readiness checked: Docker CLI present but engine offline; no existing
podman/nerdctl/ctr/buildah/proot/runc/crun or local OCI cache found in the
selected Windows/Ubuntu paths; direct read-only registry HEAD received HTTP
401 and no credentials were requested. Existing WSL lacks cross compiler,
Meson and pinned media dependencies. MSVC can run the standalone probe; it
cannot replace the recipe's controlled MinGW cross-build. No test workflow
or dependency artifact was dispatched, uploaded or published.

Single prerequisite: provide access to one already-provisioned ephemeral
runner with the exact pinned image and a private way to transfer an
evaluation DLL back to Windows for local testing. No desktop setup change
or public release is needed. A public Actions job with no artifact upload
can prove compilation independently, but does not make that DLL available
for the native D3D11 pass.

## Evaluation-only runner replacement

The first Actions run 49683908412 stopped before any compilation because the
old digest above returned MANIFEST_UNKNOWN. A direct read from the official
registry reproduced HTTP 404. The official latest index resolved at the
time of this check to 3369186192a129982ee55ab44a8c4d0225817513ca90f58ad449127716c804ff
and listed exactly one linux/amd64 child manifest:
sha256:9f9b96591eaf314b896a72b244d7454c2610fa146295370e67a231edcb593282.
That exact child manifest is pinned for this evaluation branch only. The
registry also served its config
sha256:9f1566a93a361e3307ee4d0c6b406d09b1899c7c3fb52c0fcb8dfb87210acbaf:
Ubuntu 26.04, x86_64-w64-mingw32 GCC, x86_64-pc-windows-gnu Rust target,
and VARIANT=lgpl. This is same publisher/variant/target, not proof of a
byte-identical toolchain to the removed digest. The pinned MPV and FFmpeg
sources and acceptance/license checks are unchanged. This cannot
reproduce the previous production DLL byte-for-byte and is not a
production pin change.

## Diagnostic follow-up for the compiled but non-affirmative backend

The exact v1 DLL from run 49685191285 compiled and entered the private
same-submit hook, as proved by resetting preseeded receipt output even
on an invalid target (stock leaves those words untouched). Two moving
clear SDR fixtures still yielded zero receipts. Keep all eligibility
conditions. This optional incremental patch, applied **after** the v1
patch, only writes a reason bitmask when requested by the evaluation
probe. No ABI interpretation or grant changes. It is not in the current
downloaded DLL. Probe shows which criteria appeared on any/all
successful render calls:

- 0 request recognized and clear caller proof;
- 1 stable (not paused, resetting or reconfiguring);
- 2 queued new frame; 3 not redraw/repeat/still;
- 4 no display-sync interpolation; 5 single frame in queue;
- 6 decoded image present; 7 original BT.709 primaries;
- 8 original BT.1886 transfer; 9 original BT.709 matrix;
- 10-12 effective primaries, transfer and matrix likewise;
- 13 no Dolby Vision metadata; 14 renderer succeeded; 15 D3D target present.

Do not infer source or frame eligibility from diagnostics, aggregate masks
or asynchronous player properties. Use the native receipt only when it
actually validates the current frame and target under the agreed proof.

Latest hosted baseline interpretation (run 49696567154): on tagged clear SDR
only bit 1 (stable lifecycle) and bit 5 (single queue entry) varied; all other
known/provenance/render checks held, no draw accepted. MPV can retain normal
decode lookahead with interpolation disabled. The new incremental patch
checks every lookahead member for the same complete frame parameters and
explicit original/effective BT.709 SDR; it still rejects HDR, unknown,
mixed format, paused/redraw/reconfig/reset, or missing caller provenance.
Bit 5 now means homogeneous fully qualified queue, not queue length one.
A per-draw mask is printed so disjoint successful checks cannot be confused
with one valid render. Do not use this revision until native tests pass.
