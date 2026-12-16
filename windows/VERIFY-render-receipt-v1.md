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
