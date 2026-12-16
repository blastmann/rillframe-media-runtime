# Experimental Windows MPV render receipt v1

This patch targets MPV 97f1d50712d2f1256a6a99a5031a91ba9804e65b,
as pinned by the Windows media recipe. It is deliberately not part of the
stable recipe yet. No extra decoder, capture, GPU readback or framebuffer
output is introduced; the producer returns small caller-owned metadata
beside the same D3D11 render submission.

In the independent build checkout, run git apply --check and apply
windows/mpv-render-receipt-v1.patch inside the pinned MPV input, then copy
windows/render-receipt-v1.h to MPV's video/out/rillframe_render_receipt.h
before running its existing Windows build. Include both tracked files in
the independent artifact source and patch inventory if adopted.

Only the caller can vouch that source bytes are known clear for this
generation. The simplest valid synthetic input is an immutable locally
generated MP4 with explicit BT.709 tags, validated H.264/AAC sample entries,
no encryption metadata, no redirect or fetched dependencies, and verified
fixture identity. Do not infer this from server labels, loopback or the
device texture format. The MPV render receipt binds producer-observed
fresh baseline SDR frame ID and actual D3D11 target pointer in the same
render invocation; the source generation and nonce are caller challenges,
not cryptographic claims or MPV source IDs. First-party consumption must
clear eligibility before source changes or target reuse, require exact
active generation, one-use nonce and current target, and discard after one
composite. A pinned stock binary leaves the caller-initialized receipt
unset. This is not a DRM bypass or an ordinary-media clear-provenance
mechanism.

Acceptance still needed: compile and exercise the patched Windows media
runtime with BT.709 and PQ/HLG synthetic clips, protected/unknown denial,
pause/seek/replacement/format-switch and redraw races, then optical on/off
pixel comparison against the same frame. The checked C ABI unit test uses
simulated producer calls only; it is not that GPU test.
