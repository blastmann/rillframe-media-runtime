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

## No-window native check

Compile windows/probe-d3d11-receipt-v1.c with MSVC /std:c11 and the pinned
MPV include directory, link d3d11.lib, and invoke with absolute paths to the
candidate DLL and an isolated clip, followed by stock, clear-sdr, clear-hdr or unknown.
The probe uses libmpv/Direct3D11 with a private BGRA texture and null audio.
Stock pinned DLL: 16 submitted draws, 0 receipts, playback advanced to
0.583s. A valid cleared, tagged synthetic clip and a patched binary are
needed for the clear-sdr pass; stock is purposely negative.

## Ordinary-source provenance owner

The Rillframe playback proxy authenticates/bounds a resource URL and its
Jellyfin item/media source. That is not provenance for bytes: range bodies
may be fetched later and independently, HLS registers further resources,
and a stable URL, playback method, content type or visible decoded image
does not exclude protected formats.

Start with progressive DirectPlay MP4 only, via an immutable byte snapshot
or stable content-addressed verified range source. Before claiming clear,
the trusted ingress must admit a narrow complete container/sample schema:
known clear H.264/AAC entries, no encrypted sample entries, packet
encryption init/info, CENC scheme/auxiliary data, external data references,
fragmentation or unknown protection-bearing structures. Parse and reject
uncertain boxes/flags rather than searching for marker strings. Bind the
clear proof to whole-object identity, one playback generation and its exact
media resource. Do not let an authenticated server statement grant this
permission, or fetch unproved bytes later. The licensed/protected rendering
path remains separate. With MPV force software decoding for this lane and
accept only a private app-owned unprotected target; any route switch,
decryption path, unknown side data, decoder switch or new input invalidates
it. Streaming admission instead requires a proof from the trusted demux and
decoder, attached to every permitted packet/frame, and equivalent checks
for midstream changes. Neither path exists in stock Rillframe yet.
