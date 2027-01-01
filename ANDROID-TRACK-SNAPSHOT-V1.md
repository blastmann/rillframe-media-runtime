# Android track snapshot JNI V1

This is an additive producer-side protocol, not an assertion that the consumer
has integrated it or that a playback startup exit has been fixed.

- On the existing native mpv lifecycle owner thread, ask
  `MPVLib.rillframeTrackSnapshotApiVersion(): Int` (currently 1). An older
  libplayer may raise UnsatisfiedLinkError; consumers must regard it as
  unsupported. The old MPVLib facade need not add any method to keep working.
- On the same owner, after initialization, call
  `MPVLib.rillframeRequestTrackSnapshotV1(requestId: Long, selectors: Boolean): Int`. The ID is
  positive, <= 2^48-1, monotonically allocated and never recycled by the
  consumer, including across source replacement. Submit at most one request
  until completion. selectors=false requests only the track-list; true requests three separately tagged async replies (track-list, aid, sid). Return zero means at least one role submitted, not a result; partial submission fails only after all accepted roles drain; negative is
  libmpv error or fixed -10002 (invalid owner) / -10003 (busy). Optional
  callback lookup happens only on this new call; a missing callback is an
  unsupported LinkageError, never silently treated as success.
- Optional static `MPVLib.rillframeTrackSnapshotV1(requestId: Long, status: Int,
  payload: ByteArray?)` has JNI descriptor (JI[B)V. It is invoked from the
  existing native event thread. Zero status has a copied payload, negative is
  a libmpv error, -10001 malformed/oversized structured
  result or an allocation failure. Do not do property reads, decoding or
  blocking work in this callback; enqueue owned data to the existing main
  owner. Receiver must verify request ID, current component identity and
  source generation after posting and before applying. Never treat an error
  or stale reply as an empty successful snapshot. Deadline means abandon
  consumer request; do not start another synchronous scan.
- Native request userdata reserves high16 0x5246/0x5247/0x5248 respectively for track-list/aid/sid; only those namespaces are
  consumed from GET_PROPERTY_REPLY. No extra libmpv waiter. On queue overflow
  retain pending: reserved replies survive overflow and each accepted role must drain; on destroy clear before waking and
  joining event thread. Existing lifecycle contract serializes init/destroy on
  the same main owner, not general arbitrary-thread handle safety. Android
  main-owning consumer must gate old callbacks and clear pending on stop,
  replace and release. On event-thread delivery, exceptions are contained,
  never logged with track/media payload. Old event behavior remains.
- This API accesses private in-app track display metadata, never diagnostics,
  logging, export, telemetry or external upload. Track selection/set is not
  part of this API; strict selection receipts require correlated independent aid/sid selector replies and the selected flags of the complete structured list. Three properties are not an atomic transaction; any mismatch or unknown fails confirmation.

## Binary format (little-endian)

Maximum 256 input tracks, 128 map fields per track, 80,396 bytes payload.
Header: u8 version=1, u8 selectors flag=0 or 1, u16 count.
Each audio/subtitle row: u8 kind (1 audio, 2 subtitle), u32 positive signed-Int
ID, u8 known flags, u8 flag values (must be subset), u32 optional channel count
(0xffffffff absent; otherwise nonnegative signed Int), then title, language,
codec as three u8 length + UTF-8 byte strings (each 0..100 bytes).
Flag bits in order: selected/default/forced/hearing-impaired/visual-impaired/
external. Absent is unknown, not false. When header flag=1 append two u32 selector values after all rows (aid then sid; 0=no, positive signed-Int ID). Unknown/auto/malformed values fail the strict group. Duplicate IDs in same kind invalid;
same ID across kinds valid. Video rows omitted. Reject invalid shape, excessive
counts, unknown kinds, malformed flags/ID/count. Whitelist only named fields;
never serialize external-filename, path, URL, metadata or arbitrary map fields.
Bounded per-text input <1024 bytes is validated as canonical UTF-8, controls
omitted, recognizable absolute path or URI fields omitted to avoid path-like
metadata, output truncated only on complete Unicode codepoints; other genuine
Unicode scripts, emoji, slash and colon punctuation in genuine display labels are preserved. Empty display string not a failed
snapshot. No guarantee against arbitrary user titles containing private text;
payload never leaves the in-app track UI, and is never logged.

Host-only fixture: after applying the producer patch to the exact locked
mpv-android source, run
`python android/test_track_snapshot_wire.py --event <applied event.cpp> --include <locked mpv include>`.
The test extracts the exact marked encoder and compiles synthetic mpv_node
values using the locked header; no Android JNI/native playback is exercised.
Normal producer Android CI still builds the pinned native graph and reports
actual architecture ABI, 16 KiB compatibility, JNI exports and producer
source evidence. No lockfile update or product claim before that complete
normal path and consumer lifecycle/real-device acceptance.
