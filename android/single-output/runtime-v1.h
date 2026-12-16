#pragma once
#include <stdint.h>
typedef struct ANativeWindow ANativeWindow;

#ifdef __cplusplus
extern "C" {
#endif
typedef struct rillframe_single_output_v1 rillframe_single_output_v1;
typedef struct { uint64_t owner, load, surface; } rillframe_single_output_key_v1;
typedef struct {
    // Normalized top-left rectangle, radius as fraction of output width.
    float x, y, width, height, radius;
    int32_t enabled;
} rillframe_single_output_geometry_v1;
typedef struct {
    rillframe_single_output_key_v1 key;
    uint64_t decoded_frames, last_submitted_serial;
    int32_t state;  // preparing=0, active=1, revoked=2, clear enqueued=3, failed=-1
} rillframe_single_output_receipt_v1;

// Additive transport-v1 for the private video-only renderer. One outstanding
// command per handle. Not an ordinary audio/session substitute.
typedef struct {
    uint64_t serial;
    int32_t operation; // 1 pause, 2 play, 3 seek, 4 speed, 5 volume, 6 stop
    int64_t position_ns; // seek target in nanoseconds
    double value; // speed ratio or requested volume (0..100)
} rillframe_single_output_transport_command_v1;
typedef struct {
    rillframe_single_output_key_v1 key;
    uint64_t completed_serial;
    int32_t result; // 0 none, 1 observed success, -1 failed, -2 unsupported
    int64_t position_ns; // actual observed mpv time-pos, -1 unknown
    int32_t paused; // actual mpv pause flag, -1 unknown
    double speed; // actual mpv speed, 0 unknown
    int32_t audio_supported; // 0 on this video-only renderer
    int64_t duration_ns; // actual observed duration, -1 unknown
    uint64_t snapshot_serial; // monotonically increased, 0 until observed
    int32_t playback_state; // 0 loading, 1 playing, 2 paused, 3 EOF, 4 stopped, -1 failed
} rillframe_single_output_transport_status_v1;
int32_t rillframe_single_output_transport_v1_submit(rillframe_single_output_v1*,
    rillframe_single_output_key_v1, rillframe_single_output_transport_command_v1);
int32_t rillframe_single_output_transport_v1_status(rillframe_single_output_v1*,
    rillframe_single_output_key_v1, rillframe_single_output_transport_status_v1*);

// Explicit private diagnostic port for one sole nonsecure window and one
// compiled artifact. Returns NULL on synchronous rejection; async status
// confirms lease only after native verification and decoder setup.
// Caller retains passed fd and window. Only the engine can submit its frames.
// Host must never give an already active producer's window to this API.
rillframe_single_output_v1* rillframe_single_output_v1_start(
    ANativeWindow*, int fd, uint64_t trusted_bytes, const uint8_t trusted_sha256[32],
    rillframe_single_output_key_v1);
int32_t rillframe_single_output_v1_set_optics(
    rillframe_single_output_v1*, rillframe_single_output_key_v1,
    rillframe_single_output_geometry_v1);
int32_t rillframe_single_output_v1_request_revoke(
    rillframe_single_output_v1*, rillframe_single_output_key_v1);
int32_t rillframe_single_output_v1_status(
    rillframe_single_output_v1*, rillframe_single_output_receipt_v1*);
// Called only after host has finished other calls on handle. Joins worker;
// run outside event and UI threads. Does not grant a present fence.
void rillframe_single_output_v1_destroy(rillframe_single_output_v1*);
#ifdef __cplusplus
}
#endif
