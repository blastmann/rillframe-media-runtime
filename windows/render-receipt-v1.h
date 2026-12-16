#ifndef RILLFRAME_RENDER_RECEIPT_H
#define RILLFRAME_RENDER_RECEIPT_H
#include <stdint.h>

/* Private render param; older mpv builds never change receipt_version. */
#define RILLFRAME_RENDER_RECEIPT_PARAM 0x52460001
#define RILLFRAME_RENDER_RECEIPT_V1 1u

/* request fields are initialized by the caller. It may assert clear_input
 * only for a source that it has independently proven unencrypted and
 * immutable for this generation. A URL, manifest tag or SDR metadata is
 * never sufficient. The decoder does not provide this provenance. */
typedef struct rillframe_render_receipt_v1 {
    uint32_t size;
    uint32_t request_version;
    uint64_t source_generation;
    uint64_t render_nonce;
    uint32_t clear_input;
    uint32_t receipt_version;
    uint64_t frame_id;
    uint64_t target_identity;
} rillframe_render_receipt_v1;

static inline int rillframe_receipt_begin(rillframe_render_receipt_v1 *r)
{
    if (!r || r->size != sizeof(*r) || r->request_version != 1)
        return 0;
    r->receipt_version = 0;
    r->frame_id = 0;
    r->target_identity = 0;
    return r->clear_input == 1 && r->source_generation && r->render_nonce;
}

static inline void rillframe_receipt_finish(rillframe_render_receipt_v1 *r,
        int success, uint64_t fresh_clear_sdr_frame, uint64_t target)
{
    if (r && success && fresh_clear_sdr_frame && target) {
        r->frame_id = fresh_clear_sdr_frame;
        r->target_identity = target;
        r->receipt_version = RILLFRAME_RENDER_RECEIPT_V1;
    }
}
#endif
