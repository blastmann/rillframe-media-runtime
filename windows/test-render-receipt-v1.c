#include <assert.h>
#include "render-receipt-v1.h"

int main(void)
{
    rillframe_render_receipt_v1 r = {
        .size = sizeof(r), .request_version = 1,
        .source_generation = 8, .render_nonce = 91, .clear_input = 1,
    };
    assert(rillframe_receipt_begin(&r));
    /* A new, explicitly unencrypted 709 frame written to our target. */
    rillframe_receipt_finish(&r, 1, 7, 123);
    assert(r.receipt_version == 1 && r.frame_id == 7 && r.target_identity == 123);
    assert(r.source_generation == 8 && r.render_nonce == 91);
    /* Later render: never reuse success from a paused/unavailable frame. */
    assert(rillframe_receipt_begin(&r));
    assert(r.receipt_version == 0 && r.frame_id == 0 && r.target_identity == 0);
    rillframe_receipt_finish(&r, 1, 0, 123);
    assert(r.receipt_version == 0);
    /* Failed draw and absent target fail closed. */
    rillframe_receipt_finish(&r, 0, 8, 123);
    rillframe_receipt_finish(&r, 1, 8, 0);
    assert(r.receipt_version == 0);
    /* Metadata cannot confer independently validated clear provenance. */
    r.clear_input = 0;
    assert(!rillframe_receipt_begin(&r));
    assert(r.receipt_version == 0);
    r.clear_input = 1;
    r.source_generation = 0;
    assert(!rillframe_receipt_begin(&r));
    r.source_generation = 8;
    r.render_nonce = 0;
    assert(!rillframe_receipt_begin(&r));
    return 0;
}
