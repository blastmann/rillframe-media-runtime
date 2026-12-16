#pragma once
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

// Diagnostic-only decoder qualification. Must be combined with the independent
// full structural validator in one native transaction; this is NOT authority.
typedef struct {
    uint64_t bytes;
    uint32_t width, height, samples;
    uint8_t structural_sha256[32];
} rillframe_ff_admission_input_v1;
typedef struct {
    uint64_t bytes;
    uint32_t packets, frames;
    uint8_t sha256[32];
} rillframe_ff_admission_receipt_v1;
typedef int (*rillframe_ff_cancel_v1)(void*); // synchronous, must not block
enum {
    RF_FF_REJECTED=0, RF_FF_QUALIFIED=1, RF_FF_INPUT=-1, RF_FF_BUDGET=-2,
    RF_FF_DEMUX=-3, RF_FF_DECODE=-4, RF_FF_COLOR=-5
};
// Owns a duplicate for the check and never moves the shared fd cursor. Result
// receipt is all zeros on failure. No app path, protocol or decoder argument.
int rillframe_ff_admit_v1(int sealed_fd,const rillframe_ff_admission_input_v1*,
    uint32_t budget_ms,rillframe_ff_cancel_v1,void*,rillframe_ff_admission_receipt_v1*);
#ifdef __cplusplus
}
#endif
