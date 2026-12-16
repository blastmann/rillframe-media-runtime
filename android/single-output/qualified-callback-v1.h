#pragma once
#include "qualified-v1.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct {
    uint64_t bytes;
    uint32_t width, height, samples;
    uint8_t sha256[32];
} rillframe_structure_receipt_v1;

// Trusted in-process native code only; synchronous, nonthrowing, no callback
// or fd retention, close, replacement, or non-positional reads. The budget
// is remaining milliseconds, not a hard preemption bound.
typedef int32_t (*rillframe_structure_verify_callback_v1)(
    int borrowed_sealed_fd,uint32_t budget_ms,rillframe_structure_receipt_v1*);

// Same lifecycle/token ABI as v1. Never bind this function to a JS/IPC API.
rillframe_single_output_prepared_v1* rillframe_single_output_v1_prepare_with_verifier(
    int sealed_fd,rillframe_single_output_key_v1 exact,uint32_t budget_ms,
    rillframe_structure_verify_callback_v1 verifier);
#ifdef __cplusplus
}
#endif
