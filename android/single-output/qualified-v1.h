#pragma once
#include "runtime-v1.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct rillframe_single_output_prepared_v1 rillframe_single_output_prepared_v1;
// Eval build only. Scan must not run on main/UI. Busy calls fail without
// queueing. No output window is involved until the caller rechecks attachment.
rillframe_single_output_prepared_v1* rillframe_single_output_v1_qualified_prepare(
    int sealed_fd,rillframe_single_output_key_v1 exact,uint32_t budget_ms);
// Consumes token, including upon failure (stale keys and time expiry reject).
rillframe_single_output_v1* rillframe_single_output_v1_qualified_start(
    ANativeWindow*,rillframe_single_output_prepared_v1*,rillframe_single_output_key_v1 exact);
// Consumes an unused token, e.g. host detects stale surface before start.
void rillframe_single_output_v1_prepared_drop(rillframe_single_output_prepared_v1*);
#ifdef __cplusplus
}
#endif
