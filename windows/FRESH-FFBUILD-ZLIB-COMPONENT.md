# Fresh same-run Windows zlib component candidate

This is an additive component build behind the already reviewed same-run
source-stage/intake path. Existing metadata-only source proof, other
dependency profiles, production runtime build and promotion remain unchanged.
The new reusable workflow has no direct trigger. The existing source-stage
proof caller now accepts build_zlib (default false), binding the stage and
zlib job on the exact candidate branch, attempt 1, same revision and same run.
Default intake-only behavior is preserved. Dispatch the opt-in only after
review and authorization; do not claim release eligibility.

The component job authenticates exact source artifact ID, digest, name,
run/revision and manifest using the existing source consumer. It materializes
the full initial zlib + libiconv/gnulib group once in owned runner scratch.
The original zlib Git tree and original FFBuild recipe are already verified by
that consumer. The current exact source receipt also requires the original
libiconv local index proof and unchanged materialized stage; it does not
bootstrap libiconv. No second source acquisition or historical comparison occurs.

A fixed public OCI manifest digest and config digest identify the same prior
proof image; the compressed layer sizes are preflight-bounded (4 GiB) and
post-pull image size checked (8 GiB), not an extraction-time hard quota.
Only the pinned image is pulled. Build starts after exact container inspect:
nonroot, network none, readonly root, all capabilities dropped, no new
privileges, private IPC, no extra volumes/devices, CPU/memory/PID bounds.
The full stage, independently obtained manifest, and one exact runner script
are the only read-only rprivate binds. Writable work/tmp/output are fixed
512/64/32 MiB tmpfs, no writable host bind; container logs disabled and host
stdout/stderr spool bounded by RLIMIT_FSIZE. A per-command timeout and exact
owned container cleanup apply on disposable hosted runners.

The guest verifies the entire original stage against its supplied manifest
digest, records compiler target, paths/hashes and version observations from
the pinned image, copies only zlib to writable work, and runs the original
configure/make/install function offline. The raw installed libz.a is not
postprocessed. A fixed six-file USTAR output is parsed independently by
the host before writing any candidate. Host validates guest and post-build
stage witness byte equality, frozen runner/evidence bytes, GNU ar/regular
AMD64 COFF architecture, member names/order and exact archive digest.
The candidate output is a versioned Actions artifact, 14-day retention;
no source tree, cache, credentials or link-map export. Actual whole runtime,
toolchain source closure, linked BOM/notices/relink and release authorization
remain false. The raw archive is not yet a canonical runtime dependency
until broader producer validation and explicit promotion. No historical
archive equality claim is made.

The prior standalone zlib proof supplied the validated boundary and
fixed-output parser; this lane adapts only command/mount/profile differences
to the same-run source intake. The bounded Docker host driver and explicit
zlib/libiconv container/output profiles can be reused by the separate
libiconv candidate; no arbitrary profile or output names are accepted. Synthetic tests validate boundary inspection,
OCI bounds and positive/negative archive receipt; no actual component or
workflow was run while preparing this patch.
