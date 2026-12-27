# Compiler runtime notices in the ordinary Windows consumer package

The pinned FFBuild win64 cross profile's ct-ng-config selects GCC 16.2.0 and
MinGW-w64 v14.0.0. The pinned FFBuild `10-mingw` stage then rebuilds and
installs the headers, CRT and winpthreads into the cross sysroot and copies
that overlay into the final image. Its exact source commit is
`fa932e4a585d459b0bb63ffae29fd74b8a67a24a` (tree
`8a64f3075ae172d37d6fb7f6a434308e824c7478`), whose
`mingw-w64-headers/crt/_mingw_mac.h` blob
`d5df5bbd2f78194f778856b7ff6bfa8193221c7f` defines 15.0.0. GitHub Actions
run 52170232827, job 161323405382, also observed 15.0.0 in the GLib
compiler probe (the subsequent actual runtime build succeeded).
Before any consumer package is staged, the final immutable image must report
GCC 16.2.0, x86_64-w64-mingw32 target and installed MinGW 15.0.0, not the
base profile version. The probe verifies
each actual observed cross-toolchain link input against its already recorded
same-run bytes and digest. Its result exports basename/digest/count, not raw
maps, arguments or host paths.

The runtime ZIP and source companion include the seven exact upstream public
GCC/MinGW license notices, including the GCC Runtime Library Exception and
MinGW runtime notices and AUTHORS; each original Git blob is checked.
All four MinGW notice blobs are identical at both pinned source revisions;
one copy of each text is shipped with both source locators, rather than
assuming which revision supplied every selected cross-toolchain input.

- GCC source: https://github.com/gcc-mirror/gcc/tree/78d4ac73dd391005b895a6148cd9831e28e1208b
- MinGW-w64 installed overlay source: https://github.com/mingw-w64/mingw-w64/tree/fa932e4a585d459b0bb63ffae29fd74b8a67a24a
- MinGW-w64 base profile source: https://github.com/mingw-w64/mingw-w64/tree/9b3dd0125792fe94d16cacdc596dbd42fca1b369

These version and linked-input checks do not establish which exact build
recipe created the pinned toolchain OCI base, eligible compilation process
under the GCC Runtime Library Exception, or the complete correspondence of any
runtime source. Formal redistribution/relink/source review remains separate.
The existing candidate egress guard is retained.
