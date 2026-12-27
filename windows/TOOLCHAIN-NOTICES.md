# Compiler runtime notices in the ordinary Windows consumer package

The pinned FFBuild win64 cross profile's ct-ng-config selects GCC 16.2.0 and
MinGW-w64 v14.0.0. Before any consumer package is staged, the exact immutable
fresh runtime image must report this GCC version and x86_64-w64-mingw32 target,
and the actual installed CRT header must report MinGW 14.0.0. The probe verifies
each actual observed cross-toolchain link input against its already recorded
same-run bytes and digest. Its result exports basename/digest/count, not raw
maps, arguments or host paths.

The runtime ZIP and source companion include the seven exact upstream public
GCC/MinGW license notices, including the GCC Runtime Library Exception and
MinGW runtime notices and AUTHORS; each original Git blob is checked.

- GCC source: https://github.com/gcc-mirror/gcc/tree/78d4ac73dd391005b895a6148cd9831e28e1208b
- MinGW-w64 source: https://github.com/mingw-w64/mingw-w64/tree/9b3dd0125792fe94d16cacdc596dbd42fca1b369

These version and linked-input checks do not establish which exact build
recipe created the pinned toolchain OCI base, eligible compilation process
under the GCC Runtime Library Exception, or the complete correspondence of any
runtime source. Formal redistribution/relink/source review remains separate.
The existing candidate egress guard is retained.
