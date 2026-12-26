# Isolated build scratch monitor: allocation vs apparent bytes

The continuously sampled quantity while an owned recipe subprocess is live
is **allocated file data**, bounded by the kernel's private tmpfs mounts:
work 512 MiB, tmp 64 MiB and out 32 MiB (608 MiB combined). The exact
mount IDs and matching device identity are verified, including no nested
mount below those roots, and statvfs capacity/free-block observations are
rechecked every live command tick. The entire private guest root is read
only except its bounded scratch mounts. No network, privilege, writable host
bind or extra destination was introduced. The original command deadline,
log size limits and per-child RLIMIT_FSIZE (384 MiB) are unchanged.

A sparse file can have apparent size larger than its page allocation. We
therefore retain the original full logical-byte/path scan (including
ordinary hard-linked names counted as separate logical entries, no traversal
of symlinks, exact root device/inode and child directory identity, no
unreadable/omitted subtree) on quiescent command entry and after group drain.
The inherited scratch/output logical cap remains 1 GiB; combined guest
logical cap remains 608 MiB. These are **quiescent checks**, not a claim of
continuous apparent-byte equality. Live autogen/build child creation,
deletion or same-volume replacement is not sampled by traversal; it cannot
cause spurious retries to exhaust while the kernel allocation ceiling holds.

The guest runs as PID 1 in the already inspected private container PID
namespace. The original child runs in its own process group. The leader is
observed with WNOWAIT until its group is killed and the leader is reaped,
preventing group-ID reuse before the kill. At leader exit any still-live
child invalidates command success (even if it is subsequently killed). Adopted zombies are reaped while
waiting for all live guest children to disappear. An unexpected running
process or failure to drain makes the candidate fail; no unknown other
process group is signalled. No further command starts until the strict
quiescent scan succeeds.

The iconv guest receipt records controller policy, actual sample counts,
observed peak file-data allocation, and completed drained commands.
The host independently checks exact policy/schema and bounded counters.
`continuous_logical_byte_bound_verified` is always false. This does not
certify peak memory use, source/notice/relink closure, output equivalence,
runtime acceptance or release. The same runner is used by the other fixed
isolated component guests; their historical receipts are not retroactively
changed.

This change is source-only pending new isolated hosted proof. The test
fixtures cover actual concurrent owned temp-file churn, fixed mount and
size checks, quiescent over-cap refusal, command drain ordering, and an
actual POSIX owned-process-group fixture when run on Linux. No CI output
or publication is established by those fixtures alone.
