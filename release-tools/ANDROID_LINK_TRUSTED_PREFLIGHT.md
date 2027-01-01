# Trusted public-source ordinary runner capability (distinct from rootless mode)

The original rootless qualification on exact official run53139919390
job164555113976 failed at CGROUP_DELEGATION before any cgroup was created or
namespace/mount/native operation occurred. That historical NONPASS remains
intact. This is a separate, expressly weaker observation mode for the exact
existing pinned **public** GPL Android upstream sources on an ordinary fresh
disposable hosted Linux runner. It is not a fallback permitting the old
rootless gate to pass, nor an adversarial sandbox.

## Capability-only route, default off

Existing android.yml remains one manual job with contents:read and checkout
persist-credentials false. New trusted_evidence_preflight=true is exclusive
with linked_evidence_preflight=false, linked_evidence=false,
trusted_evidence=false, publish_release=false, GPL, blank candidate/release
versions, own workflow main attempt1. It checks only a harmless synthetic
Python parent/descendant and safe bounded process/output observations. It
skips normal tools, upstream source, caches, NDK, native build and artifact
upload. No extra workflow, job, token permission or signer is introduced.
Ordinary candidate names/steps remain unchanged, and the ordinary inspector
requires actual native build and original artifact, so this cannot qualify
as a candidate or release.

The rootless linked_evidence input still refuses execution with exit 125.
The separate trusted_evidence route defaults off and requires explicit
external approval for each observation. GPL 0.2.0 remains reference only.

## Exact finite proof and limitations

The synthetic runner checks actual ordinary nonroot UID/GID and zero
effective capabilities, creates fresh controlled 0700 root/home/tmp/work/
evidence under RUNNER_TEMP, passes only fixed minimal PATH/HOME/TMPDIR/
locale environment (no credentials, inherited GitHub token, signing or
OIDC variables, LD_PRELOAD or compiler injection), starts one dedicated
process group/session. Child pre-exec applies exact inherited hard/soft
RLIMIT_CORE=0, FSIZE=512MiB, AS=8GiB, CPU=180s, NOFILE=4096 and NPROC=512
and Linux no-new-privileges. Actual parent independently reads the live
worker/descendant /proc process and limit records, verifies exact same-UID
parent/child/group/session/start identities, known group census, hard limits
and NNP. A private release handshake permits natural completion, then
parent requires no surviving sampled group/physical known process identity.
Failure cleanup signals only the exact owned group while root/known member
is still live; unknown group, escaped tasks, or cleanup uncertainty fail
closed, not arbitrary PID killing. The synthetic deadline is bounded; parent
samples private ordinary-file tree bytes/counts and actual disk free before/
during/after; no raw worker/path/capture data is emitted.

Process-group samples do not prove absence of arbitrary escaped processes.
Hard per-process/per-file limits and sampled tree/disk checks are not an
aggregate disk/memory quota. There is no claim of adversarial containment,
cgroup isolation, read-only mounts, blocked egress or security sandbox.
Those distinct flags, plus actual link closure/relink/source completeness/
rights/release, remain explicitly false. This probe emits only a finite safe
qualification receipt with own actual run/head, limits/sample/cleanup
booleans and no raw output. It is not production authority.

The existing rootless gate is not altered. If this ordinary-runner capability
fails, preserve actual finite reason and do not widen limits or privileges
or retry automatically. An observed pass is still only a synthetic capability
result, not an actual native/tool/source/relink result.

## Reviewed public GPL observation, default off

The Android job has a separate authorization step and a private capture
step. They use the existing manual workflow, hosted Linux build job and
contents read permission. The trusted route skips the ordinary producer,
source cache save and upload. It can restore only the existing immutable
source archive cache. The build.sh change rotates the existing hash-based
cache key. A cold cache can require a fresh download.

The first step checks an exact head and version in a nonsecret repository
variable. After checkout, the owner checks the current public main and
per-run review ref without credentials. It checks them again before
source work, before qualification and immediately before the native
drivers. Branch rules restricting approval ref creation and mutation to
the reviewer are an external prerequisite. A ref lookup cannot establish
those rules or the approver's identity by itself.

Host tool preparation uses the runner's autoconf, pkgconf and libtoolize,
unprivileged package downloads for gperf, nasm and ninja, and the existing
pinned Meson and NDK setup. Missing packages or unfetchable versions stop
the job. There is no privileged fallback on this path. No secrets, signing
credentials or Actions control variables are forwarded to upstream builds.

The owner makes a private, temporary local checkout without hardlinks.
The source-only switch exits immediately after source_evidence.py finalize
and before native compilation. The continuation verifies the fresh receipt
and archive inventory, rereads notice candidates, performs a new in-job
qualification and uses one private NDK copy for both sdk/android-ndk-r30
and ndk-build. The configured LLD is the original pinned binary. The LLD
and strip wrappers use a private environment, a held executable descriptor,
a pre-exec process handshake, NNP, rlimits, deadlines and group samples.
A nonpass ends this route. Never continue into the ordinary producer or
upload the workspace, logs, captures, response files or replay material.

The local test uses llvm-mc, llvm-ar, ld.lld and llvm-strip on PATH as a
nonroot Linux user. Check for a skip if those tools are unavailable.

    python3 -B -m unittest discover -v -s release-tools -p 'test_android_link_trusted_capture.py'

The test substitutes local fixture pins in memory and calls the launcher
function directly. It builds tiny ELF objects for three machines, selects
a real archive member, captures 27 links and 27 strip calls, checks replay
bytes and simulates three separately installed SDK roles. SDK metadata,
headers, source identity and native build configuration are fixture data.
The fixture does not qualify the installed NDK, generated launcher script,
full native driver, source checkout, or actual SDK components.

The local receipt is private. It uses the existing TAR, archive and ELF
checks and records trace-selected member offsets and hashes. Normalization
requires the independently pinned inputs described below. Missing
work includes real configure-probe and response grammar qualification,
generated source and header dependencies per selected object, SDK component
source revision and applicable notice review, trusted admission, private
lifecycle, actual candidate packaging and independent candidate inspection.
Installed JNI files alone do not establish shipped ZIP identity. No release, consumer change or rights decision follows.

### Local supervision and byte binding

The single-purpose Linux owner requires a child-free, single-threaded
process. It temporarily becomes a child subreaper. It samples the same-UID
process tree, validates ancestry, NNP and resource ceilings, retains pidfds
and journals sampled identities under a 64 MiB limit. On failure it reaps
adopted orphans, including detached sessions, using signals only on owned
pidfds. Sampling cannot certify every transient child. It also checks the
ledger, strip material, generated files, private receipts, logs and package
against a shared sampled count and byte budget. The native phase excludes
the copied NDK, build tree, home and temporary directories. The replay
phase has a separate, broader budget below. The
link callback's file limit is applied before the tool executes.

Replays hold the LLD materials, original response copies, raw output and
replay response. Materialized inputs are individually opened and hashed,
with identity checked across execution. Archive selections include member
offsets. Strip preimages and command receipts have separate local pins.
These files share a trust domain. No independent attestation is implied.
The private packaging continuation calls the existing package.py and
compares all 30 decompressed entries with observed installed identities
while holding the exact ZIP. The host fixture uses its own small ZIP.
The production NDK drivers and package.py have not run in this test.

Two separate reviews remain. Workflow admission must bind an independently
reviewed run before checkout-dependent native work, leave ordinary routes
unchanged, and exclude ordinary upload and promotion. Evidence normalization
must separately bind a reviewed subject, selected source and notice mapping,
SDK provenance and exact retained leaves under android_link_evidence.validate.
Neither review follows from passing host tests.

### Replay and private custody

android_link_trusted_replay.py accepts the observed LLD response envelope,
one exact output, a finite set of ELF flags and scalar values, and explicit
TAR inputs. Search directories must exist in the materialized inventory.
Library searches must resolve uniquely in that inventory. Every binary must
be accounted for. Parent segments, unbound options, absolute paths, embedded
or nested response references, implicit scripts, thin archives and missing
or ambiguous operands fail closed. LLD's --chroot is only response syntax.
The sole script exception covers FFmpeg d32b387f configure lines 4427,
6118-6126 and 8025-8035. Android disables symver but still tests the
version script after proper_dce. ffbuild/library.mak lines 82-100 replace
MAJOR in each libNAME/libNAME.v and pass the result through cat. For the
seven exact FFmpeg outputs only, the original split --version-script
operand must be libNAME/libNAME.ver in the corresponding build directory.
Hold both exact template and generated bytes during linking. Replay holds
the matching TAR input (256 bytes maximum), verifies the relocated operand
and includes its identity in the relocation receipt. This input is absent
from the LLD object trace. Independent normalization requires a generated
unit attributed to the exact FFmpeg template and notice. Unrecognized
scripts, probes and paths still require review. Do not relax the parser
on the runner.

During unpack and replay the owner samples the whole private tree including
NDK, scratch, tmp and home. Only NDK-internal symlinks are tolerated. Current
limits are 12 GiB and 200000 entries overall, 2 GiB and 32768 entries for
scratch, and 300 seconds per replay with the existing 180-second tool cap.
The owner prechecks TAR expansion, samples during extraction and execution
and on both sides of the tool call, and retains peak counts. These are
sampled limits. They do not bound every transient write. The existing
pidfd owner permits a single replay process and checks cleanup.

android_link_trusted_custody.py preserves in-memory checkpoints after each
native phase. Each process history must agree with the report produced by
that invocation. Every stream, call, capture, strip receipt, preimage and
strip pin is inventoried. The last native checkpoint is sealed across
packaging and replay. owner-census.json binds the maps, both checkpoint
digests, retained replays and the process reports. These checks share one
trusted runner. They give no independent custody guarantee against hostile
same-user code.

### Independently reviewed normalization

android_link_trusted_normalize.normalize accepts the private owner directory,
a fresh child destination, the independently held observation pin, expected
validator subject, exact review JSON and its external digest, and separately
reviewed SDK provenance and notice bytes. Do not generate these approvals
from the observation. The review binds the subject, observation and inner
runtime ZIP separately. The outer artifact identity belongs to the intake
owner and cannot be inferred from the inner ZIP.

Each non-metadata TAR input needs its full path, byte identity and source
group or SDK component. Each selected unit is keyed by archive offset or
direct. It binds the object digest, inventory source path and hash, notice
digest and any reviewed generated leaves for that architecture. SDK sources
require a pinned revision, full package metadata, inventory and component
notice. The adapter checks the full archive inventory, writes the actual
retained leaves into a fresh tree and calls android_link_evidence.validate.
Missing strip commands or unavailable attribution hold normalization.
Reviewers must still verify compile dependencies, patched or generated
sources, the applicability of notices, selection semantics and rights.
A structural pass does not supply these decisions. The host test exercises
the adapter with fixture-only provenance, direct ELF inputs, selected
archive members and a locally constructed ZIP.

### Same-job verifier and public result

A separate Python interpreter with isolated imports, a private environment,
no-new-privileges, resource limits and supervised descendants receives a
bounded request with the observation pin and allowlisted run facts. It
rechecks the fresh archives against the lock, patch, same-job probe and
notice inventories. It checks raw custody and tool identities, re-extracts
each LLD reproduce TAR, reruns the linker and strip on fresh bytes and
compares all 30 installed libraries with the ZIP. With live intake it then checks the
separately approved mapping through the existing normalized validator.

The verifier accepts no command from a receipt. The parent validates a
closed result of at most 2048 bytes. Only a stage, finite reason, negative
authority flags and SHA-256 values may escape as the observation result.
These hashes are unsigned. With intake unset, COMPLETE with reason
NATIVE_OBSERVATION_REVIEW_REQUIRED returns zero only after the independent
checks, inventory, renewed main and run approval and successful cleanup.
The receipt fixes normalizedVerified and sourceAttributionVerified to false.
candidateArtifactSha256 is null until a standard allowlisted candidate is
actually uploaded. The runtime ZIP digest cannot serve as that identity.

evidenceSha256 covers canonical JSON of all other SHA-256 fields. These
bind the run approval, before-build review code, original source groups,
source receipt and headers, generated files, SDK prebuilts and metadata
(including NDK NOTICE), source notices, tools, owner census, observation,
installed payload, runtime ZIP and native verification. Per role the selected
output digest commits to trace positions and object or member byte hashes.
The archive digest also binds container SHA-256, member offset, name hash
and member SHA-256. These identify linker inputs. They do not establish
compiler invocation provenance, actual header usage or SDK source rights.
Only the digests survive. The lists, paths, raw maps, reproductions, build
trees, local package, notices and tool copies stay within this job.

With live intake, success still requires COMPLETE and OK with both verifier
hashes. Missing intake remains NORMALIZE / INTAKE_MISSING with exit 125.
Any final approval drift suppresses verified hashes and success.
No receipt certifies external raw custody, source completeness, licensing,
distribution, release or a consumer lock change.

The pinned buildall.sh prepares mpv, ffmpeg and mbedtls before reaching
dav1d's Meson setup. Meson 1.12.1 checks the first stdout line of the
compiler driver with -Wl,--version. For a successful non-capture Android
PIE version probe with the default a.out operand, the launcher returns
only the numeric LLD version in a fixed banner to the compiler. The call
still goes through owner classification, execution and slot accounting.
It cannot add a selected role. No raw linker stream is forwarded.

On a supervised ABI or JNI command failure, nativeDiagnostic projects
the last exact buildall marker, its ordinal (saturating at 28), a fixed
error phrase category, exit class, sampled process peak, cleanup outcome
and bounded ledger and launcher fields. recordedRoles counts ledger
entries only. A marker or phrase is a troubleshooting hint, never proof
of a successful link or a unique cause. Malformed evidence contributes
UNAVAILABLE without replacing the primary failure.

The pinned libxml2 v2.15.4 Meson project builds testdso.so by default
even with a static xml2 library. Its testModule consumer is disabled.
Only the exact r30 API 23 direct link of testdso.so.p/testdso.c.o in
the ABI-specific libxml2 build directory is classified XML_TEST_MODULE.
There is no SONAME, response file or installation. The owner checks
the pinned meson.build and testdso.c, Meson target and install metadata,
object, ordered argv, private SDK root and output digest. Census repeats
these checks. This module earns no selected link or relink credit.
Explicit downstream uses of the module or object are refused. Shared
refusal diagnostics export only fixed enums and the output flag ordinal.

The NDK places an ld alias to ld.lld first on PATH. During cross
configuration Meson probes both the Android compiler and a compiler for
the build machine. For trusted buildall only, CC_FOR_BUILD and
CXX_FOR_BUILD select /usr/bin/gcc and /usr/bin/g++ with -B/usr/bin/
and -fuse-ld=bfd. Capture records the resolved host binaries and BFD
hashes in the private config, checks them before each architecture and
at finish, and the verifier checks them again. These are same-job pins.
For locked FFmpeg d32b387f, configure uses independent lower-case
host_cc and host_ld defaults. Trusted buildall supplies the same pinned
host GCC/BFD command through those two variables; the private config
binds all four command values. The pinned configure host-link functions
are exercised with a rejecting ld alias in the separate offline fixture.
This does not change Android CC/CXX, PATH, cross files, selected linker
roles or the JNI command. A standalone -plugin reaching the Android
launcher still fails closed.
GCC_VERSION_SHAPE describes a matching argument pattern only. Neither
the path nor its hash is exported.

Pinned libass 49f9be0b configure.ac uses LT_INIT. Libtool 2.4.7
_LT_PATH_LD_GNU calls the linker with -v and its GNU-interface
capability tests call --help. Trusted observations admit these two
direct singleton queries only in the exact libass ABI build directory,
with the pinned configure.ac and same private NDK overlay. They run
the held linker and record a private nonselected query receipt, rechecked
in census. The numeric version and two verified help facts (no-whole-
archive, supported targets: elf) are reconstructed without raw tool
paths/help. Other directories, response or extra operands, and the
dormant mode cannot use the new query role. The preexisting direct
--version uses the same numeric-only projection. No selected output or
relink credit; all side channels remain refused. Output-scope failures
project only finite scope, ABI role, token count and query class.

For OWNER_UNKNOWN_OPTION, the launcher retains the first blocked family,
1-based expanded token ordinal, role, inline or token form, fixed operand
class and recognized combination. Only a known public constant receives
a digest, recomputed from its class. Nothing echoes the original argument.
The dav1d marker identifies the nonselected tools/dav1d executable from
the pinned static release setup with b_lto=true. API 23 r30 driver dry
runs show mcpu=generic on ARM and mcpu=x86-64 on x86_64, then
-emulated-tls on all three and -enable-tlsdesc on ARM64. The ordinary
-O1 flags are not plugin optimization options. Only this ordered contiguous block is admitted
on direct argv at the exact per-architecture dav1d build directory.
The owner checks the PIE target, loader, output, both CLI objects,
src/libdav1d.a, the input and output archives, and API 23 overlay paths.
Response files, extra backend flags and shared outputs remain refused.
The private call retains the original argv and binding for census checks.
This auxiliary executable earns zero selected slots or relink credit.

During trusted source acquisition only, Git automatic maintenance and
background maintenance/GC detachment are disabled in the child environment.
A direct adoption is fatal unless waitid on the held pidfd confirms an
already-exited child of the same UID, shell session and process group.
A nonzero adopted exit can only be reaped without ORPHAN when the shell
itself has already failed. Live, signalled or escaped adoptions still fail
and trigger cleanup. Native and verifier scopes retain the strict rule.
On source failure, sourceDiagnostic gives the last visible filesystem
milestone and 1-based lock ordinal (0 before the loop), primary exit class,
adoption and cleanup state. The milestone is not a failing-command trace.
FIRST_DIRECT means first seen after adoption. TRACKED_DESCENDANT means
the owner already held its pidfd before reparenting. No raw PID, path,
command line or child stream is emitted.

On ordinary exit or exception the owner cleans its temporary checkout
and evidence directory after verification. Cancellation also relies on
the disposable hosted runner's teardown. The verifier shares the same
host, user and codebase. It is independent execution within one job.
No outside verifier obtains raw evidence through this workflow.

### Proposed single observation request for maintainer review

1. After code review, verify the exact official main commit H. Protect
   rf-review/gpl/** and rf-intake/gpl/** against creation or changes by
   anyone other than authorized reviewers. Restrict repository variables
   to maintainers. Keep the route disabled until those controls are verified.
2. Select a new unused version, for example 0.2.1 if still unused. Set the
   nonsecret repository variable RF_GPL_REVIEW to H:0.2.1 with the actual
   40-character H. Leave RF_GPL_INTAKE unset for a collection-only run.
3. Request one Android media runtime workflow_dispatch on main with
   android_profile=gpl, candidate_version=0.2.1, trusted_evidence=true,
   trusted_evidence_preflight=false, linked_evidence=false,
   linked_evidence_preflight=false, publish_release=false and blank
   release_version. Do not rerun an attempt.
4. Once GitHub assigns run R, independently verify the request, H, workflow
   SHA, version, first attempt and nonpublication. Within ten minutes the
   reviewer can create refs/heads/rf-review/gpl/0.2.1/R-1 pointing to H.
   Substitute the actual decimal R. Until this exact ref exists, tools and
   source collection cannot start. Withdraw approval if main moves.
5. Preserve the finite result and run metadata. Remove the enable variable
   and retire the per-run approval after completion. Review any unsupported
   NDK grammar, configure probe, SDK input or missing mapping separately.

### Optional independent review and private retention prerequisites

Collection alone never enters NORMALIZE. No external channel is assumed. For a fully
reviewed run, arrange an approved private handoff before dispatch and set
RF_GPL_INTAKE=live. After capture the owner exposes the observation digest
and waits up to ten minutes for a separate exact ref of the form
refs/heads/rf-intake/gpl/0.2.1/R-1/INDEX_SHA256 pointing to H. An absent or
invalid index never grants normalization. Native verification still runs.

The private channel must place a fresh owner-only directory named
rf-gpl-intake-R under RUNNER_TEMP with index.json, review.json and one
COMPONENT.json and COMPONENT.notice per SDK component. The index must have
exactly subject, reviewSha256 and observationSha256. Its raw SHA-256 is
INDEX_SHA256. The review and SDK format is defined by
android_link_trusted_normalize.py. The independent reviewer must supply
the exact candidate subject and provenance. No prior run, fixture, guessed
outer artifact hash or producer-generated approval is acceptable.

This change does not provision that channel. If outside raw review or
retention is necessary, obtain explicit approval for the material and its
licenses, a private encrypted destination, scoped write and reviewer read
access, an immutable digest and run identity record, an audit trail, a
retention deadline and verified deletion. Keep any transport credentials
outside the build and its descendants. A separately reviewed delivery
mechanism is needed before enabling such transfer. Never use a public
Actions artifact, cache or public Git ref for the underlying evidence.


### Live ledger atomic publication sampling

The private owner publishes its bounded state through an exclusively created
`owner-state.next` and atomic replace of `owner-state.json`. During an active
native child only, the sampler reserves both fixed state slots at their full
bounded capacity, verifies ordinary owned file metadata, and tolerates the
exact temporary name disappearing during publication only while the committed
state is present and ordinary. Other missing paths, aliases and cap violations
remain failures. The final strict census still requires the committed file
and no temporary slot. The native loop pins the immutable deadline start
before launch and rechecks that start and config binding after natural
completion; it does not combine the size and bytes of two state generations.
Failure-only finite `observationPhase` and `primaryBeforeCleanup` distinguish
where the sampled failure arose and the pre-cleanup child status from the
post-cleanup `returnClass`. A cleanup-induced signal is not evidence of a
native compiler crash. These are private sampling safeguards, not aggregate
kernel quota, additional link admission, release or custody authority.


### Process sampling terminal metadata boundary

All existing live process group/privilege/limit, pidfd and cleanup gates remain.
The bounded limit row parser refuses missing/duplicate/malformed nonempty
rows explicitly, rather than leaking an unclassified iteration exception.
Only the native observation owner may accept an entirely empty limits read
after the already identity-bound held pidfd proves that exact task exited;
a live task, partial data, invalid poll or other route cannot use this exception.
The process stays in the existing census/pidfd lifecycle, and a private count
records these empty exited samples (not verified live limit rows). Failure-only
`processSamplePhase` identifies the finite sampler boundary before cleanup;
known fixed proc parsing errors have finite reasons.

The same native-only descendant sampler handles an independently reproduced
Linux reap race: a held `/proc/<pid>/stat` file can report parent 0, process
group -1 and session -1 even though the original PID and start-time remain
visible. Linux v6.18 [`do_task_stat`](https://github.com/torvalds/linux/blob/v6.18/fs/proc/array.c)
snapshots state before acquiring the sighand lock that fills those three
fields; on concurrent reap the earlier state may be stale (real R, X and Z
rows independently reproduced with exact held pidfd readiness). Only the
finite kernel state enum `RSDTtXZPI` is syntactically allowed; the state is
not used as proof of exit. Only this precise full numeric row shape, matching
an earlier valid owned census PID/start and a held exited pidfd, can be retired
without treating it as a live group/privilege/limit sample. The proc directory
identity is pinned through both opens. The exception does not apply to direct
children (primary or adopted orphan), strict census, source/replay or cleanup,
other malformed rows, or live tasks. Existing pidfd retirement and final
survivor checks remain. The private count `exitedTerminalStatSamples` and the
bounded failure diagnostic record such terminal rows, not successful live
process validation. No process IDs, paths, raw proc text, arbitrary exception
data or new link authority are exported.


### Typed output-free pinned linker metadata

The trusted GPL owner additionally recognizes only the exact, direct singleton
`-v` and `--help` from a canonical owned work cwd (no response, input operand,
output path, additional option, or changed environment). The prior exact
libass build-directory/source-pin route remains separate and unchanged;
ordinary owner classification does not admit this fallback. The new role
holds/rechecks ordinary cwd and the pinned original r30 linker, requires the
private SDK overlay and trusted mode, uses the existing bounded owner call
quota and a smaller 64 KiB stream cap, and records a private lexical
work-relative cwd/query binding with complete slot digests. Only successful
zero-stderr metadata calls count as nonselected cases. No cwd is retained as
a replay input; no selected output, actual link closure or relink credit is
assigned. The normalized numeric version and two fixed help capability facts
are the only returned text. Final census requires the exact nonselected
receipt/slot binding and rejects aliases, extra fields and malformed cwd.
The observation remains public-source-only, nonpublishing, not an isolation
or distribution proof.
