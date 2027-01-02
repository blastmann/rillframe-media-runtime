"""Private, non-publishing trusted GPL observation. Reviewed main run only.

Only public pinned inputs on a disposable runner. Process samples and rlimits
are not containment. Keep all streams, tools, link inputs and output local.
"""
from pathlib import Path
import os
import zipfile
from contextlib import ExitStack, contextmanager
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from android_link_trusted_scope import supervised
import android_link_trusted_admission as D
import android_link_trusted_result as Result
import android_link_trusted_replay as R
import android_link_trusted_custody as K
import android_link_trusted_owner as U
import android_link_trusted_preflight as P
import android_link_fresh_source as F
import android_link_evidence as E
import android_gpl_gap_inventory as G
sys.path.pop(0)

T, O, C = U.T, U.O, U.O.C
need = U.need
BIN = Path("toolchains/llvm/prebuilt/linux-x86_64/bin")
TRIPLES = dict(zip(E.ABIS, ("aarch64-linux-android", "arm-linux-androideabi", "x86_64-linux-android")))


def review_rules():
    # Freeze executable inventory and attribution rules before invoking any driver.
    here = Path(__file__).resolve().parent
    names = ("android_link_trusted_verify", "android_link_trusted_normalize",
             "android_link_evidence", "android_link_trusted_replay", "android_link_trusted_capture")
    return T.sha(E.canonical({n: C.digest(here / (n + ".py"), E.MIB) for n in names}))


def check_launcher(private, subject):
    need(T.read_json(private / "admission.json") == D.receipt(subject) and
         T.sha(T.canonical_json(D.receipt(subject))) == subject["admissionSha256"] and
         T.read_json(private / "subject.json") == subject, "ADMISSION_CHANGED")
    for name, key in (("capability.json", "capabilitySha256"),
                      ("fresh-source-binding.json", "freshSourceBindingSha256")):
        need(C.digest(private / name, E.MIB)["sha256"] == subject[key], "RECEIPT_CHANGED")


def source_groups(receipt, notices):
    return {group["group"]: dict(archiveSha256=group["archiveSha256"],
                                  inventorySha256=group["tree"]["inventorySha256"],
                                  noticeEvidenceSha256=T.sha(E.canonical({
                                      k: v for k, v in notices.items() if k.startswith(group["group"] + "/")})))
            for group in receipt["groups"]}


def qualify(root, private, ndk, env, stage):
    subject = D.approve(env)
    T.write_json(private / "admission.json", D.receipt(subject))
    stage("PREFLIGHT")
    need(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root,
                                 text=True).strip() == subject["recipeRevision"], "CHECKOUT")
    T.nonroot_runner()
    probe = dict(env, RILLFRAME_ANDROID_TRUSTED_PREFLIGHT="true",
                 RILLFRAME_ANDROID_TRUSTED_EVIDENCE="off", RILLFRAME_CANDIDATE_VERSION="")
    capability = P.run_parent(probe)
    need(capability["qualified"] and capability["phase"] == "VERIFIED", "CAPABILITY")
    T.write_json(private / "capability.json", capability)
    stage("FRESH_SOURCE")
    F._bind_sources(root, private, subject, retain_inventory=True)
    _, binding = O.bounded_json(private / "fresh-source-binding.json")
    _, raw = O.bounded_json(private / "capability.json")
    subject.update(freshSourceBindingSha256=T.sha(binding), capabilitySha256=T.sha(raw),
                   freshSourceEvidenceSha256=C.digest(root / "out/build/source-evidence.json")["sha256"],
                   toolSha256=C.digest((ndk / BIN / "ld.lld").resolve(strict=True))["sha256"])
    bound = U.bind_subject(binding, raw, subject, env)
    receipt, source_raw = O.bounded_json(root / "out/build/source-evidence.json")
    need(T.sha(source_raw) == bound["freshSourceEvidenceSha256"], "SOURCE_CHANGED")
    notices = {}
    for group in receipt["groups"]:
        group_name = group["group"]
        need(group_name in E.GROUPS and group["noticeCandidates"], "NOTICE_GROUP")
        for entry in group["noticeCandidates"]:
            name = entry["outputName"]
            need(len(E.safe_name(name)) == 1, "NOTICE_NAME")
            key = group_name + "/" + name
            info = C.digest(root / "out/licenses" / key)
            need(key not in notices and info == {k: entry[k] for k in info}, "NOTICE_CHANGED")
            notices[key] = dict(source=entry["sourcePath"], **info)
    C.write_json(private / "notices.json", notices)
    bound["noticeInventorySha256"] = C.digest(private / "notices.json")["sha256"]
    bound["recipeTree"] = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=root,
                                                   text=True).strip()
    bound["reviewRulesSha256"] = review_rules()
    bound["sourceGroups"] = source_groups(receipt, notices)
    bound["admissionSha256"] = C.digest(private / "admission.json")["sha256"]
    T.write_json(private / "subject.json", bound)
    return bound


# A pipe handshake keeps even a very fast command alive for independent
# parent /proc checks. exec preserves the verified PID and inherited limits.
GATE = """import os,sys
gate,tool=map(int,sys.argv[1:3])
if os.read(gate,1)!=b'1':sys.exit(125)
os.close(gate)
import resource
cap=int(sys.argv.pop(3))
resource.setrlimit(resource.RLIMIT_FSIZE,(cap,cap))
os.execve(tool,sys.argv[3:],os.environ)
"""


def execute(command, pin, cwd, private, streams, trace=None, seconds=180, cap=C.MAX_FILE, budget=None):
    need(type(cap) is int and 0 < cap <= C.MAX_FILE, "FILE_CAP")
    uid, _ = T.nonroot_runner()
    env = T.trusted_env(private / "home", private / "tmp")
    tool = Path(command[0])
    need(C.digest(tool)["sha256"] == pin, "TOOL_PIN")
    need(shutil.disk_usage(private).free >= T.MIN_DISK_FREE, "DISK")
    deadline = time.monotonic() + min(seconds, O.MAX_CHILD_SECONDS)
    with supervised() as scope, E.held(tool.parent, tool.name, {"bytes": tool.stat().st_size, "sha256": pin}, C.MAX_FILE) as held, (trace or streams / "stdout.bin").open("xb") as out, (
            streams / "stderr.bin").open("xb") as err:
        fd = held.fileno()
        need(os.path.samestat(os.fstat(fd), tool.stat()), "TOOL_IDENTITY")
        read, write = os.pipe()
        child, known = None, []
        try:
            scope.child = child = subprocess.Popen([sys.executable, "-I", "-B", "-c", GATE, str(read), str(fd), str(cap), *command],
                                     stdin=subprocess.DEVNULL, stdout=out, stderr=err, env=env,
                                     cwd=cwd, pass_fds=(read, fd), start_new_session=True,
                                     preexec_fn=T.child_limits)
            row = T.proc_record(child.pid, uid)
            known.append(row)
            need(row["sid"] == row["pgrp"] == child.pid and
                 T.owned_census(uid, child.pid) == known, "GROUP")
            T.verify_live_limits(child.pid, uid)
            if budget:
                budget.sample(force=True)
                need(scope.sample() == 1, "REPLAY_PROCESS")
            os.write(write, b"1")
            while child.poll() is None:
                need(time.monotonic() < deadline, "TIMEOUT")
                need(scope.sample() <= 1, "DESCENDANT")
                if budget:
                    budget.sample()
                need(shutil.disk_usage(private).free >= T.MIN_DISK_FREE, "DISK")
                time.sleep(.025)
            if budget:
                budget.sample(force=True)
                budget.peaks.update(processSamples=scope.samples, peakProcesses=scope.peak)
            need(not T.owned_census(uid, child.pid), "SURVIVOR")
            need(os.path.samestat(os.fstat(fd), tool.stat()) and C.digest(tool)["sha256"] == pin,
                 "TOOL_CHANGED")
            return child.returncode
        finally:
            os.close(read)
            os.close(write)


def unpack(f, replay, budget):
    """Read actual LLD TAR, never follow or create archive links."""
    inputs = {}
    expected = E.tar_preflight(f)
    need(len(expected) <= R.REPLAY_ENTRIES and sum(x[2] for x in expected) <= R.REPLAY_BYTES,
         "REPLAY_UNPACK_BOUND")
    directories = set()
    budget.sample(force=True)
    with tarfile.open(fileobj=f, mode="r:") as archive:
        seen = []
        for member in archive:
            seen.append((member.name, member.type, member.size))
            parts = E.safe_name(member.name)
            need(parts[0] == "reproduce" and len(parts) > 1 and member.isfile()
                 and 0 < member.size <= C.MAX_FILE, "REPRO_MEMBER")
            if member.name.endswith(".ver"):
                need(member.size <= R.SCRIPT_CAP, "VERSION_SCRIPT")
            path = replay.joinpath(*parts[1:])
            directories.update("/".join(parts[1:i]) for i in range(2, len(parts)))
            need(len(directories) + len(expected) + 1 <= R.REPLAY_ENTRIES, "REPLAY_DIRECTORY_BOUND")
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as src, path.open("xb") as dst:
                while block := src.read(E.MIB):
                    dst.write(block)
                    budget.sample()
            meta = C.digest(path)
            need(meta["bytes"] == member.size, "REPRO_SIZE")
            inputs["/".join(parts[1:])] = meta
        need(seen == expected, "REPRO_HEADERS")
    need({"response.txt", "version.txt"} < inputs.keys(), "REPRO_CONTENTS")
    budget.sample(force=True)
    return inputs


def selected_inputs(start, trace, replay, inputs):
    """Resolve trace rows against actual reproduced bytes, never by basename."""
    cwd = Path(start["cwd"])
    archives, selected = {}, []
    for line in trace:
        need(len(line) <= 8192 and len(selected) < 30000, "TRACE_BOUND")
        token = line.decode("utf-8", "strict").rstrip("\n")
        match = re.fullmatch(r"(.+)\(([^()]+)\)", token)
        path = match[1] if match else token
        key = os.path.abspath(cwd / path).lstrip("/")
        need(key in inputs and key not in ("response.txt", "version.txt"), "TRACE_INPUT")
        row = {"input": key}
        if match:
            if key not in archives:
                with E.held(replay, key, inputs[key], C.MAX_FILE) as stream:
                    members = E.ar_inventory(stream, inputs[key]["bytes"])
                by_name = {}
                for offset, member in members.items():
                    by_name.setdefault(member["name"], []).append(dict(offset=offset, **member))
                archives[key] = by_name
            hits = archives[key].get(match[2], [])
            need(len(hits) == 1, "TRACE_AMBIGUOUS_MEMBER")
            row["member"] = hits[0]
        selected.append(row)
    need(selected, "TRACE_EMPTY")
    return selected


# buildall prepends the NDK bin directory, whose ld aliases ld.lld.
# Meson probes its build machine. FFmpeg d32b387f configure independently
# defaults its host compiler/linker to gcc (set_default preserves nonempty
# lower-case host_cc/host_ld). Keep both native routes off the Android alias.
# PATH, Android CC/CXX, cross files and the owner policy remain unchanged.
HOST_GCC = "/usr/bin/gcc -B/usr/bin/ -fuse-ld=bfd"
BUILD_COMPILERS = {"CC_FOR_BUILD": HOST_GCC,
                   "CXX_FOR_BUILD": "/usr/bin/g++ -B/usr/bin/ -fuse-ld=bfd",
                   "host_cc": HOST_GCC, "host_ld": HOST_GCC}


def build_machine_tools():
    tools = {}
    try:
        for name, pattern in (("gcc", r"x86_64-linux-gnu-gcc-[0-9]+"),
                              ("g++", r"x86_64-linux-gnu-g\+\+-[0-9]+"),
                              ("ld.bfd", r"x86_64-linux-gnu-ld\.bfd")):
            binary = (Path("/usr/bin") / name).resolve(strict=True)
            need(binary.parent == Path("/usr/bin") and re.fullmatch(pattern, binary.name)
                 and os.access(binary, os.X_OK) and not binary.stat().st_mode & 0o022, "TOOLCHAIN_MISMATCH")
            tools[name] = dict(file=binary.name, **C.digest(binary))
    except (OSError, ValueError, RuntimeError):
        raise ValueError("TOOLCHAIN_MISMATCH") from None
    return dict(commands=dict(BUILD_COMPILERS), binaries=tools)


def build_machine_env(config):
    need(config["buildMachine"] == build_machine_tools(), "TOOLCHAIN_MISMATCH")
    return dict(BUILD_COMPILERS)


def run_after_sources(root, env, private, stage, failure=None):
    """No ordinary fallback. The caller retains custody through verification."""
    root = C.canonical(root)
    ndk = C.canonical(Path(env["ANDROID_HOME"]) / "ndk/30.0.16248370")
    base = C.canonical(env["RUNNER_TEMP"])
    T.private_root(private)
    need(private.parent == base and not any(private.iterdir()), "REQUEST_REFUSED")
    work = C.canonical(root / "work")
    work.chmod(0o700)
    subject = qualify(root, private, ndk, env, stage)
    stage("TOOLCHAIN")
    copy, cfg, pin = overlay(ndk, private, work, subject)
    build = work / "mpv-android/buildscripts"
    sdk = build / "sdk"
    need(sdk.resolve() == sdk, "SDK_ALIAS")
    (sdk / "bin").mkdir(parents=True, exist_ok=True)
    need(sdk.resolve() == sdk and (sdk / "bin").resolve() == sdk / "bin", "SDK_ALIAS")
    (sdk / "android-ndk-r30").symlink_to(copy, target_is_directory=True)
    gas = sdk / "bin/gas-preprocessor.pl"
    with (work / "gas-preprocessor/gas-preprocessor.pl").open("rb") as source, gas.open("xb") as target:
        shutil.copyfileobj(source, target)
    gas.chmod(0o700)
    child_env = T.trusted_env(private / "home", private / "tmp")
    child_env["PATH"] = f"{base}/meson/bin:{base}/rf-host-tools/usr/bin:/usr/bin:/bin"
    tmp = work / ".link-tmp"
    tmp.mkdir(mode=0o700)
    child_env["TMPDIR"] = str(tmp)
    commands = [(["./buildall.sh", "--arch", a, "mpv"], {}) for a in G.ARCHES]
    prefixes = dict(zip(("PREFIX64", "PREFIX32", "PREFIX_X64"),
                        (str(build / "prefix" / a) for a in G.ARCHES)))
    commands.append(([str(copy / "ndk-build"), "-C", str(work / "mpv-android/app/src/main"),
                      "-j" + str(len(os.sched_getaffinity(0)))], prefixes))
    reports, slots = {}, {}
    stage("ADMISSION")
    need(D.receipt(D.approve(env)) == D.receipt(subject), "ADMISSION_CHANGED")
    for i, (argv, extra) in enumerate(commands):
        stage(("ARM64", "ARMV7L", "X86_64", "JNI")[i])
        if argv[0] == "./buildall.sh":
            extra = build_machine_env(cfg)
        with (private / f"native-{i}.log").open("xb") as log:
            report = native_command(argv, build, {**child_env, **extra}, log, private, failure)
        K.record_stage(private, reports, f"native-{i}", report)
        slots = K.checkpoint(private, pin, slots)
    stage("PACKAGE")
    package = private / "package"
    package.mkdir(mode=0o700)
    with (private / "package.log").open("xb") as log:
        report = native_command([sys.executable, "-IB", str(root / "android/package.py"),
                                 str(work / "mpv-android/app/src/main/libs"), str(package)], root,
                                dict(child_env, PATH=str(copy / BIN) + ":/usr/bin:/bin"), log, private)
    K.record_stage(private, reports, "package", report)
    return finish(private, pin, C.digest(package / "android-runtime.zip"), reports, slots, stage)


def sample_evidence(private,*,live=False):
    total = entries = 0
    for name in ("ledger", "strips", "generated", "strip-pins", "package", "scratch", "relays", "installed"):
        path = private / name
        if name in ("scratch", "relays", "package", "installed") and not path.exists():
            continue
        stats = T.bounded_tree(path, ledger_state_cap=O.MAX_STATE_BYTES if live and name=="ledger" else None)
        total += stats["bytes"]
        entries += stats["entries"]
    for path in private.iterdir():
        if path.name not in ("ledger", "strips", "generated", "strip-pins", "package", "scratch", "relays", "installed", "ndk", "tmp", "home"):
            total += C.ordinary(path)[1].st_size
            entries += 1
    need(total <= T.MAX_TREE_BYTES and entries <= T.MAX_TREE_ENTRIES, "PRIVATE_BUDGET")
    need(shutil.disk_usage(private).free >= T.MIN_DISK_FREE, "DISK")
    return total


# Literal, colored lines printed by fdf74f68 buildscripts/buildall.sh.
MARKERS = {f"\x1b[1;34m{phase} {target}...\x1b[m\n".encode(): (phase, target)
           for target in O.DEP_GROUPS for phase in ("Preparing", "Building")}
PHRASES = {b"Can't find toolchain inside NDK\n": "NDK_TOOLCHAIN",
           b"pkg-config is missing!\n": "PKG_CONFIG",
           b"C compiler test failed.\n": "CONFIGURE_CC",
           **{f"\x1b[1;31mTarget {target} not found\x1b[m\n".encode(): "DEPENDENCY"
              for target in O.DEP_GROUPS}}


def native_markers(log):
    path = Path(log.name)
    phase, target, ordinal, phrase = "NONE", "NONE", 0, "NONE"
    info = O.slot_file(path, T.LIMITS["FSIZE"])
    need(E.ident(os.fstat(log.fileno())) == E.ident(E.plain(path)), "LOG_IDENTITY")
    if info["bytes"]:
        with E.held(path.parent, path.name, info, T.LIMITS["FSIZE"]) as stream:
            # Ignore entire overlong lines, including suffixes resembling a marker.
            continuation = False
            for _ in range(500000):
                line = stream.readline(4096)
                if not line:
                    break
                skip, continuation = continuation, not line.endswith(b"\n")
                if skip or continuation:
                    continue
                if line in MARKERS:
                    phase, target = MARKERS[line]
                    ordinal = min(ordinal + 1, 2 * len(O.DEP_GROUPS))
                    phrase = "NONE"
                elif line in PHRASES:
                    phrase = PHRASES[line]
                elif b"ERROR: Unable to detect linker for compiler \x60" in line:
                    phrase = "MESON_LINKER"
                elif line.endswith(b": meson: command not found\n"):
                    phrase = "MESON_MISSING"
                elif line.endswith(b": ninja: command not found\n"):
                    phrase = "NINJA_MISSING"
                elif line.endswith(b"-clang: command not found\n"):
                    phrase = "CLANG_MISSING"
            else:
                need(False, "LOG_BOUND")
    return dict(phase=phase, target=target, markerOrdinal=ordinal, phrase=phrase)


def held_json(path, cap):
    info = C.digest(path, cap)
    with E.held(path.parent, path.name, info, cap) as raw:
        return E.strict_json(raw.read())


def ledger_markers(private):
    state = held_json(private / "ledger/owner-state.json", O.MAX_STATE_BYTES)
    roles, calls = state["completedRoles"], state["calls"]
    allowed = {a + "-" + r for a, r in C.exact_roles(Path("/")).values()}
    need(state["schema"] == "android-private-link-state-v1" and
         state["configSha256"] == C.digest(private / "config.json", E.MIB)["sha256"] and
         type(roles) is list and len(set(roles)) == len(roles) and set(roles) <= allowed and
         type(calls) is int and len(roles) <= calls <= O.MAX_CALLS and type(state["failed"]) is bool,
         "OWNER_STATE_REFUSED")
    return dict(recordedRoles=len(roles), calls=calls, ledgerFailed=state["failed"])


def refusal_marker(private):
    path = private / "launcher-refusal.json"
    if not path.exists():
        return {"refusal": "NONE"}
    record = held_json(path, 16384)
    code = record["reason"]
    result = {"refusal": code if code in Result.REASONS and code != "OK" else "UNKNOWN"}
    if code == "OWNER_UNKNOWN_OPTION" and "option" in record:
        result["option"] = O.public_option(record["option"])
    if code == "OWNER_UNKNOWN_SHARED" and "shared" in record:
        result["shared"] = O.public_shared(record["shared"])
    if code == "OWNER_OUTPUT_SCOPE" and "output" in record:
        result["output"] = O.public_output(record["output"])
    return result


@contextmanager
def native_scope(private, log, failure):
    scope = None
    primary = None
    sample_phase = None
    owner_failure = None
    try:
        with supervised(allow_exited_empty_limits=True, allow_exited_terminal_rows=True) as scope:
            try:
                yield scope
                primary = scope.child.poll() if scope.child is not None else None
                scope.observation_phase = "SCOPE_FINALIZE"
            except Exception as error:
                primary = scope.child.poll() if scope.child is not None else None
                if getattr(scope,"observation_phase",None)=="PROCESS_SAMPLE":
                    sample_phase=scope.sample_phase
                    if isinstance(error,T.ProcOwnerRefused):
                        owner_failure=T.owner_diagnostic(error.diagnostic)
                raise
    except Exception:
        if failure is not None and scope is not None:
            rc = scope.child.returncode if scope.child is not None else None
            category = ("UNKNOWN" if rc is None else "SIGNAL" if rc < 0 else
                        {0: "OK", 125: "REFUSED", 126: "EXEC", 127: "MISSING"}.get(rc, "NONZERO"))
            failure.update(observationPhase=getattr(scope, "observation_phase", "START"),
                           returnClass=category,
                           primaryBeforeCleanup=("PENDING_OR_NOT_STARTED" if primary is None else
                               "SIGNAL" if primary < 0 else
                               {0: "OK", 125: "REFUSED", 126: "EXEC", 127: "MISSING"}.get(primary, "NONZERO")),
                           peakProcesses=min(scope.peak, T.LIMITS["NPROC"]),
                           cleanupVerified=scope.cleanup_verified)
            if sample_phase is not None:
                failure.update(processSamplePhase=sample_phase,
                               exitedEmptyLimitSamples=min(scope.exited_empty_limits,1000000),
                               exitedTerminalStatSamples=min(scope.exited_terminal_rows,1000000))
                if owner_failure is not None:
                    failure["procOwnerDiagnostic"] = owner_failure
            # Projection is diagnostic only. Invalid material cannot mask the
            # primary failure or supply arbitrary result fields.
            for name, project, arg in (("log", native_markers, log), ("ledger", ledger_markers, private),
                                       ("launcher", refusal_marker, private)):
                try:
                    failure.update(project(arg))
                except Exception:
                    failure[name] = "UNAVAILABLE"
        raise


def native_command(argv, cwd, env, log, private, failure=None):
    peak = sample_evidence(private)
    # startNs is immutable for the lifetime of this ledger. Read it only
    # when no native child is running: the owner atomically replaces the
    # state file while a live sample could otherwise mix two generations.
    state_path = private / "ledger/owner-state.json"
    start_state = O.bounded_json(state_path,O.MAX_STATE_BYTES)[0]
    need(type(start_state["startNs"]) is int,"OWNER_STATE_REFUSED")
    deadline_state = {"startNs":start_state["startNs"]}
    O.remaining_seconds(deadline_state,time.monotonic_ns())
    journal = Path(log.name).with_suffix(".processes.jsonl")
    with journal.open("xb", buffering=0) as history, native_scope(private, log, failure) as scope:
        scope.journal = history
        scope.child = child = subprocess.Popen(argv, cwd=cwd, env=env, start_new_session=True,
                                               stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                               preexec_fn=T.child_limits)
        while child.poll() is None:
            scope.observation_phase="PROCESS_SAMPLE"
            scope.sample()
            scope.observation_phase="LEDGER_DEADLINE"
            O.remaining_seconds(deadline_state, time.monotonic_ns())
            scope.observation_phase="LIVE_EVIDENCE_SAMPLE"
            peak = max(peak, sample_evidence(private,live=True))
            time.sleep(.1)
        scope.observation_phase="CHILD_TERMINAL"
        refusal = private / "launcher-refusal.json"
        if refusal.exists():
            code = T.read_json(refusal)["reason"]
            raise ValueError(code if code in Result.REASONS and code != "OK" else "NATIVE")
        need(child.returncode == 0 and scope.peak > 0, "NATIVE")
        scope.observation_phase="FINAL_EVIDENCE_SAMPLE"
        peak = max(peak, sample_evidence(private))
    final_state = O.bounded_json(state_path,O.MAX_STATE_BYTES)[0]
    need(type(final_state["startNs"]) is int and final_state["startNs"]==deadline_state["startNs"] and
         final_state["configSha256"]==start_state["configSha256"],"OWNER_STATE_REFUSED")
    need(C.digest(journal)["sha256"] == scope.history.hexdigest(), "PROCESS_LOG_CHANGED")
    return dict(samples=scope.samples, peakProcesses=scope.peak, peakEvidenceBytes=peak,
                processHistorySha256=scope.history.hexdigest(), ownedCleanupVerified=True,
                exitedEmptyLimitSamples=scope.exited_empty_limits,
                exitedTerminalStatSamples=scope.exited_terminal_rows)



def replay_one(slot, before, tool, pin, private, *, verify=False, ordinary_android_unwind=False):
    need(type(ordinary_android_unwind) is bool and not (verify and ordinary_android_unwind), "REPLAY_PROFILE")
    record, _ = O.bounded_json(slot / "terminal.json")
    need(record["toolSha256"] == pin and C.digest(before) == record["output"], "BEFORE_CHANGED")
    with tempfile.TemporaryDirectory(dir=T.private_root(private / "scratch")) as tmp, ExitStack() as stack:
        stack.enter_context(E.held(before.parent, before.name, record["output"], C.MAX_FILE))
        files = {}
        for name in ("reproduce.tar", "link.map", "why.txt", "trace.txt"):
            info = record["materials"][name]
            need(C.digest(slot / name) == info, "MATERIAL_CHANGED")
            files[name] = stack.enter_context(E.held(slot, name, info, C.MAX_FILE))
        start_info = C.digest(slot / "start.json", E.CAPS["argv.json"])
        start = E.strict_json(stack.enter_context(E.held(slot, "start.json", start_info,
                                                       E.CAPS["argv.json"])).read())
        need(start["output"] == str(before) and start["toolSha256"] == pin and
             all(start[k] == record[k] for k in ("abi", "role", "seedSha256")), "COMMAND_BINDING")
        expanded = []
        responses = iter(enumerate(start["responses"]))
        for arg in start["originalArgv"]:
            if not arg.startswith("@"):
                expanded.append(arg)
                continue
            i, response = next(responses)
            need(str(C.absolute_operand(arg[1:], Path(start["cwd"]))) == response["path"], "COMMAND_BINDING")
            info = {k: response[k] for k in ("bytes", "sha256")}
            rsp = stack.enter_context(E.held(slot, f"input-rsp-{i}.bin", info, C.MAX_RESPONSE))
            expanded.extend(C.response_tokens(rsp.read(), C.MAX_EXPANDED_ARGS - len(expanded)))
        need(next(responses, None) is None, "COMMAND_BINDING")
        version = R.version_input(expanded, Path(start["cwd"]), before, start["role"])
        replay = Path(tmp)
        budget = R.Budget(private, replay)
        inputs = unpack(files["reproduce.tar"], replay, budget)
        script = None
        if version:
            script = (Path(start["cwd"]) / version).as_posix().lstrip("/")
            need(script in inputs, "VERSION_SCRIPT")
            expected = R.version_bytes(start["role"])[1]
            need(R.hold_version(stack, replay, script, expected) == inputs[script], "VERSION_SCRIPT")
        kinds = R.binary_inputs(replay, {k: v for k, v in inputs.items() if k != script})
        if script:
            kinds[script] = "linker-script"
        selected = selected_inputs(start, files["trace.txt"], replay, inputs)
        need(all(x["input"] != script for x in selected), "VERSION_SCRIPT")
        # Bound simultaneous descriptors. Keep command and captured TAR held
        # throughout, verify every materialized input before and after exec.
        identities = {k: E.ident(E.plain(replay / k)) for k in inputs}
        for key, info in inputs.items():
            with E.held(replay, key, info, C.MAX_FILE):
                pass
        response = stack.enter_context(E.held(replay, "response.txt", inputs["response.txt"], C.MAX_RESPONSE))
        args = C.response_tokens(response.read())
        if ordinary_android_unwind:
            operands = R.parse(args, inputs, before.name, script, ordinary_unwind_kinds=kinds)
        else:
            operands = R.parse(args, inputs, before.name, script)
        output = C.command_output(args, replay)
        need(output == replay / before.name and not output.exists(), "REPLAY_OUTPUT")
        need(not any((replay / n).exists() for n in ("link.map", "why.txt", "stdout.bin", "stderr.bin")),
             "REPLAY_COLLISION")
        command = [str(tool), "@response.txt"]
        rc = execute(command, pin, replay, private, replay, None, 180, C.MAX_FILE, budget)
        need(rc == 0 and C.digest(output) == record["output"], "REPLAY_MISMATCH")
        for key, info in inputs.items():
            need(E.ident(E.plain(replay / key)) == identities[key], "REPLAY_INPUT_CHANGED")
            with E.held(replay, key, info, C.MAX_FILE):
                pass
        expected_files = set(inputs) | {"stdout.bin", "stderr.bin", "link.map", "why.txt", output.name}
        need({p.relative_to(replay).as_posix() for p in replay.rglob("*") if not p.is_dir()}
             == expected_files, "REPLAY_EXTRA")
        retained = private / "relays" / slot.name
        if verify:
            need(C.digest(retained / "relink.so") == C.digest(output) and
                 C.digest(retained / "relink-response.txt") == inputs["response.txt"] and
                 O.bounded_json(retained / "relocation.json")[0] == {
                     "argv": command, "operands": operands, "originalCommand": start_info,
                     "response": inputs["response.txt"]}, "REPLAY_MISMATCH")
            return inputs, kinds, selected
        retained.mkdir(mode=0o700)
        for path, name, expected in ((output, "relink.so", record["output"]),
                                     (replay / "response.txt", "relink-response.txt", inputs["response.txt"])):
            with E.held(replay, path.name, expected, C.MAX_FILE) as src, (retained / name).open("xb") as dst:
                shutil.copyfileobj(src, dst)
            need(C.digest(retained / name) == expected, "RETAIN_CHANGED")
        C.write_json(retained / "relocation.json", {"argv": command, "operands": operands,
                     "originalCommand": start_info, "response": inputs["response.txt"]})
        budget.sample(force=True)
        return {"inputs": inputs, "kinds": kinds, "selected": selected, "rawReplay": record["output"],
                "retained": O.slot_manifest(retained, O.FILE_CAP)[0], "budget": budget.peaks,
                "materials": record["materials"], "originalCommand": start_info,
                "replayArgv": command, "response": inputs["response.txt"],
                "expandedArgvSha256": T.sha(E.canonical(args)),
                "selectedSha256": T.sha(E.canonical(selected))}


def driver_version(args):
    # Meson 1.12.1 guess_nix_linker invokes clang -Wl,--version. Clang
    # adds the normal Android executable defaults, including "-o a.out".
    if args.count("--version") != 1 or args.count("-m") != 1 or "-pie" not in args:
        return False
    if any(arg in ("-shared", "--shared", "-r", "--relocatable") or arg.startswith("@") for arg in args):
        return False
    i = args.index("-m")
    return (args[i+1:i+2] in (["aarch64linux"], ["armelf_linux_eabi"], ["elf_x86_64"]) and
            any(args[k:k+2] == ["-o", "a.out"] for k in range(len(args))))


def version_banner(path):
    # Return only a bounded numeric version from a successful held tool.
    info = C.digest(path, 512)
    with E.held(path.parent, path.name, info, 512) as stream:
        match = re.fullmatch(rb"(?:Debian )?LLD ([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})"
                             rb"(?: \([ -~]{1,320}\))? \(compatible with GNU linkers\)\n?", stream.read())
    need(match, "VERSION")
    return b"LLD " + match[1] + b" (compatible with GNU linkers)\n"


def libass_help(path):
    # Fixed capability projection only: Libtool 2.4.7's GNU linker tests
    # grep no-whole-archive and supported targets:.* elf. Never relay
    # the actual linker path, help text or arbitrary output line.
    info=C.digest(path,64*1024)
    with E.held(path.parent,path.name,info,64*1024) as stream:
        lines=stream.read().splitlines()
    require_whole=[l for l in lines if re.fullmatch(
        rb"  --no-whole-archive[ ]+Do not force load of all members in a static library \(default\)",l)]
    require_elf=[l for l in lines if re.fullmatch(rb"[^\x00-\x1f]{1,4096}: supported targets: elf",l)]
    need(len(require_whole)==len(require_elf)==1,"VERSION")
    return b"--no-whole-archive\nld.lld: supported targets: elf\n"


def launch(private, config_sha, argv, action="link"):
    private = T.private_root(private)
    cfg, raw = O.bounded_json(private / "config.json")
    need(T.sha(raw) == config_sha and cfg["mode"] == T.MODE and cfg["toolSha256"] == O.GPL_LINKER_SHA,
         "LAUNCHER_PIN")
    s = cfg["subject"]
    check_launcher(private, s)
    work, ledger = T.private_root(cfg["work"]), private / "ledger"
    if action == "strip":
        return strip_call(private, cfg, argv)
    need(action == "link", "ACTION")
    tool = private / "ndk" / BIN.parent / "original/ld.lld"

    def run(command, cwd, trace, slot, cap, seconds):
        with ExitStack() as held:
            if trace is not None:
                args, _ = C.expand(argv, cwd, work)
                output = C.command_output(args, cwd)
                _, role = C.exact_roles(work)[output]
                version = R.version_input(args, cwd, output, role)
                if version:
                    template, generated = R.version_bytes(role)
                    R.hold_version(held, cwd.parent, Path(version).with_suffix(".v").as_posix(), template)
                    R.hold_version(held, cwd, version, generated)
            rc = execute(command, cfg["toolSha256"], cwd, private, slot, trace, seconds, cap)
        if rc==0 and trace is None and command[1:] in (list(O.SAFE_QUERY),["-v"]):
            # Existing direct version and the separately admitted direct metadata -v
            # use the same held numeric projection as the driver query.
            sys.stdout.buffer.write(version_banner(slot/"stdout.bin"))
        elif rc==0 and trace is None and command[1:]==["--help"]:
            # Owner admits only exact direct metadata, with no link operand.
            sys.stdout.buffer.write(libass_help(slot/"stdout.bin"))
        elif rc == 0 and trace is None and driver_version(command[1:]):
            # Already classified and executed by the ordinary owner path.
            # No new permitted commands, no query bypass or selected credit.
            sys.stdout.buffer.write(version_banner(slot / "stdout.bin"))
        return rc

    with O.owner_lock(ledger):
        return O.run_one(cfg, config_sha, work, ledger, tool, argv, Path.cwd(), run)


def overlay(ndk, private, work, subject):
    """Copy once. Never rename, hardlink or replace the installed SDK."""
    T.private_root(private)
    T.private_root(work)
    O.disjoint(private, work, ndk)
    need("Pkg.Revision = 30.0.16248370" in (ndk / "source.properties").read_text().splitlines(), "NDK")
    for name in ("ledger", "home", "tmp", "generated", "scratch", "relays"):
        (private / name).mkdir(mode=0o700)
    copy = private / "ndk"
    shutil.copytree(ndk, copy, symlinks=True)
    tools = {}
    for name in sorted(E.TOOLS | {"llvm-ar", "llvm-ranlib", "clang++"}):
        path = (copy / BIN / name).resolve(strict=True)
        need(path.is_relative_to(copy), "NDK_ALIAS")
        tools[name] = C.digest(path)
        need(tools[name] == C.digest((ndk / BIN / name).resolve(strict=True)), "NDK_COPY")
    need(tools["ld.lld"]["sha256"] == subject["toolSha256"] == O.GPL_LINKER_SHA, "LINKER_PIN")
    cfg = dict(mode=T.MODE, work=str(work), subject=subject, tools=tools, buildMachine=build_machine_tools(),
               toolSha256=O.GPL_LINKER_SHA, seedMetadataSha256=subject["freshSourceBindingSha256"])
    C.write_json(private / "config.json", cfg)
    pin = C.digest(private / "config.json")["sha256"]
    O.initial_state(private / "ledger", pin, time.monotonic_ns())
    originals = copy / BIN.parent / "original"
    originals.mkdir()
    for name, action in (("ld.lld", "link"), ("llvm-strip", "strip")):
        launcher = copy / BIN / name
        real = originals / name
        shutil.copy2(launcher, real)
        need(C.digest(real) == tools[name] and launcher.parent.resolve() == launcher.parent, "REAL_TOOL")
        launcher.unlink()
        script = Path(__file__).resolve()
        launcher.write_text(f"#!{sys.executable} -I\nimport os,sys\n"
                            f"os.execv(sys.executable,[sys.executable,'-I','-B',{str(script)!r},"
                            f"{action!r},{str(private)!r},{pin!r},*sys.argv[1:]])\n")
        launcher.chmod(0o700)
    (private / "strips").mkdir(mode=0o700)
    (private / "strip-pins").mkdir(mode=0o700)
    return copy, cfg, pin


def strip_paths(cfg, argv, cwd):
    """Only final JNI install targets. Keep command and both physical identities."""
    work = Path(cfg["work"])
    main = work / "mpv-android/app/src/main"
    args = list(argv)
    while args and args[0] in ("--strip-unneeded", "--strip-debug", "-g", "-S"):
        args.pop(0)
    if len(args) == 3 and args[0] == "-o":
        _, dest, src = args
    elif len(args) == 3 and args[1] == "-o":
        src, _, dest = args
    else:
        need(len(args) == 1, "STRIP_GRAMMAR")
        src = dest = args[0]
    need(not src.startswith(("-", "@")) and not dest.startswith(("-", "@")), "STRIP_OPERAND")
    source, output = (C.absolute_operand(a, cwd) for a in (src, dest))
    name = "lib/" + output.relative_to(main / "libs").as_posix()
    need(name in G.NATIVES and C.canonical(output.parent) == output.parent, "STRIP_TARGET")
    need(source == output or source == main / "obj/local" / output.parent.name / output.name,
         "STRIP_SOURCE")
    if output.exists() or output.is_symlink():
        C.ordinary(output)
    return name, source, output


def strip_call(private, cfg, argv):
    name, source, output = strip_paths(cfg, argv, Path.cwd())
    slot = private / "strips" / (output.parent.name + "-" + output.name)
    slot.mkdir(mode=0o700)
    before = C.digest(source)
    tool = private / "ndk" / BIN.parent / "original/llvm-strip"
    pin = cfg["tools"]["llvm-strip"]["sha256"]
    # Preserve a byte-for-byte preimage even for in-place llvm-strip.
    with E.held(source.parent, source.name, before, C.MAX_FILE) as held:
        with (slot / "before.so").open("xb") as saved:
            shutil.copyfileobj(held, saved)
    need(C.digest(slot / "before.so") == before == C.digest(source), "STRIP_PREIMAGE")
    rc = execute([str(tool), *argv], pin, Path.cwd(), private, slot)
    need(rc == 0, "STRIP_FAILED")
    C.write_json(slot / "strip.json", dict(input=before, output=C.digest(output), toolSha256=pin,
                                           argv=argv, cwd=str(Path.cwd()), library=name))
    T.write_json(private / "strip-pins" / slot.name, C.digest(slot / "strip.json"))
    return rc


def compare_install(private, cfg, name, before, shipped):
    abi, filename = name.split("/")[1:]
    slot = private / "strips" / (abi + "-" + filename)
    if not slot.exists():
        need(shipped == before, "UNOBSERVED_TRANSFORMATION")
        return {"unchanged": True}
    receipt = T.read_json(private / "strip-pins" / slot.name)
    with E.held(slot, "strip.json", receipt, E.MIB) as stream:
        record = E.strict_json(stream.read())
        need(record["library"] == name and record["input"] == before and record["output"] == shipped and
             record["toolSha256"] == cfg["tools"]["llvm-strip"]["sha256"], "STRIP_CHAIN")
        actual, _, _ = strip_paths(cfg, record["argv"], C.canonical(record["cwd"]))
        need(actual == name, "STRIP_ROLE")
        with E.held(slot, "before.so", before, C.MAX_FILE):
            return {"stripReceiptSha256": receipt["sha256"], "stripInput": before,
                    "stripArgvSha256": T.sha(E.canonical(record["argv"]))}


def check_zip(path, pin, expected):
    need(set(expected) == G.NATIVES, "ZIP_ROLES")
    with E.held(path.parent, path.name, pin, C.MAX_FILE) as f, zipfile.ZipFile(f) as archive:
        need(len(archive.infolist()) == len(expected) and set(archive.namelist()) == set(expected),
             "ZIP_CENSUS")
        for row in archive.infolist():
            info = expected[row.filename]
            E.meta(info, C.MAX_FILE)
            need(row.file_size == info["bytes"] and not row.flag_bits & 1 and
                 row.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) and
                 (row.external_attr >> 16) & 0o170000 in (0, 0o100000), "ZIP_ENTRY")
            with archive.open(row) as data:
                need(E.read_hash(data, row.file_size) == info["sha256"] and not data.read(), "ZIP_BYTES")
    return pin


def collect_generated(work, private):
    deps = work / "mpv-android/buildscripts/deps"
    observations = {}
    for arch in G.ARCHES:
        ff = deps / "ffmpeg" / ("_build_" + arch)
        mpv = deps / "mpv" / ("_build_" + arch)
        sources = {"ffmpeg-config.h": ff / "config.h", "config_components.h": ff / "config_components.h",
                   "mpv-config.h": mpv / "config.h", "version.h": mpv / "common/version.h",
                   "version.h.in": deps / "mpv/common/version.h.in",
                   "version-meson.build": deps / "mpv/common/meson.build",
                   "compile_commands.json": mpv / "compile_commands.json"}
        dest = private / "generated" / arch
        dest.mkdir(mode=0o700)
        observations[arch] = {}
        for name, src in sources.items():
            info = C.digest(src, 64 * E.MIB)
            shutil.copyfile(src, dest / name)
            need(C.digest(dest / name) == info, "GENERATED_CHANGED")
            observations[arch][name] = dict(source=src.relative_to(work).as_posix(), **info)
        G.flags((dest / "ffmpeg-config.h").read_bytes(),
                {"CONFIG_GPL": 1, "CONFIG_GPLV3": 1, "CONFIG_VERSION3": 1, "CONFIG_NONFREE": 0})
        G.flags((dest / "mpv-config.h").read_bytes(), {"HAVE_GPL": 1})
    return observations


def collect_sdk(private, cfg, libs):
    ndk = private / "ndk"
    notices = {}
    for name in ("source.properties", "NOTICE", "package.xml"):
        path = ndk / name
        info = C.digest(path, 64 * E.MIB)
        shutil.copyfile(path, private / "generated" / name)
        need(C.digest(private / "generated" / name) == info, "SDK_METADATA")
        notices[name] = info
    sdk = {}
    for abi, triple in TRIPLES.items():
        source = BIN.parent / "sysroot/usr/lib" / triple / "libc++_shared.so"
        binary = C.digest(ndk / source)
        name = f"lib/{abi}/libc++_shared.so"
        shipped = C.digest(libs / abi / "libc++_shared.so")
        need(binary == shipped, "SDK_BINARY_CHANGED")
        with E.held(ndk, source.as_posix(), binary, C.MAX_FILE) as stream:
            E.binary_shape(stream, name)
        sdk[name] = dict(path=source.as_posix(), binary=binary,
                         install=compare_install(private, cfg, name, binary, shipped))
    need(set(sdk) == E.SDK, "SDK_CENSUS")
    return {"metadata": notices, "prebuilts": sdk, "componentSourceVerified": False}


def finish(private, pin, zip_pin, reports, slots, stage=lambda _: None):
    stage("CENSUS")
    need(tuple(reports) == K.STAGES, "STAGE_CENSUS")
    K.processes(private, reports)
    K.checkpoint(private, pin, slots, sealed=True)
    need(not any((private / "scratch").iterdir()) and not any((private / "relays").iterdir()), "REPLAY_FRESH")
    cfg, raw = O.bounded_json(private / "config.json")
    need(T.sha(raw) == pin, "CONFIG_CHANGED")
    work = Path(cfg["work"])
    libs = F.M.S.verify_generated_jni_link(work / "mpv-android")
    ledger = private / "ledger"
    with O.owner_lock(ledger):
        census = O.summarize(ledger, pin, cfg, time.monotonic_ns())
        state_pin = C.digest(ledger / "owner-state.json")
        stage("GENERATED")
        generated = collect_generated(work, private)
        stage("SDK")
        sdk = collect_sdk(private, cfg, libs)
        links = {}
        tool = private / "ndk" / BIN.parent / "original/ld.lld"
        for before, (abi, role) in C.exact_roles(work).items():
            name = f"lib/{abi}/lib{role}.so"
            slot = ledger / "captures" / f"{abi}-{role}"
            installed = libs / abi / f"lib{role}.so"
            shipped = C.digest(installed)
            with E.held(libs, f"{abi}/lib{role}.so", shipped, C.MAX_FILE) as f:
                E.binary_shape(f, name)
            stage("REPLAY")
            row = replay_one(slot, before, tool, cfg["toolSha256"], private)
            stage("STRIP")
            install = compare_install(private, cfg, name, row["rawReplay"], shipped)
            links[name] = dict(**row, install=install, shipped=shipped)
        need(set(links) == E.LINKS, "LINK_CENSUS")
        O.summarize(ledger, pin, cfg, time.monotonic_ns())
        T.bounded_tree(ledger)
        T.bounded_tree(private / "strips")
        T.bounded_tree(private / "generated")
        need(cfg["buildMachine"] == build_machine_tools(), "FINAL_TOOL_CHANGED")
        for name, info in cfg["tools"].items():
            path = private / "ndk" / BIN / name
            if name in ("ld.lld", "llvm-strip"):
                path = private / "ndk" / BIN.parent / "original" / name
            need(C.digest(path.resolve(strict=True)) == info, "FINAL_TOOL_CHANGED")
        expected = {name: row["shipped"] for name, row in links.items()}
        expected.update({name: row["binary"] for name, row in sdk["prebuilts"].items()})
        stage("PAYLOAD")
        archive = check_zip(private / "package/android-runtime.zip", zip_pin, expected)
        installed_root = private / "installed"
        installed_root.mkdir(mode=0o700)
        for name, info in expected.items():
            dest = installed_root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with E.held(libs, name[4:], info, C.MAX_FILE) as src, dest.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            need(C.digest(dest) == info, "INSTALL_COPY")
        K.processes(private, reports)
        post = K.checkpoint(private, pin, slots, sealed=True)
        relays = {p.name: O.slot_manifest(p, O.FILE_CAP)[0] for p in (private / "relays").iterdir()}
        need(not any((private / "scratch").iterdir()) and relays == {
            f"{abi}-{role}": links[f"lib/{abi}/lib{role}.so"]["retained"]
            for abi, role in C.exact_roles(work).values()}, "REPLAY_CENSUS")
        need(C.digest(ledger / "owner-state.json") == state_pin, "LEDGER_CHANGED")
        C.write_json(private / "owner-census.json", {"rawSlots": slots, "relays": relays,
                     "beforeSha256": T.sha(E.canonical(slots)), "afterSha256": T.sha(E.canonical(post)),
                     "processStages": reports, "ledger": state_pin})
        C.write_json(private / "observations.json", {
            "ownerCensus": C.digest(private / "owner-census.json"),
            "toolchainReceiptSha256": T.sha(E.canonical(dict(tools=cfg["tools"], metadata=sdk["metadata"]))),
            "runtimeZip": archive, "installedInventorySha256": T.sha(E.canonical(expected)),
            "schema": "android-trusted-local-observation-v1", "subject": cfg["subject"],
            "tools": cfg["tools"], "census": census, "generated": generated, "sdk": sdk,
            "links": links, **T.AUTH_FALSE, **E.NEGATIVE})
        sample_evidence(private)
        return C.digest(private / "observations.json", 32 * E.MIB)


if __name__ == "__main__":
    try:
        need(len(sys.argv) >= 5 and sys.argv[1] in ("link", "strip"), "REQUEST_REFUSED")
        sys.exit(launch(Path(sys.argv[2]), sys.argv[3], sys.argv[4:], sys.argv[1]))
    except Exception as error:
        # Native stdout and stderr stay private. Preserve the first finite
        # refusal even when a configure script swallows the exit status.
        code = Result.reason(error)
        if len(sys.argv) >= 5 and sys.argv[1] in ("link", "strip"):
            try:
                root = T.private_root(sys.argv[2])
                if root.name.startswith("rf-trusted-native-") and C.digest(root / "config.json")["sha256"] == sys.argv[3]:
                    record = {"reason": code}
                    if isinstance(error, O.OptionRefused):
                        record["option"] = error.detail
                    if isinstance(error, O.SharedRefused):
                        record["shared"] = error.detail
                    if isinstance(error, O.OutputRefused):
                        record["output"] = error.detail
                    T.write_json(root / "launcher-refusal.json", record)
            except (OSError, ValueError, T.Refused):
                pass
        Result.emit("STRIP" if sys.argv[1:2] == ["strip"] else "REQUEST", code)
        sys.exit(125)
