"""Ordinary same-build selected-link observation, not a private review or release admission.

All new raw linker streams and reproduction inputs remain in ephemeral runner
scratch. Ordinary nonselected commands use the original copied executable and
unchanged arguments/environment. The existing private/trusted entrypoints are
not invoked, and their admission contracts remain unchanged.
"""
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_link_capture_v2 as C
import android_link_evidence as E
import android_link_trusted_capture as A
sys.path.pop(0)

T, O = A.T, A.O
MODE = "ordinary-selected-link-v1"
PREFIX = "rf-android-ordinary-link-"
TOOLS = ("ld.lld", "llvm-strip")
BINDINGS = {"runtimeZip": "android-runtime.zip", "candidateManifest": "build/fresh-candidate.json",
            "sourceObservation": "build/source-evidence.json", "nativeDynamicObservation": "build/native-link-observation.json",
            "materialsObservation": "build/ordinary-materials.json"}


def need(ok, reason):
    E.need(ok, reason)

# Only predetermined codes leave runner scratch. In particular, an exception
# containing a path, argv, process output or an unknown value is never emitted.
ACTIONS = frozenset(("REQUEST", "PREPARE", "INVOKE", "FINISH", "CLEANUP"))
STAGES = frozenset(("REQUEST", "PREPARE", "INVOKE_LINK", "INVOKE_STRIP", "CLEANUP",
                    "FINISH_ROOT", "FINISH_CONFIG", "FINISH_CENSUS", "FINISH_PACKAGE_BIND",
                    "FINISH_ROLE_READ", "FINISH_REPLAY", "FINISH_STRIP", "FINISH_ROLE_RECHECK",
                    "FINISH_STRIP_CENSUS", "FINISH_SDK", "FINISH_TOOL", "FINISH_FINAL_CENSUS",
                    "FINISH_FINAL_BIND", "FINISH_WRITE"))
ORDINARY_REASONS = frozenset("""
ORDINARY_REQUEST SCRATCH_SCOPE TOOL_ROLE FRESH_SCRATCH NDK_LINKER_PIN NDK_FILE
NDK_COPY_BOUND NDK_COPY_DISK COPIED_TOOL CONFIG PRIOR_REFUSAL COPIED_TOOL_CHANGED
OPERAND ARG_LIMIT RSP_AGGREGATE_LIMIT OUTPUT_OPERAND OUTPUT_DUPLICATE SELECTED_GRAMMAR
STRIP_SELECTED_PREIMAGE WORK_CWD TOOL_COMMAND SELECTED_COMMAND LINK_BINDING INSTALL_CHAIN
ROOT_BINDING CAPTURE_CENSUS REPLAY_FRESH SOURCE_CHANGED CAPTURE_ROLE CAPTURE_CHANGED
STRIP_CENSUS SDK_CHANGED REPLAY_CENSUS CANDIDATE_CHANGED PUBLIC_RECEIPT_BOUND
REPLAY_PROFILE BEFORE_CHANGED MATERIAL_CHANGED COMMAND_BINDING REPRO_MEMBER REPRO_SIZE
REPRO_CONTENTS REPLAY_UNPACK_BOUND REPLAY_DIRECTORY_BOUND REPLAY_COLLISION RETAIN_CHANGED
TRACE_BOUND TRACE_EMPTY VERSION_SCRIPT REPLAY_RESPONSE REPLAY_OUTPUT REPLAY_VALUE
FILE_CAP TOOL_IDENTITY GROUP DESCENDANT REPLAY_OWNER REPLAY_FILE
""".split())


class Progress:
    def __init__(self):
        self.action, self.stage, self.role = "REQUEST", "REQUEST", "NONE"

    def step(self, stage, role="NONE"):
        need(stage in STAGES and (role == "NONE" or role in E.LINKS), "DIAGNOSTIC_SCOPE")
        self.stage, self.role = stage, role

    def failure(self, error):
        need(self.action in ACTIONS and self.stage in STAGES and
             (self.role == "NONE" or self.role in E.LINKS), "DIAGNOSTIC_SCOPE")
        code = str(error)
        if code not in ORDINARY_REASONS:
            code = A.Result.reason(error)
        return {"schema": "android-ordinary-selected-link-failure-v1", "action": self.action,
                "stage": self.stage, "role": self.role, "reason": code,
                "releaseAuthorized": False}


def at(progress, stage, role="NONE"):
    if progress is not None:
        progress.step(stage, role)


def request(env):
    version = env.get("RILLFRAME_CANDIDATE_VERSION", "")
    need(bool(re.fullmatch(r"(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})", version)),
         "VERSION")
    expected = {"RILLFRAME_ANDROID_ORDINARY_SELECTED_LINK": MODE, "RILLFRAME_ANDROID_PROFILE": "gpl",
                "RILLFRAME_ANDROID_LINK_EVIDENCE": "off", "RILLFRAME_ANDROID_EVIDENCE_PUBLISH": "false",
                "GITHUB_REPOSITORY": "blastmann/rillframe-media-runtime", "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_WORKFLOW_REF": "blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main"}
    need(all(env.get(k) == v for k, v in expected.items()) and
         env.get("RILLFRAME_ANDROID_TRUSTED_EVIDENCE", "off") == "off" and
         env.get("RILLFRAME_ANDROID_LINK_PREFLIGHT", "false") == "false" and
         env.get("RILLFRAME_ANDROID_TRUSTED_PREFLIGHT", "false") == "false" and
         bool(re.fullmatch(r"[0-9a-f]{40}", env.get("GITHUB_SHA", ""))) and
         bool(re.fullmatch(r"[1-9][0-9]{0,18}", env.get("GITHUB_RUN_ID", ""))), "ORDINARY_REQUEST")
    return {"version": version, "revision": env["GITHUB_SHA"], "runId": env["GITHUB_RUN_ID"], "attempt": 1}


def private_root(root, private, env):
    root = C.canonical(root)
    private = T.private_root(private)
    temp = C.canonical(env["RUNNER_TEMP"])
    O.disjoint(root, temp)
    need(private.parent == temp and re.fullmatch(PREFIX + r"[A-Za-z0-9]{8}", private.name), "SCRATCH_SCOPE")
    return private


def originals(private, name):
    need(name in TOOLS, "TOOL_ROLE")
    return private / "ndk" / A.BIN.parent / "original" / name


def raw_pin(path):
    return C.digest(C.canonical(path))


def prepare(root, ndk, private, env):
    subject = request(env)
    private = private_root(root, private, env)
    root, ndk = map(C.canonical, (root, ndk))
    work = C.canonical(root / "work")
    O.disjoint(root, private, ndk)
    need(not any(private.iterdir()), "FRESH_SCRATCH")
    need("Pkg.Revision = 30.0.16248370" in (ndk / "source.properties").read_text().splitlines(), "NDK")
    tools = {n: raw_pin((ndk / A.BIN / n).resolve(strict=True)) for n in TOOLS}
    need(tools["ld.lld"]["sha256"] == O.GPL_LINKER_SHA, "NDK_LINKER_PIN")
    source = raw_pin(root / "out/build/source-evidence.json")
    for name in ("home", "tmp", "scratch", "relays", "captures", "strips", "strip-pins", "streams"):
        (private / name).mkdir(mode=0o700)
    total = entries = 0
    for directory, dirs, files in os.walk(ndk, followlinks=False):
        for name in dirs + files:
            p = Path(directory) / name
            s = p.lstat()
            entries += 1
            if p.is_symlink():
                need(p.resolve(strict=True).is_relative_to(ndk), "NDK_ALIAS")
            elif p.is_file():
                total += s.st_size
            else:
                need(p.is_dir(), "NDK_FILE")
            need(total <= T.MAX_TREE_BYTES and entries <= A.R.PRIVATE_ENTRIES, "NDK_COPY_BOUND")
    need(shutil.disk_usage(private).free >= total + T.MIN_DISK_FREE, "NDK_COPY_DISK")
    shutil.copytree(ndk, private / "ndk", symlinks=True)
    (private / "ndk" / A.BIN.parent / "original").mkdir()
    config = {"schema": MODE, "work": str(work), "root": str(root), "ndk": str(ndk),
              "subject": subject, "source": source, "tools": tools,
              "toolSha256": tools["ld.lld"]["sha256"]}
    C.write_json(private / "config.json", config)
    pin = raw_pin(private / "config.json")["sha256"]
    (private / "capture.lock").touch(mode=0o600, exist_ok=False)
    for name in TOOLS:
        wrapper = private / "ndk" / A.BIN / name
        real = originals(private, name)
        need(wrapper.resolve(strict=True).is_relative_to(private / "ndk") and
             raw_pin(wrapper.resolve(strict=True)) == tools[name], "NDK_COPY")
        shutil.copy2(wrapper, real)
        need(raw_pin(real) == tools[name], "COPIED_TOOL")
        wrapper.unlink()
        wrapper.write_text(f"#!{sys.executable} -I\nimport os,sys\n"
                           f"os.execv(sys.executable,[sys.executable,'-I','-B',{str(Path(__file__).resolve())!r},"
                           f"'invoke',{str(private)!r},{pin!r},{name!r},*sys.argv[1:]])\n")
        wrapper.chmod(0o700)
    with tempfile.TemporaryDirectory(dir=private / "scratch") as tmp:
        A.R.Budget(private, Path(tmp)).sample(force=True)
    return pin


def read_config(private, pin, env):
    cfg, raw = O.bounded_json(private / "config.json")
    need(T.sha(raw) == pin and cfg["schema"] == MODE and cfg["subject"] == request(env), "CONFIG")
    private_root(Path(cfg["root"]), private, env)
    need(not os.path.lexists(private / "refused"), "PRIOR_REFUSAL")
    for name in TOOLS:
        need(raw_pin(originals(private, name)) == cfg["tools"][name], "COPIED_TOOL_CHANGED")
    return cfg


def operand(value, cwd):
    """Lexical + physical destination; never execute a selected alias."""
    need(type(value) is str and bool(value) and not any(x in value for x in "\x00\r\n"), "OPERAND")
    candidate = cwd / value
    # Resolve the raw path before lexical normalization: the kernel follows
    # an intermediate symlink before interpreting any following "..".
    actual = candidate.resolve(strict=False)
    lexical = Path(os.path.abspath(candidate))
    return lexical, actual


def classification_args(argv, cwd, work):
    """Read only bounded in-work responses to classify an ordinary invocation.

    Actual selected capture still re-runs the prior strict C.expand/observe
    grammar. This classifier never relaxes that path or reads external files.
    """
    need(len(argv) <= 16384 and sum(len(a.encode()) for a in argv) <= C.MAX_ARG_BYTES, "ARG_LIMIT")
    args, total, count = [], 0, 0
    for arg in argv:
        if arg.startswith("@"):
            lexical, actual = operand(arg[1:], cwd)
            need(C.beneath(lexical, work) and C.beneath(actual, work) and count < 8, "RSP_SCOPE")
            info = C.digest(actual, C.MAX_RESPONSE)
            count += 1
            total += info["bytes"]
            need(total <= C.MAX_RESPONSE, "RSP_AGGREGATE_LIMIT")
            with E.held(actual.parent, actual.name, info, C.MAX_RESPONSE) as f:
                args.extend(C.response_tokens(f.read(), C.MAX_EXPANDED_ARGS - len(args)))
        else:
            args.append(arg)
        need(len(args) <= C.MAX_EXPANDED_ARGS, "ARG_LIMIT")
    return args


def link_destination(args, cwd):
    out = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-o", "--output"):
            i += 1
            need(i < len(args), "OUTPUT_GRAMMAR")
            need(not args[i].startswith("-"), "OUTPUT_OPERAND")
            out.append(operand(args[i], cwd))
        elif a.startswith("--output="):
            need(not a[9:].startswith("-"), "OUTPUT_OPERAND")
            out.append(operand(a[9:], cwd))
        elif a.startswith("--output") or (a.startswith(("-output", "-object", "-opt")) and a != "-omagic"):
            raise ValueError("OUTPUT_GRAMMAR")
        elif a.startswith("-o") and a != "-omagic":
            need(not a[2:].startswith("-"), "OUTPUT_OPERAND")
            out.append(operand(a[2:], cwd))
        elif a == "--":
            # Do not guess whether later output-like operands are options.
            raise ValueError("OUTPUT_GRAMMAR")
        i += 1
    need(len(out) <= 1, "OUTPUT_DUPLICATE")
    return out[0] if out else operand("a.out", cwd)


def selected_like(path, work):
    return C.beneath(path, work) and bool(re.fullmatch(
        r"lib(?:mpv|player|" + "|".join(C.FF) + r")\.so(?:\.\d+)?", path.name))


def selected_link(argv, cwd, work):
    args = classification_args(argv, cwd, work)
    lexical, actual = link_destination(args, cwd)
    roles = C.exact_roles(work)
    if lexical in roles or actual in roles:
        # Preserve current exact selected grammar and canonical output. A
        # relative parent/joined output/alias may not bypass capture.
        strict, responses = C.expand(argv, cwd, work)
        need(C.command_output(strict, cwd) == lexical == actual and lexical in roles, "SELECTED_GRAMMAR")
        O.deny_side_channels(strict, cwd, work, responses)
        return True
    need(not selected_like(lexical, work) and not selected_like(actual, work), "UNEXPECTED_ROLE_OUTPUT")
    return False


STRIP_FLAGS = frozenset(("--strip-unneeded", "--strip-debug", "-g", "-S", "--strip-all", "-s",
                         "--strip-dwo", "--strip-sections", "--discard-all", "-x",
                         "--discard-locals", "-X", "--only-keep-debug"))


def strip_selected(argv, cwd, cfg):
    """Only exact installed strip targets receive observed transformation.
    Recognized ordinary non-final modes keep the original argv byte-for-byte.
    Unknown options/responses and ambiguous final targets fail closed.
    """
    if argv in (["--version"], ["--help"], ["-V"], ["-h"]):
        return False
    inputs, outputs = [], []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in STRIP_FLAGS:
            pass
        elif a in ("-o", "--output"):
            i += 1
            need(i < len(argv), "STRIP_GRAMMAR")
            outputs.append(operand(argv[i], cwd))
        elif a.startswith("--output="):
            outputs.append(operand(a[9:], cwd))
        elif a.startswith("-o") and len(a) > 2:
            outputs.append(operand(a[2:], cwd))
        else:
            need(not a.startswith(("-", "@")), "STRIP_GRAMMAR")
            inputs.append(operand(a, cwd))
        i += 1
    need(bool(inputs) and len(outputs) <= 1 and (not outputs or len(inputs) == 1), "STRIP_GRAMMAR")
    work = Path(cfg["work"])
    libs = work / "mpv-android/app/src/main/libs"
    destinations = outputs or inputs
    all_paths = [p for pair in inputs + destinations for p in pair]
    if any(p.is_relative_to(libs) for p in all_paths):
        # Only the earlier exact grammar, source->destination route, and
        # canonical final installed role are admitted to strip_call.
        A.strip_paths(cfg, argv, cwd)
        return True
    # An in-place strip of a selected original would destroy the replay
    # preimage; no ordinary passthrough is allowed for this unknown chain.
    need(not any(selected_like(p, work) for pair in destinations for p in pair), "STRIP_SELECTED_PREIMAGE")
    return False

def passthrough(tool, argv):
    # Do not reinterpret stdout/stderr, environment, exit, cwd or argument order.
    os.execv(str(tool), [str(tool), *argv])


def invoke(private, pin, name, argv, env):
    private = T.private_root(private)
    with (private / "capture.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            cfg = read_config(private, pin, env)
            work, cwd = Path(cfg["work"]), C.canonical(Path.cwd())
            real = originals(private, name)
            need(C.beneath(cwd, work), "WORK_CWD")
            if name == "llvm-strip":
                if not strip_selected(argv, cwd, cfg):
                    return passthrough(real, argv)
                with tempfile.TemporaryDirectory(dir=private / "scratch") as tmp:
                    A.R.Budget(private, Path(tmp)).sample(force=True)
                    result = A.strip_call(private, cfg, argv)
                    A.R.Budget(private, Path(tmp)).sample(force=True)
                    return result
            need(name == "ld.lld", "TOOL_ROLE")
            selected = selected_link(argv, cwd, work)
            if not selected:
                return passthrough(real, argv)
            def run(command, where, trace):
                need(command[0] == str(real) and where == cwd, "TOOL_COMMAND")
                need(trace is not None, "SELECTED_COMMAND")
                streams = private / "streams" / trace.parent.name
                streams.mkdir(mode=0o700)
                with tempfile.TemporaryDirectory(dir=private / "scratch") as tmp:
                    return A.execute(command, cfg["toolSha256"], where, private, streams, trace,
                                     budget=A.R.Budget(private, Path(tmp)))
            return C.observe(real, cfg["toolSha256"], work, private / "captures",
                             cfg["source"]["sha256"], argv, cwd, run)
        except Exception:
            # A configure script may swallow a refusal. Leave a fixed marker so
            # the candidate cannot later appear to have complete observation.
            if not os.path.lexists(private / "refused"):
                with (private / "refused").open("xb") as f:
                    f.write(b"ORDINARY_LINK_OBSERVATION_REFUSED\n")
            raise


def project(links, installed, bindings, tool):
    E.exact(links, E.LINKS)
    E.exact(installed, E.LINKS | E.SDK)
    E.exact(bindings, BINDINGS)
    for v in [*bindings.values(), *installed.values(), tool]:
        E.meta(v, C.MAX_FILE)
    public = {}
    for name, row in links.items():
        E.exact(row, {"rawReplay", "shipped", "selected", "selectedSha256", "install", "captureTerminal"})
        E.meta(row["rawReplay"], C.MAX_FILE)
        E.meta(row["captureTerminal"], C.MAX_FILE)
        need(row["shipped"] == installed[name] and type(row["selected"]) is list and
             0 < len(row["selected"]) <= A.R.REPLAY_ENTRIES and
             row["selectedSha256"] == T.sha(E.canonical(row["selected"])), "LINK_BINDING")
        install = row["install"]
        if set(install) == {"unchanged"}:
            need(install["unchanged"] is True and row["rawReplay"] == row["shipped"], "INSTALL_CHAIN")
        else:
            E.exact(install, {"stripReceiptSha256", "stripInput", "stripArgvSha256"})
            need(install["stripInput"] == row["rawReplay"] and
                 all(type(install[k]) is str and bool(C.HEX.fullmatch(install[k])) for k in
                     ("stripReceiptSha256", "stripArgvSha256")), "INSTALL_CHAIN")
        public[name] = {k: row[k] for k in ("rawReplay", "shipped", "selectedSha256", "install", "captureTerminal")}
        public[name]["selectedCount"] = len(row["selected"])
    return {"schema": "android-ordinary-selected-link-observation-v1", **bindings, "linker": tool,
            "links": public, "selectedLinkReplayBytesObserved": True,
            "sourceAttributionVerified": False, **E.NEGATIVE}


def finish(root, ndk, private, pin, env, progress=None):
    at(progress, "FINISH_ROOT")
    private = private_root(root, private, env)
    root, ndk = map(C.canonical, (root, ndk))
    with (private / "capture.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        at(progress, "FINISH_CONFIG")
        cfg = read_config(private, pin, env)
        need(cfg["root"] == str(root) and cfg["ndk"] == str(ndk), "ROOT_BINDING")
        work = Path(cfg["work"])
        roles = C.exact_roles(work)
        at(progress, "FINISH_CENSUS")
        need({p.name for p in (private / "captures").iterdir()} ==
             {f"{a}-{r}" for a, r in roles.values()}, "CAPTURE_CENSUS")
        need(not any((private / "scratch").iterdir()) and not any((private / "relays").iterdir()), "REPLAY_FRESH")
        at(progress, "FINISH_PACKAGE_BIND")
        libs = A.F.M.S.verify_generated_jni_link(work / "mpv-android")
        installed = {n: raw_pin(libs / n[4:]) for n in E.LINKS | E.SDK}
        out = root / "out"
        bindings = {k: raw_pin(out / path) for k, path in BINDINGS.items()}
        need(bindings["sourceObservation"] == cfg["source"], "SOURCE_CHANGED")
        A.check_zip(out / BINDINGS["runtimeZip"], bindings["runtimeZip"], installed)
        links = {}
        for before, (abi, role) in roles.items():
            name = f"lib/{abi}/lib{role}.so"
            at(progress, "FINISH_ROLE_READ", name)
            slot = private / "captures" / f"{abi}-{role}"
            terminal = raw_pin(slot / "terminal.json")
            record, _ = O.bounded_json(slot / "terminal.json")
            need(record["schema"] == "android-private-lld-capture-terminal-v1" and
                 record["exitCode"] == 0 and type(record["exitCode"]) is int and
                 record["abi"] == abi and record["role"] == role and record["seedSha256"] == cfg["source"]["sha256"],
                 "CAPTURE_ROLE")
            at(progress, "FINISH_REPLAY", name)
            row = A.replay_one(slot, before, originals(private, "ld.lld"), cfg["toolSha256"], private,
                               ordinary_android_unwind=True)
            at(progress, "FINISH_STRIP", name)
            install = A.compare_install(private, cfg, name, row["rawReplay"], installed[name])
            links[name] = {k: row[k] for k in ("rawReplay", "selected", "selectedSha256")}
            links[name].update(shipped=installed[name], install=install, captureTerminal=terminal)
            at(progress, "FINISH_ROLE_RECHECK", name)
            need(raw_pin(slot / "terminal.json") == terminal, "CAPTURE_CHANGED")
        at(progress, "FINISH_STRIP_CENSUS")
        expected_strip_slots = {n.split("/")[1] + "-" + n.split("/")[2] for n in E.LINKS | E.SDK}
        actual_strip_slots = {p.name for p in (private / "strips").iterdir()}
        need(actual_strip_slots <= expected_strip_slots and actual_strip_slots ==
             {p.name for p in (private / "strip-pins").iterdir()}, "STRIP_CENSUS")
        at(progress, "FINISH_SDK")
        for abi, triple in A.TRIPLES.items():
            name = f"lib/{abi}/libc++_shared.so"
            origin = raw_pin(ndk / A.BIN.parent / "sysroot/usr/lib" / triple / "libc++_shared.so")
            need(origin == installed[name], "SDK_CHANGED")
            A.compare_install(private, cfg, name, origin, installed[name])
        at(progress, "FINISH_TOOL")
        for name in TOOLS:
            need(raw_pin((ndk / A.BIN / name).resolve(strict=True)) == cfg["tools"][name] ==
                 raw_pin(originals(private, name)), "TOOL_CHANGED")
        at(progress, "FINISH_FINAL_CENSUS")
        need(not any((private / "scratch").iterdir()) and
             {p.name for p in (private / "relays").iterdir()} == {f"{a}-{r}" for a, r in roles.values()},
             "REPLAY_CENSUS")
        at(progress, "FINISH_FINAL_BIND")
        need(all(raw_pin(out / path) == bindings[k] for k, path in BINDINGS.items()) and
             all(raw_pin(libs / n[4:]) == v for n, v in installed.items()), "CANDIDATE_CHANGED")
        A.check_zip(out / BINDINGS["runtimeZip"], bindings["runtimeZip"], installed)
        at(progress, "FINISH_WRITE")
        receipt = E.canonical(project(links, installed, bindings, cfg["tools"]["ld.lld"])) + b"\n"
        need(len(receipt) <= 128 * 1024, "PUBLIC_RECEIPT_BOUND")
        with (out / "build/ordinary-selected-link-observation.json").open("xb") as f:
            f.write(receipt)


def cleanup(root, private, env):
    private = private_root(root, private, env)
    # Only the exact mktemp-created sibling owned by this ordinary build.
    shutil.rmtree(private)


def main():
    progress = Progress()
    try:
        action = sys.argv[1]
        if action == "invoke" and len(sys.argv) >= 5:
            progress.action = "INVOKE"
            progress.step("INVOKE_STRIP" if sys.argv[4] == "llvm-strip" else "INVOKE_LINK")
            return invoke(Path(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5:], os.environ)
        if action == "prepare" and len(sys.argv) == 5:
            progress.action = "PREPARE"
            progress.step("PREPARE")
            print(prepare(*map(Path, sys.argv[2:]), os.environ))
            return 0
        if action == "finish" and len(sys.argv) == 6:
            progress.action = "FINISH"
            return finish(*map(Path, sys.argv[2:5]), sys.argv[5], os.environ, progress)
        if action == "cleanup" and len(sys.argv) == 4:
            progress.action = "CLEANUP"
            progress.step("CLEANUP")
            return cleanup(*map(Path, sys.argv[2:]), os.environ)
        raise ValueError("ARGUMENTS")
    except Exception as error:
        # Even reporting failures must not leak arbitrary raw exception text.
        try:
            print(json.dumps(progress.failure(error), sort_keys=True, separators=(",", ":")),
                  file=sys.stderr, flush=True)
        except Exception:
            pass
        raise SystemExit("ANDROID_ORDINARY_SELECTED_LINK_REFUSED") from None


if __name__ == "__main__":
    sys.exit(main())
