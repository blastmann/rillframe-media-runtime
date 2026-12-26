"""Capture producer-side Windows libmpv link evidence, not release approval.

The build invocation and artifacts are controlled by the public producer recipe.
No external downloads or link execution occur in the parser/prepare unit tests.
The collector runs only after an actual producer build.
"""
from __future__ import annotations

import argparse
import archive_evidence
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import threading

TARGET = "libmpv-2.dll"
MAP_NAME = "libmpv-link.map"
ORIGINAL_LINK = "                 link_args: cc.get_supported_link_arguments(['-Wl,-Bsymbolic']),"
CAPTURE_LINK = (
    "                 link_args: cc.get_supported_link_arguments(['-Wl,-Bsymbolic']) + "
    "['-Wl,-Map=' + join_paths(meson.current_build_dir(), 'libmpv-link.map'), '-Wl,--cref'],"
)
ORIGINAL_COMPILE = "meson compile -C build\n"
CAPTURE_COMPILE = "ninja -C build -d keeprsp -v\n"
STRIP_ARGUMENTS = ("--preserve-dates",)
ORIGINAL_STRIP = '"${FFBUILD_CROSS_PREFIX}strip" artifact/mpv.{exe,com} artifact-libmpv/libmpv*.dll\n'
CAPTURE_STRIP = ('"$RILLFRAME_PROOF_STRIP" ' + " ".join(STRIP_ARGUMENTS)
                 + ' artifact/mpv.{exe,com} artifact-libmpv/libmpv*.dll\n')

MAX_TEXT = 128 * 1024 * 1024
MAX_RESPONSE = 16 * 1024 * 1024
MAX_INPUTS = 32000
SOURCE_DATE_EPOCH = 1796309951
EXPECTED_MPV_BUILD_DATE = b"Dec  3 2026 14:59:11"
EXPECTED_PE_COFF_DATE = b"Thu Dec  3 14:59:11 2026"
SHA = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
BASE_MATERIALS = {
    "libmpv-link-command.txt", "response-index.json", MAP_NAME,
    "link-input-intake.json", "libmpv-pe-headers.txt", "toolchain-intake.json",
    "meson-buildoptions.json", "meson-targets.json", "meson-dependencies.json",
    "mpv-config.h", "ffmpeg-config.h", "ffmpeg-config-components.h",
    "ffmpeg-config.mak", "cross.meson", "archive-member-intake.json",
}
POINTER_FIELDS = {"schema", "recipe_revision", "run_id", "run_attempt",
                  "runtime_binary_sha256", "linked_binary_sha256",
                  "producer_link_intake_sha256", "review_artifact_name",
                  "release_authorized"}
INTAKE_FIELDS = {"schema", "recipe_revision", "run_id", "run_attempt",
                 "linked_binary_sha256", "packaged_binary_sha256",
                 "strip_reproduction_matches", "materials",
                 "producer_receipt_shape_complete", "actual_link_closure_verified",
                 "release_authorized"}
MEMBER_LINE = re.compile(r"^([^()\s]+\.a)\(([^()\s]+)\)")
LOAD_LINE = re.compile(r"^\s*LOAD\s+(.+?)\s*$")
ARCHIVE_HEADER = "Archive member included to satisfy reference by file (symbol)"
END_HEADERS = ("Merging program properties",
               "As-needed library included to satisfy reference by file (symbol)",
               "Allocating common symbols",
               "Discarded input sections", "Memory Configuration",
               "Linker script and memory map")


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def replace_one(path, old, new):
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1 or new in text:
        raise ValueError("Pinned upstream source changed; refuse broad link instrumentation")
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(text.replace(old, new))


def prepare(source):
    # Per-target flag only. Adding a global -Map flag would let subsequent
    # compiler probes or mpv.exe links overwrite libmpv's map.
    meson = source / "meson.build"
    script = source / "ci/build-mingw64-full.sh"
    before = meson.read_text(encoding="utf-8")
    if before.count("libmpv = library('mpv',") != 1 or before.count(ORIGINAL_LINK) != 1:
        raise ValueError("Expected exact pinned libmpv target")
    tail = before.split("libmpv = library('mpv',", 1)[1]
    if ORIGINAL_LINK not in tail.split("build_by_default:", 1)[0]:
        raise ValueError("Map flag would not target libmpv")
    original_script = script.read_text(encoding="utf-8")
    if original_script.count(ORIGINAL_COMPILE) != 1 or CAPTURE_COMPILE in original_script:
        raise ValueError("Expected exact pinned Ninja compilation step")
    if original_script.count(ORIGINAL_STRIP) != 1 or CAPTURE_STRIP in original_script:
        raise ValueError("Expected exact pinned packaging strip step")
    replace_one(meson, ORIGINAL_LINK, CAPTURE_LINK)
    # The default Meson backend here is Ninja; -d keeprsp retains the real
    # response files, not reconstructed or inferred argument lists.
    replace_one(script, ORIGINAL_COMPILE, CAPTURE_COMPILE)
    replace_one(script, ORIGINAL_STRIP, CAPTURE_STRIP)


def read_bounded(path, max_bytes=MAX_TEXT):
    if not path.is_file() or path.stat().st_size > max_bytes:
        raise ValueError("Missing or oversized producer evidence")
    with path.open("rb") as stream:
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("Producer evidence grew beyond bound")
    return data


def bounded_command(args, *, timeout, limit, cwd=None):
    """Bound stdout from fixed producer tools before buffering.

    Known Ninja query, archiver listing, PE dump and version operations only.
    Not arbitrary executable, shell input or an untrusted general parser.
    """
    chunks = []
    failure = []
    with subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        def drain():
            total = 0
            try:
                while True:
                    block = child.stdout.read(min(64 * 1024, limit + 1 - total))
                    if not block:
                        return
                    total += len(block)
                    if total > limit:
                        failure.append("Producer tool output exceeds bound")
                        if child.poll() is None:
                            child.kill()
                        return
                    chunks.append(block)
            except OSError:
                failure.append("Producer tool output unavailable")
                if child.poll() is None:
                    child.kill()

        worker = threading.Thread(target=drain, daemon=True)
        worker.start()
        try:
            status = child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            worker.join()
            raise ValueError("Producer tool exceeded time bound")
        worker.join()
        if failure:
            raise ValueError(failure[0])
        if status:
            raise ValueError("Producer tool failed")
    return b"".join(chunks)


def link_command(commands, build=None):
    matches = []
    for command in commands.splitlines():
        tokens = shlex.split(command)
        if build is not None:
            # The exact target may put -o and the map flag inside its response
            # file. The Ninja -s command lists only this target's own command.
            for path in response_paths(command, build):
                raw = read_bounded(path, MAX_RESPONSE)
                response = shlex.split(raw.decode("utf-8"))
                if any(t.startswith("@") or t.startswith("-Wl,@") for t in response):
                    raise ValueError("Nested response files require separate evidence capture")
                tokens.extend(response)
        for index, token in enumerate(tokens[:-1]):
            if token == "-o" and tokens[index + 1] == TARGET:
                matches.append(command)
                break
    if len(matches) != 1:
        raise ValueError("Expected one actual Ninja libmpv target link command")
    return matches[0]


def verify_executed_command(log, command):
    if log.stat().st_size > MAX_TEXT:
        raise ValueError("Oversized producer build log")
    matches = 0
    with log.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            actual = re.sub(r"^\[\d+/\d+\]\s+", "", line.rstrip("\r\n"))
            if actual == command:
                matches += 1
    if matches != 1:
        raise ValueError("Ninja graph command not seen exactly once in actual verbose build")


def response_paths(command, build):
    tokens = shlex.split(command)
    responses = []
    for token in tokens:
        if token.startswith("@"):
            raw = token[1:]
        elif "@" in token and token.startswith("-Wl,"):
            # Don't silently omit an alternate driver/linker response syntax.
            raise ValueError("Unrecognized nested linker response argument")
        else:
            continue
        path = (build / raw).resolve()
        if not path.is_relative_to(build.resolve()) or not path.is_file():
            raise ValueError("Link response file missing or outside controlled build")
        if path not in responses:
            responses.append(path)
    return responses


def parse_map(raw):
    text = raw.decode("utf-8", errors="strict")
    # GNU bfd maps start with a selected-archive member table. Keep the raw
    # map for independent review; do not confuse later discarded sections
    # and cross-references with independently classified final membership.
    rows, loads = set(), set()
    in_members = False
    seen_header = False
    saw_memory_map = False
    pending_reference = False

    def reference_ok(value):
        # ld prints either the causal BFD then its symbol, or just the symbol.
        # Do not parse causal paths as selected inputs. The raw map is retained.
        if value.startswith("("):
            symbol = value
        else:
            cause, sep, ending = value.partition(" (")
            if not sep or not cause or any(ch.isspace() for ch in cause):
                return False
            symbol = "(" + ending
        if not symbol.endswith(")") or not symbol[1:-1].strip():
            return False
        depth = 0
        for i, ch in enumerate(symbol):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth < 0 or (depth == 0 and i != len(symbol) - 1):
                    return False
        return depth == 0

    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped == ARCHIVE_HEADER:
            if seen_header:
                raise ValueError("Duplicate map member header")
            in_members = seen_header = True
            continue
        if stripped in END_HEADERS:
            if pending_reference:
                raise ValueError(f"Missing wrapped archive-member reference at line {number}")
            in_members = False
        if stripped == "Linker script and memory map":
            saw_memory_map = True
        if in_members:
            # GNU ld ldmain.c add_archive_element_callback: selected archive
            # starts at column zero; names >=29 bytes wrap, then the causal
            # reference begins after 30 spaces. Short names pad to column 30.
            if pending_reference:
                if not line.startswith(" " * 30) or not reference_ok(line[30:]):
                    raise ValueError(f"Invalid wrapped archive-member reference at line {number}")
                pending_reference = False
            elif not stripped:
                pass
            else:
                match = MEMBER_LINE.match(line)
                if not match:
                    raise ValueError(f"Unparsed archive-member selection at line {number}")
                selected = match[0]
                try:
                    length = len(selected.encode("ascii"))
                except UnicodeEncodeError as exc:
                    raise ValueError(f"Unsupported archive-member selection encoding at line {number}") from exc
                rest = line[match.end():]
                if length >= 29:
                    if rest:
                        raise ValueError(f"Ambiguous long archive-member selection at line {number}")
                    pending_reference = True
                else:
                    padding = " " * (30 - length)
                    if not rest.startswith(padding) or not reference_ok(rest[len(padding):]):
                        raise ValueError(f"Invalid inline archive-member reference at line {number}")
                rows.add(match.groups())
        if saw_memory_map:
            match = LOAD_LINE.match(line)
            if match:
                loads.add(match[1])
        if len(rows) + len(loads) > MAX_INPUTS:
            raise ValueError("Oversized link input inventory")
    if pending_reference or not seen_header or not saw_memory_map or not rows or not loads:
        raise ValueError("Unrecognized/incomplete GNU linker map; no closure inferred")
    return sorted(rows), sorted(loads)


def actual_input(path, build, allowed_roots):
    p = (build / path).resolve()
    if not any(p.is_relative_to(root) for root in allowed_roots) or not p.is_file():
        return None
    return p


def capture_inputs(members, loads, build, ffbuild_prefix, ar):
    roots = [build.resolve(), ffbuild_prefix.resolve(), Path("/opt/ct-ng").resolve()]
    hashes = {}
    archive_names = {}
    unresolved = []

    def file_record(raw):
        p = actual_input(raw, build, roots)
        if p is None:
            unresolved.append(raw)
            return {"path": raw, "status": "unresolved_outside_or_missing"}
        if p not in hashes:
            hashes[p] = {"sha256": digest(p), "bytes": p.stat().st_size}
        return {"path": raw, "resolved_path": str(p), **hashes[p]}

    selected = []
    for path, member in members:
        item = file_record(path)
        item["member"] = member
        if "resolved_path" in item:
            ap = Path(item["resolved_path"])
            if ap not in archive_names:
                # Names only; no extraction. Archive SHA plus member name is
                # evidence, not an independent exact member hash or license map.
                listing = bounded_command([ar, "t", str(ap)], timeout=120,
                                          limit=MAX_RESPONSE)
                counts = {}
                for name in listing.decode("utf-8").splitlines():
                    counts[name] = counts.get(name, 0) + 1
                archive_names[ap] = counts
            count = archive_names[ap].get(member, 0)
            item["member_name_occurrences"] = count
            if count != 1:
                item["status"] = "unresolved_absent_or_ambiguous_member"
                unresolved.append(f"{path}({member})")
            else:
                item["status"] = "archive_bytes_and_unique_member_name_observed"
        selected.append(item)
    return {"gnu_map_selected_archive_members": selected,
            "gnu_map_load_records": [file_record(path) for path in loads],
            "unresolved_input_names": sorted(set(unresolved)),
            "actual_link_closure_verified": False,
            "component_source_notice_mapping_complete": False}


def copy_evidence(src, dest, max_bytes=MAX_TEXT):
    if not src.is_file() or src.stat().st_size > max_bytes:
        raise ValueError("Missing or oversized required producer material")
    shutil.copyfile(src, dest)
    if digest(src) != digest(dest):
        raise ValueError("Producer evidence changed during copy")


def write_json(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def tool_path(name):
    tokens = shlex.split(name)
    if len(tokens) != 1:
        raise ValueError("Expected one exact tool executable")
    found = shutil.which(tokens[0])
    if not found:
        raise ValueError("Expected producer tool unavailable")
    return str(Path(found).resolve())


def tool_record(name):
    p = tool_path(name)
    return {"path": p, "sha256": digest(Path(p)),
            "version": bounded_command([p, "--version"], timeout=15, limit=64 * 1024).decode("utf-8")[:4096]}


def reproduce_strip(binary, packaged, executable, output):
    # GNU strip otherwise assigns a fresh PE COFF timestamp per invocation.
    # Packaging and this independent strip use the identical tool and flags.
    with tempfile.TemporaryDirectory(prefix="rillframe-strip-", dir=binary.parent) as tmp:
        repro = Path(tmp) / TARGET
        shutil.copyfile(binary, repro)
        subprocess.run([executable, *STRIP_ARGUMENTS, str(repro)], check=True, timeout=120)
        if digest(repro) != digest(packaged):
            # Small failure metadata only; never upload the DLL or normalize bytes.
            write_json(output / "strip-verification-failure.json", {
                "strip_arguments": list(STRIP_ARGUMENTS),
                "linked": {"bytes": binary.stat().st_size, "sha256": digest(binary)},
                "packaged": {"bytes": packaged.stat().st_size, "sha256": digest(packaged)},
                "reproduced": {"bytes": repro.stat().st_size, "sha256": digest(repro)},
                "release_authorized": False,
            })
            raise ValueError("Strip verification does not reproduce packaged binary")


def linker_identity(command, response_tokens):
    # The configured compiler/linker and exact toolchain version must agree.
    # Unsupported link selection or non-Actions environments remain unresolved.
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("GITHUB_REPOSITORY") != "blastmann/rillframe-media-runtime"
            or not os.environ.get("CONTAINER_ID")
            or os.environ.get("RILLFRAME_FRESH_PREFIX_IMAGE_ID")):
        return {"verified_pinned_ld": False, "reason": "producer_identity_unverified"}
    diagnostics = {}
    def known_tool(path):
        resolved = tool_path(path)
        if not Path(resolved).is_relative_to(Path("/opt/ct-ng")):
            return {"status": "outside_pinned_toolchain"}
        return tool_record(resolved)
    try:
        tokens = shlex.split(command) + response_tokens
        compiler = tool_path(os.environ["CXX"])
        if (not tokens or tool_path(tokens[0]) != compiler or any(
                x.startswith(("-B", "-fuse-ld", "--ld-path", "-specs", "--specs", "-wrapper", "--wrapper")) for x in tokens)):
            return {"verified_pinned_ld": False, "reason": "linker_override_or_compiler_mismatch"}
        selected = bounded_command([compiler, "-print-prog-name=ld"], timeout=15, limit=8192).decode().strip()
        configured = known_tool(os.environ["LD"])
        diagnostics["observed_configured_ld"] = configured
        actual = known_tool(selected)
        diagnostics["observed_gcc_selected_ld"] = actual
        if (not configured.get("path") or not actual.get("path") or actual != configured
                or configured["version"].splitlines()[0] != archive_evidence.LD_VERSION):
            return {"verified_pinned_ld": False, "reason": "linker_path_or_version_mismatch", **diagnostics}
        return {"verified_pinned_ld": True, "container_image": archive_evidence.IMAGE,
                "gcc_selected_ld": actual["path"], "configured_ld": configured["path"], "tool": configured,
                "no_linker_override": True, "proof_actions_identity": True}
    except (ValueError, OSError, KeyError, IndexError, subprocess.SubprocessError):
        return {"verified_pinned_ld": False, "reason": "linker_identity_probe_failed", **diagnostics}


def producer_image_observation():
    fresh = os.environ.get("RILLFRAME_FRESH_PREFIX_IMAGE_ID")
    if fresh:
        if (not re.fullmatch(r"sha256:[0-9a-f]{64}", fresh)
                or os.environ.get("GITHUB_ACTIONS") != "true"
                or os.environ.get("GITHUB_REPOSITORY") != "blastmann/rillframe-media-runtime"
                or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
                or os.environ.get("GITHUB_REF") != "refs/heads/main"
                or os.environ.get("GITHUB_WORKFLOW_REF") != "blastmann/rillframe-media-runtime/.github/workflows/windows-whole-fresh-prefix.yml@refs/heads/main"
                or os.environ.get("GITHUB_RUN_ATTEMPT") != "1"):
            raise ValueError("Unbound fresh prefix image observation")
        # Outer job verifies actual local image ID; historical pinned linker
        # classification stays false for this fresh path.
        return "fresh-local-image-id:" + fresh
    return archive_evidence.IMAGE


def source_date_evidence(build_date_object, pe_headers):
    if os.environ.get("SOURCE_DATE_EPOCH") != str(SOURCE_DATE_EPOCH) or os.environ.get("TZ") != "UTC" or os.environ.get("LC_ALL") != "C":
        raise ValueError("Producer source-date environment is not pinned")
    # The pinned MPV source sets builddate to __DATE__ + __TIME__; preserve
    # that enabled feature and verify the actual compiled C object contains it.
    if EXPECTED_MPV_BUILD_DATE + b"\0" not in read_bounded(build_date_object, MAX_RESPONSE):
        raise ValueError("Compiled MPV source date differs from pinned epoch")
    coff = re.findall(rb"^Time/Date\t+[ \t]*([^\r\n]+)$", pe_headers, re.M)
    exports = re.findall(rb"^Time/Date stamp\s+([0-9a-fA-F]+)\s*$", pe_headers, re.M)
    if coff != [EXPECTED_PE_COFF_DATE] or len(exports) != 1 or int(exports[0],16) != SOURCE_DATE_EPOCH:
        raise ValueError("PE COFF/export timestamps differ from pinned source epoch")
    return {"source_date_epoch": SOURCE_DATE_EPOCH, "tz": "UTC", "locale": "C",
            "mpv_build_date": EXPECTED_MPV_BUILD_DATE.decode(),
            "pe_coff_date": EXPECTED_PE_COFF_DATE.decode(), "pe_export_timestamp": SOURCE_DATE_EPOCH,
            "mpv_version_object_sha256": digest(build_date_object)}


def rust_toolchain_evidence(source):
    # rustc/cargo PATH entries may be rustup proxies; bind the selected real
    # executable selected in the subrandr directory after the build, not the
    # proxy's version. Cargo overrides/wrappers mean this is not invocation proof.
    subrandr = source / "subrandr"
    rustup = tool_path("rustup")
    tools = {}
    for name in ("cargo", "rustc"):
        selected = bounded_command([rustup, "which", name], cwd=subrandr, timeout=15, limit=8192).decode().strip()
        path = tool_path(selected)
        if not Path(path).is_relative_to(Path("/opt/rustup/toolchains")):
            raise ValueError("Selected Rust tool outside pinned toolchain")
        tools[name] = tool_record(path)
    tools["rustc"]["verbose_version"] = bounded_command([tools["rustc"]["path"], "-vV"], cwd=subrandr, timeout=15, limit=64*1024).decode()
    lock_sha = digest(subrandr / "Cargo.lock")
    if lock_sha != os.environ.get("SUBRANDR_LOCK_SHA"):
        raise ValueError("Subrandr Cargo.lock changed during build")
    return {"post_build_rustup_selected_tools": tools,
            "cargo_lock_sha256": lock_sha, "cargo_lock_sha256_before_after_match": True,
            "actual_rustc_cargo_invocations_verified": False,
            "raw_dylib_temp_symbol_reproducibility_verified": False}


def collect(source, packaged, log, output, recipe, ar, strip, objdump, ffbuild_prefix):
    build = source / "build"
    link_map = build / MAP_NAME
    binary = build / TARGET
    if output.exists():
        raise ValueError("Producer review evidence directory must be new")
    output.mkdir()
    # Freeze the bounded raw map before parser/command gates can fail.
    if link_map.is_symlink():
        raise ValueError("Aliased raw linker map")
    raw_map = read_bounded(link_map)
    (output / MAP_NAME).write_bytes(raw_map)
    # Use the same pinned source path, executed Ninja graph and logged command.
    graph = bounded_command(["ninja", "-t", "commands", "-s", TARGET],
                            cwd=build, timeout=60, limit=MAX_RESPONSE).decode("utf-8")
    command = link_command(graph, build)
    verify_executed_command(log, command)
    (output / "libmpv-link-command.txt").write_text(command + "\n", encoding="utf-8")
    responses = response_paths(command, build)
    rsp_index = []
    response_tokens = []
    map_argument = f"-Wl,-Map={link_map.resolve()}"
    map_seen = map_argument in shlex.split(command)
    for index, path in enumerate(responses):
        name = f"response-{index:03d}.rsp"
        data = read_bounded(path, MAX_RESPONSE)
        # Retain bytes, not shlex's reconstruction; nested rsp references are
        # unproven and therefore blocked rather than silently dropped.
        tokens = shlex.split(data.decode("utf-8"))
        response_tokens.extend(tokens)
        if any(t.startswith("@") or t.startswith("-Wl,@") for t in tokens):
            raise ValueError("Nested response files require separate evidence capture")
        map_seen |= map_argument in tokens
        copy_evidence(path, output / name, MAX_RESPONSE)
        rsp_index.append({"argument_path": str(path.relative_to(build.resolve())),
                          "evidence_path": name, "sha256": digest(output / name)})
    if not map_seen:
        raise ValueError("Executed link command did not bind the target-specific map")
    write_json(output / "response-index.json", rsp_index)
    members, loads = parse_map(raw_map)
    ar = tool_path(ar)
    mapped = capture_inputs(members, loads, build, ffbuild_prefix, ar)
    write_json(output / "link-input-intake.json", mapped)
    archive_supplement = archive_evidence.make_supplement(mapped, linker_identity(command, response_tokens))
    archive_evidence.verify_supplement(archive_supplement, mapped)
    write_json(output / "archive-member-intake.json", archive_supplement)
    # Upstream strips this library in place after copying it. Repeating the
    # exact strip tool into a private scratch output must produce the packaged
    # DLL bytes, binding the unstripped linked file/map to the stripped output.
    unstripped_sha = digest(binary)
    final_sha = digest(packaged)
    executable = tool_path(strip)
    strip_record = tool_record(executable)
    if (executable != os.environ.get("RILLFRAME_PROOF_STRIP")
            or strip_record["sha256"] != os.environ.get("RILLFRAME_PROOF_STRIP_SHA")):
        raise ValueError("Packaging strip executable identity changed")
    reproduce_strip(binary, packaged, executable, output)
    if tool_record(executable) != strip_record:
        raise ValueError("Packaging strip executable changed during reproduction")
    # Actual PE metadata is material, not proof of LoadLibrary closure.
    pe = bounded_command([tool_path(objdump), "-p", str(packaged)],
                         timeout=90, limit=MAX_TEXT)
    if not pe:
        raise ValueError("Invalid PE header evidence bound")
    (output / "libmpv-pe-headers.txt").write_bytes(pe)
    date_evidence = source_date_evidence(build / "libmpv-2.dll.p/common_version.c.obj", pe)
    rust_evidence = rust_toolchain_evidence(source)
    configs = {
        "meson-buildoptions.json": build / "meson-info/intro-buildoptions.json",
        "meson-targets.json": build / "meson-info/intro-targets.json",
        "meson-dependencies.json": build / "meson-info/intro-dependencies.json",
        "mpv-config.h": build / "config.h",
        "ffmpeg-config.h": source / "ffmpeg/config.h",
        "ffmpeg-config-components.h": source / "ffmpeg/config_components.h",
        "ffmpeg-config.mak": source / "ffmpeg/ffbuild/config.mak",
        "cross.meson": Path("/cross.meson"),
    }
    for name, path in configs.items():
        copy_evidence(path, output / name)
    write_json(output / "toolchain-intake.json", {
        "container_image": producer_image_observation(),
        "strip_arguments": list(STRIP_ARGUMENTS),
        "source_date_evidence": date_evidence,
        "rust_toolchain_evidence": rust_evidence,
        "tools": {"strip": strip_record, **{name: tool_record(value) for name, value in {
            "ar": ar, "objdump": objdump, "cc": os.environ["CC"],
            "cxx": os.environ["CXX"], "ninja": "ninja", "meson": "meson",
        }.items()}},
    })
    # No later Meson rebuild is allowed to invalidate this binding. Record
    # the exact linked/packaged bytes and response/map identities both before
    # and after capture; the recipe checks both binaries again after tests.
    if digest(binary) != unstripped_sha or digest(packaged) != final_sha or digest(link_map) != digest(output / MAP_NAME):
        raise ValueError("Linked candidate or linker map changed during capture")
    for row,path in zip(rsp_index,responses):
        if digest(path) != row["sha256"]:
            raise ValueError("Link response changed during capture")
    verify_raw_map(link_map, hashlib.sha256(raw_map).hexdigest())
    verify_raw_map(output / MAP_NAME, hashlib.sha256(raw_map).hexdigest())
    materials = [{"path": item.name, "sha256": digest(item), "bytes": item.stat().st_size}
                 for item in sorted(output.iterdir())]
    run, attempt = os.environ.get("GITHUB_RUN_ID"), os.environ.get("GITHUB_RUN_ATTEMPT")
    if (run is None) != (attempt is None) or (run is not None and (int(run) <= 0 or int(attempt) <= 0)):
        raise ValueError("Invalid producer workflow identity")
    result = {"schema": "rillframe-windows-media-link-evidence-intake-v1",
              "recipe_revision": recipe.read_text().strip(),
              "run_id": int(run) if run is not None else None,
              "run_attempt": int(attempt) if attempt is not None else None,
              "linked_binary_sha256": unstripped_sha, "packaged_binary_sha256": final_sha,
              "strip_reproduction_matches": True,
              "materials": materials,
              "producer_receipt_shape_complete": False,
              "actual_link_closure_verified": False,
              "release_authorized": False}
    write_json(output / "producer-link-intake.json", result)
    # Embed only a digest/identity pointer in runtime ZIP; keep the map and
    # detailed evidence in a separate producer artifact.
    return {"schema": "rillframe-windows-media-link-intake-pointer-v1",
            "recipe_revision": result["recipe_revision"], "run_id": result["run_id"],
            "run_attempt": result["run_attempt"], "runtime_binary_sha256": final_sha,
            "linked_binary_sha256": unstripped_sha,
            "producer_link_intake_sha256": digest(output / "producer-link-intake.json"),
            "review_artifact_name": f"rillframe-media-windows-link-evidence-{result['recipe_revision']}",
            "release_authorized": False}


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate producer evidence JSON key")
        result[key] = value
    return result


def read_json(path, limit):
    if path.is_symlink():
        raise ValueError("Aliased producer evidence")
    return json.loads(read_bounded(path, limit), object_pairs_hook=unique_pairs)


def exact_object(value, keys):
    return isinstance(value, dict) and set(value) == keys


def is_sha(value):
    return isinstance(value, str) and SHA.fullmatch(value) is not None


def run_identity(value):
    run, attempt = value["run_id"], value["run_attempt"]
    return ((run is None and attempt is None)
            or (type(run) is int and run > 0 and type(attempt) is int and attempt > 0))


def verify_raw_map(source_map, expected_sha):
    if source_map.is_symlink() or hashlib.sha256(read_bounded(source_map)).hexdigest() != expected_sha:
        raise ValueError("Original linked raw map changed or was aliased")


def verify_pointer(linked, packaged, evidence, pointer):
    p = read_json(pointer, 64 * 1024)
    manifest = evidence / "producer-link-intake.json"
    if manifest.is_symlink() or evidence.is_symlink() or not manifest.is_file():
        raise ValueError("Aliased or missing producer evidence manifest")
    if (not exact_object(p, POINTER_FIELDS)
            or p["schema"] != "rillframe-windows-media-link-intake-pointer-v1"
            or p["release_authorized"] is not False
            or not isinstance(p["recipe_revision"], str) or not COMMIT.fullmatch(p["recipe_revision"])
            or not run_identity(p)
            or p["review_artifact_name"] != f"rillframe-media-windows-link-evidence-{p['recipe_revision']}"
            or not all(is_sha(p[k]) for k in ("runtime_binary_sha256", "linked_binary_sha256",
                                              "producer_link_intake_sha256"))
            or digest(manifest) != p["producer_link_intake_sha256"]):
        raise ValueError("Producer review evidence pointer mismatch")
    intake = read_json(manifest, 1024 * 1024)
    if (not exact_object(intake, INTAKE_FIELDS)
            or intake["schema"] != "rillframe-windows-media-link-evidence-intake-v1"
            or intake["release_authorized"] is not False
            or intake["producer_receipt_shape_complete"] is not False
            or intake["actual_link_closure_verified"] is not False
            or intake["strip_reproduction_matches"] is not True
            or not run_identity(intake) or intake["recipe_revision"] != p["recipe_revision"]
            or intake["run_id"] != p["run_id"] or intake["run_attempt"] != p["run_attempt"]
            or digest(linked) != intake["linked_binary_sha256"]
            or digest(linked) != p["linked_binary_sha256"]
            or digest(packaged) != intake["packaged_binary_sha256"]
            or digest(packaged) != p["runtime_binary_sha256"]):
        raise ValueError("Linked or packaged candidate changed after capture/test")
    rows = intake["materials"]
    if not isinstance(rows, list) or len(rows) > len(BASE_MATERIALS) + 256:
        raise ValueError("Unexpected producer material list")
    materials = {}
    for row in rows:
        if not exact_object(row, {"path", "sha256", "bytes"}):
            raise ValueError("Unexpected producer material record")
        name = row["path"]
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.+-]+", name)
                or name in (".", "..") or name in materials or not is_sha(row["sha256"])
                or type(row["bytes"]) is not int or not 0 < row["bytes"] <= MAX_TEXT):
            raise ValueError("Unexpected producer material path or digest")
        materials[name] = row
        path = evidence / name
        if not path.is_file() or path.is_symlink() or path.stat().st_size != row["bytes"] or digest(path) != row["sha256"]:
            raise ValueError("Producer evidence material changed")
    if not BASE_MATERIALS.issubset(materials):
        raise ValueError("Missing mandatory link/config evidence")
    index = read_json(evidence / "response-index.json", 1024 * 1024)
    if not isinstance(index, list) or len(index) > 256:
        raise ValueError("Unexpected response index")
    response_names = set()
    argument_paths = []
    response_tokens = []
    for i, row in enumerate(index):
        expected = f"response-{i:03d}.rsp"
        if (not exact_object(row, {"argument_path", "evidence_path", "sha256"})
                or not isinstance(row["argument_path"], str)
                or row["evidence_path"] != expected or expected not in materials
                or row["sha256"] != materials[expected]["sha256"]):
            raise ValueError("Missing or invalid retained response file")
        rel = Path(row["argument_path"])
        if (rel.is_absolute() or ".." in rel.parts
                or str(rel) != row["argument_path"] or rel in argument_paths):
            raise ValueError("Invalid response argument path")
        argument_paths.append(rel)
        response_names.add(expected)
        data = read_bounded(evidence / expected, MAX_RESPONSE).decode("utf-8")
        tokens = shlex.split(data)
        if any(t.startswith("@") or t.startswith("-Wl,@") for t in tokens):
            raise ValueError("Unsupported nested retained response")
        response_tokens.extend(tokens)
    expected_names = BASE_MATERIALS | response_names
    if (set(materials) != expected_names
            or {x.name for x in evidence.iterdir()} != expected_names | {manifest.name}):
        raise ValueError("Unexpected or missing producer evidence membership")
    commands = read_bounded(evidence / "libmpv-link-command.txt", MAX_RESPONSE).decode("utf-8").splitlines()
    if len(commands) != 1:
        raise ValueError("Expected exactly one captured target link command")
    command = shlex.split(commands[0])
    build = linked.parent.resolve()
    expected_arguments = []
    for token in command:
        if token.startswith("@"):
            argument = (build / token[1:]).resolve()
            if not argument.is_relative_to(build):
                raise ValueError("Captured response escaped build")
            rel = argument.relative_to(build)
            if rel not in expected_arguments:
                expected_arguments.append(rel)
        elif token.startswith("-Wl,") and "@" in token:
            raise ValueError("Unsupported linker response syntax")
    combined = command + response_tokens
    if (expected_arguments != argument_paths
            or sum(1 for i, token in enumerate(combined[:-1]) if token == "-o" and combined[i+1] == TARGET) != 1
            or f"-Wl,-Map={build / MAP_NAME}" not in combined):
        raise ValueError("Retained response evidence does not match actual target link command")
    verify_raw_map(linked.parent / MAP_NAME, materials[MAP_NAME]["sha256"])
    members, loads = parse_map(read_bounded(evidence / MAP_NAME))
    mapped = read_json(evidence / "link-input-intake.json", MAX_TEXT)
    if (not exact_object(mapped, {"gnu_map_selected_archive_members", "gnu_map_load_records",
                                  "unresolved_input_names", "actual_link_closure_verified",
                                  "component_source_notice_mapping_complete"})
            or mapped["actual_link_closure_verified"] is not False
            or mapped["component_source_notice_mapping_complete"] is not False
            or not isinstance(mapped["unresolved_input_names"], list)
            or sorted(mapped["unresolved_input_names"]) != sorted(set(mapped["unresolved_input_names"]))):
        raise ValueError("Link input evidence is not a valid blocked intake")
    actual_members = sorted((row["path"], row["member"]) for row in mapped["gnu_map_selected_archive_members"])
    actual_loads = sorted(row["path"] for row in mapped["gnu_map_load_records"])
    if members != actual_members or loads != actual_loads:
        raise ValueError("Link input inventory omitted or duplicated map records")
    unresolved = set()
    for is_member, rows in ((True, mapped["gnu_map_selected_archive_members"]),
                            (False, mapped["gnu_map_load_records"])):
        for row in rows:
            status = row.get("status")
            member_fields = {"member"} if is_member else set()
            if status == "unresolved_outside_or_missing":
                if not exact_object(row, {"path", "status"} | member_fields):
                    raise ValueError("Unexpected unresolved input fields")
                unresolved.add(row["path"])
                continue
            fields = {"path", "resolved_path", "sha256", "bytes"}
            if is_member:
                fields |= {"member", "member_name_occurrences", "status"}
            if (not exact_object(row, fields) or not is_sha(row["sha256"])
                    or type(row["bytes"]) is not int or row["bytes"] < 0
                    or not isinstance(row["resolved_path"], str) or not row["resolved_path"]):
                raise ValueError("Incomplete resolved map input identity")
            if is_member:
                count = row["member_name_occurrences"]
                if type(count) is not int or count < 0:
                    raise ValueError("Invalid archive member occurrence count")
                if status == "unresolved_absent_or_ambiguous_member" and count != 1:
                    unresolved.add(f"{row['path']}({row['member']})")
                elif status != "archive_bytes_and_unique_member_name_observed" or count != 1:
                    raise ValueError("Invalid archive member observation")
    if unresolved != set(mapped["unresolved_input_names"]):
        raise ValueError("Unresolved linker inputs were not explicitly retained")
    supplement = read_json(evidence / "archive-member-intake.json", MAX_TEXT)
    archive_evidence.verify_supplement(supplement, mapped)
    if (supplement["linker_identity"]["verified_pinned_ld"]
            and linker_identity(commands[0], response_tokens) != supplement["linker_identity"]):
        raise ValueError("Synthetic linker identity changed after tests")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    prep = sub.add_parser("prepare")
    prep.add_argument("source", type=Path)
    cap = sub.add_parser("collect")
    for arg in ("source", "packaged", "log", "output", "recipe", "pointer", "ffbuild-prefix"):
        cap.add_argument("--" + arg, type=Path, required=True)
    for arg in ("ar", "strip", "objdump"):
        cap.add_argument("--" + arg, required=True)
    check = sub.add_parser("verify-pointer")
    for arg in ("linked", "packaged", "evidence", "pointer"):
        check.add_argument("--" + arg, type=Path, required=True)
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args.source)
        return 0
    if args.command == "verify-pointer":
        verify_pointer(args.linked,args.packaged,args.evidence,args.pointer)
        return 0
    pointer = collect(args.source.resolve(), args.packaged.resolve(), args.log.resolve(),
                      args.output.resolve(), args.recipe.resolve(), args.ar, args.strip,
                      args.objdump, args.ffbuild_prefix.resolve())
    write_json(args.pointer, pointer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
