"""Finite ELF LLD replay grammar and sampled private storage limits."""
import os
from pathlib import Path
import re
import stat
import time

import android_link_capture_v2 as C
import android_link_evidence as E
import android_link_trusted_process as T

need = E.need
REPLAY_BYTES = 2 * 1024**3
REPLAY_ENTRIES = 32768
PRIVATE_ENTRIES = 200000
MAX_SECONDS = 300
FLAGS = frozenset("""
-shared --shared -Bsymbolic -Bsymbolic-functions --gc-sections --no-gc-sections
--as-needed --no-as-needed --no-undefined --fatal-warnings --no-fatal-warnings
--eh-frame-hdr --build-id --build-id=sha1 --build-id=md5 --build-id=fast
--hash-style=both --hash-style=gnu --hash-style=sysv --enable-new-dtags
--no-rosegment --no-undefined-version --no-warn-mismatch --warn-shared-textrel
--exclude-libs=ALL --icf=safe --icf=all --pack-dyn-relocs=android
--pack-dyn-relocs=android+relr --pack-dyn-relocs=relr --use-android-relr-tags
--fix-cortex-a8 --fix-cortex-a53-843419 -EL -O0 -O1 -O2 -O3 -s -S
--start-group --end-group --push-state --pop-state
""".split())
VALUES = {"-m": r"(?:aarch64linux|armelf_linux_eabi|elf_x86_64)",
          "-u": r"[A-Za-z_.$][A-Za-z0-9_.$]*",
          "--undefined": r"[A-Za-z_.$][A-Za-z0-9_.$]*",
          "-z": r"(?:defs|now|relro|noexecstack|text|notext|origin|separate-code|max-page-size=(?:4096|16384))",
          "-soname": r"lib[A-Za-z0-9_+.-]+\.so(?:\.\d+)*",
          "--soname": r"lib[A-Za-z0-9_+.-]+\.so(?:\.\d+)*"}


# FFmpeg d32b387f, lib*/lib*.v. Android uses sed MAJOR substitution and cat.
EXPORTS = {"avcodec": "av_* avcodec_* avpriv_* avsubtitle_free", "avdevice": "avdevice_* av_*",
           "avfilter": "avfilter_* av_*", "avformat": "av*", "avutil": "av*",
           "swresample": "swr_* swresample_*", "swscale": "swscale_* sws_*"}
SCRIPT_CAP = 256


def version_bytes(role):
    need(role in EXPORTS, "VERSION_SCRIPT")
    symbols = "".join("        " + symbol + ";\n" for symbol in EXPORTS[role].split())
    source = ("LIB" + role.upper() + "_MAJOR {\n    global:\n" + symbols + "    local:\n        *;\n};\n").encode()
    return source, source.replace(b"MAJOR", str(C.FF[role]).encode())


def hold_version(stack, root, name, expected):
    info = dict(bytes=len(expected), sha256=E.digest(expected))
    stack.enter_context(E.held(root, name, info, SCRIPT_CAP))
    return info


def version_input(args, cwd, output, role):
    options = [i for i, token in enumerate(args) if token.lstrip("-").startswith("version-script")]
    if not options:
        return None
    path = f"lib{role}/lib{role}.ver"
    i = options[0]
    need(role in C.FF and len(options) == 1 and args[i:i+2] == ["--version-script", path]
         and output == cwd / f"lib{role}/lib{role}.so.{C.FF[role]}", "VERSION_SCRIPT")
    return path


def parse(args, inputs, output, script=None, *, ordinary_unwind_kinds=None):
    """Accept only the observed replay envelope and closed, file-bound options."""
    need(args[:2] == ["--chroot", "."] and args[-4:] ==
         ["--Map", "link.map", "--why-extract=why.txt", "--trace"], "REPLAY_DIAGNOSTICS")
    tokens = iter(args[2:-4])
    files = set(inputs) - {"version.txt", "response.txt"}
    dirs = set()
    for key in files:
        parts = E.safe_name(key)
        need(not key.startswith(("-", "@")) and "@" not in key, "REPLAY_INPUT_NAME")
        dirs.update("/".join(parts[:i]) for i in range(1, len(parts)))
    paths, searches, libraries = [], [], []
    outputs = 0
    seen_script = False

    def operand():
        value = next(tokens, "")
        need(value and "@" not in value and not value.startswith("-"), "REPLAY_OPERAND")
        return value

    for token in tokens:
        need("@" not in token, "REPLAY_RESPONSE")
        if token in FLAGS:
            continue
        if token == "-o":
            need(operand() == output and len(E.safe_name(output)) == 1, "REPLAY_OUTPUT")
            outputs += 1
        elif token == "--version-script":
            need(not seen_script and script in files and operand() == script, "VERSION_SCRIPT")
            seen_script = True
        elif token in VALUES:
            need(re.fullmatch(VALUES[token], operand()), "REPLAY_VALUE")
        elif token.startswith("--soname="):
            need(re.fullmatch(VALUES["--soname"], token.split("=", 1)[1]), "REPLAY_SONAME")
        elif token.startswith("-L") or token.startswith("--library-path=") or token == "--library-path":
            directory = (operand() if token in ("-L", "--library-path") else
                         token[2:] if token.startswith("-L") else token.split("=", 1)[1])
            E.safe_name(directory)
            need(directory in dirs and not directory.startswith(("=", "$")), "REPLAY_SEARCH")
            searches.append(directory)
        elif token.startswith("-l") or token.startswith("--library=") or token == "--library":
            lib = (operand() if token in ("-l", "--library") else
                   token[2:] if token.startswith("-l") else token.split("=", 1)[1])
            # Android Clang compiler-rt emits the exact namespec -l:libunwind.a.
            # Keep this exceptional ordinary route closed to that one archive;
            # the private replay profile still rejects all colon namespecs.
            known_unwind = ordinary_unwind_kinds is not None and lib == ":libunwind.a"
            need(known_unwind or (re.fullmatch(r"[A-Za-z0-9_+.-]+", lib) and
                                  lib not in (".", "..")), "REPLAY_LIBRARY")
            libraries.append(lib)
        else:
            E.safe_name(token)
            need(not token.startswith("-") and token in files, "REPLAY_UNBOUND")
            paths.append(token)
    for lib in libraries:
        if lib == ":libunwind.a" and ordinary_unwind_kinds is not None:
            hits = {f"{directory}/libunwind.a" for directory in searches} & files
            need(len(hits) == 1, "REPLAY_LIBRARY_AMBIGUOUS")
            need(type(ordinary_unwind_kinds) is dict and
                 ordinary_unwind_kinds.get(next(iter(hits))) == "archive", "REPLAY_BINARY")
        else:
            hits = {f"{directory}/lib{lib}.{suffix}" for directory in searches for suffix in ("a", "so")} & files
            need(len(hits) == 1, "REPLAY_LIBRARY_AMBIGUOUS")
        paths.extend(hits)
    if script is not None:
        need(seen_script and script not in paths, "VERSION_SCRIPT")
        files.remove(script)
    need(outputs == 1 and paths and set(paths) == files, "REPLAY_INPUT_CENSUS")
    result = {"paths": paths, "search": searches}
    if script is not None:
        result["versionScript"] = dict(path=script, **inputs[script])
    return result


def binary_inputs(root, inputs):
    # No implicit linker scripts, thin archives, plugins or nested responses.
    kinds = {}
    for key, info in inputs.items():
        if key in ("version.txt", "response.txt"):
            continue
        with E.held(root, key, info, 512 * E.MIB) as f:
            head = f.read(20)
            if head.startswith(b"!<arch>\n"):
                f.seek(0)
                E.ar_inventory(f, info["bytes"])
                kinds[key] = "archive"
            else:
                need(head[:4] == b"\x7fELF" and head[5:7] == b"\x01\x01" and
                     head[16:18] in (b"\x01\x00", b"\x03\x00"), "REPLAY_BINARY")
                kinds[key] = "object" if head[16] == 1 else "shared"
    return kinds


class Budget:
    """Sample complete private storage including NDK links, never follow them."""
    def __init__(self, private, root):
        self.private = T.private_root(private)
        self.root = T.private_root(root)
        need(self.root.parent == self.private / "scratch", "REPLAY_SCOPE")
        self.start = time.monotonic()
        self.last = None
        self.peaks = dict(samples=0, bytes=0, entries=0, replayBytes=0, replayEntries=0)

    def sample(self, force=False):
        now = time.monotonic()
        need(now - self.start < MAX_SECONDS, "REPLAY_DEADLINE")
        if not force and self.last is not None and now - self.last < .25:
            return
        self.last = now
        size = entries = replay_size = replay_entries = 0
        stack = [(self.private, False, False)]
        while stack:
            parent, scratch, ndk = stack.pop()
            with os.scandir(parent) as scan:
                for item in scan:
                    st = item.stat(follow_symlinks=False)
                    need(st.st_uid == os.getuid(), "REPLAY_OWNER")
                    entries += 1
                    isdir = stat.S_ISDIR(st.st_mode)
                    amount = 0 if isdir else st.st_size
                    size += amount
                    if scratch:
                        replay_entries += 1
                        replay_size += amount
                    need(size <= T.MAX_TREE_BYTES and entries <= PRIVATE_ENTRIES and
                         replay_size <= REPLAY_BYTES and replay_entries <= REPLAY_ENTRIES, "REPLAY_BUDGET")
                    if isdir:
                        p = Path(item.path)
                        stack.append((p, scratch or p == self.private / "scratch",
                                      ndk or p == self.private / "ndk"))
                    elif stat.S_ISLNK(st.st_mode):
                        need(ndk and Path(item.path).resolve(strict=True).is_relative_to(self.private / "ndk"),
                             "REPLAY_ALIAS")
                    else:
                        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "REPLAY_FILE")
        self.peaks["samples"] += 1
        for k, value in (("bytes", size), ("entries", entries),
                         ("replayBytes", replay_size), ("replayEntries", replay_entries)):
            self.peaks[k] = max(self.peaks[k], value)
        need(time.monotonic() - self.start < MAX_SECONDS, "REPLAY_DEADLINE")
