"""Dormant Linux Android linker owner. No active workflow invokes this file.

A reviewed outer owner must create private isolated roots, qualify the NDK
overlay and seed, and hold the source/tool material. This module never grants
distribution, link closure, relink or release authority.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
import contextlib
import importlib.util
# Isolated Python (-I) omits the script directory. Load only the fixed sibling.
_capture_path=Path(__file__).resolve().with_name("android_link_capture_v2.py")
_spec=importlib.util.spec_from_file_location("android_link_capture_v2",_capture_path)
C=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(C)

MODE="gpl-private-evidence-v1"
GPL_LINKER_SHA="e056852f9ab38648c7eed62e29673998e038110641b36d84d5556b5ffc2ecc0d"
GPL_SOURCE_DATE_EPOCH=1797032371
GPL_SEED={"seedRunId":53130002552,"seedArtifactId":18398801064,
    "seedArtifactSha256":"8d8b37160c3c8d5ec339d0ae64110618d1b3efd73f20570e0e1f4de9e25fa637",
    "seedRecipeRevision":"9a17c8d079796c540fb4224a1cddaad2798e9c82",
    "seedCandidateVersion":"0.2.0",
    "seedMetadataSha256":"d47645f22af415f203f638b2a83e6c0f3367d0e352dbee3f22e8613fdf45ac93"}
MAX_CALLS=2048
MAX_TOTAL=12*1024**3
MAX_WALL_NS=90*60*10**9
MAX_CHILD_SECONDS=180
FILE_CAP=C.MAX_FILE
MAX_PRIVATE_FILES=16
MAX_STATE_BYTES=512*1024
MIN_DISK_RESERVE=1024**3
# Exact source lock's build groups, not a generic registry/work root.
DEP_GROUPS=("dav1d","ffmpeg","freetype2","libass","libplacebo","mpv","mbedtls",
            "fribidi","harfbuzz","unibreak","libxml2","fontconfig","lua","curl")
SAFE_QUERY=("--version",)
# libass 49f9be0b invokes LT_INIT, including two direct Libtool queries.
LIBASS_QUERY_ARGS=("-v","--help")
METADATA_QUERY_CAP=64*1024
LIBASS_CONFIGURE_AC="1760e39ee51199b194c25154dbb4092ce0b7318db37b205a0f8ff2f95c43a12a"
TRUSTED_MODE="gpl-trusted-public-observation-v1"
FALSE=C.AUTHORITY
def require(ok,reason):
    if not ok:raise ValueError(reason)
def sha(b):return hashlib.sha256(b).hexdigest()
def bounded_json(path,limit=1024*1024):
    p,s=C.ordinary(path)
    require(0<s.st_size<=limit,"OWNER_JSON_SIZE")
    with p.open("rb") as f:b=f.read(s.st_size+1)
    require(len(b)==s.st_size,"OWNER_JSON_CHANGED")
    def unique(pairs):
        d={}
        for k,v in pairs:
            require(k not in d,"OWNER_JSON_DUPLICATE")
            d[k]=v
        return d
    return json.loads(b,object_pairs_hook=unique),b

def private_dir(path):
    p=C.canonical(path)
    s=p.stat()
    require(stat.S_ISDIR(s.st_mode),"OWNER_DIRECTORY")
    if sys.platform=="linux":
        require(s.st_uid==os.getuid() and not(s.st_mode&0o077),"OWNER_DIRECTORY_PRIVATE")
    return p

def disjoint(*paths):
    require(all(not C.beneath(a,b) and not C.beneath(b,a)
                for i,a in enumerate(paths) for b in paths[i+1:]),"OWNER_ROOT_OVERLAP")

def config_view(raw,expected_sha):
    require(type(raw) is bytes and len(raw)<=32768 and sha(raw)==expected_sha,"OWNER_CONFIG_PIN")
    d=json.loads(raw)
    required={"schema","mode","profile","publish","candidateVersion","work","evidence",
              "overlay","realTool","toolSha256","seedMetadataSha256","python",
              "pythonSha256","ownerSha256","captureSha256","recipeRevision","runId","runAttempt","sourceDateEpoch",*GPL_SEED}
    require(set(d)==required and d["schema"]=="android-private-link-owner-v1" and
            d["mode"]==MODE and d["profile"]=="gpl" and d["publish"] is False and
            all(type(d[k]) is type(v) and d[k]==v for k,v in GPL_SEED.items()) and
            d["candidateVersion"]!=GPL_SEED["seedCandidateVersion"] and
            type(d["runId"]) is int and d["runId"]>0 and type(d["runAttempt"]) is int and d["runAttempt"]==1 and
            bool(re.fullmatch(r"[0-9a-f]{40}",d["recipeRevision"])) and
            type(d["sourceDateEpoch"]) is int and d["sourceDateEpoch"]==GPL_SOURCE_DATE_EPOCH and
            d["toolSha256"]==GPL_LINKER_SHA and
            bool(re.fullmatch(r"(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})",d["candidateVersion"])),
            "OWNER_CONFIG_SCOPE")
    require(all(type(d[k]) is str and bool(C.HEX.fullmatch(d[k])) for k in
                ("toolSha256","seedMetadataSha256","pythonSha256","ownerSha256","captureSha256")),"OWNER_CONFIG_HASH")
    return d

def request_scope(env,d):
    expected={"RILLFRAME_ANDROID_LINK_EVIDENCE":MODE,"RILLFRAME_ANDROID_PROFILE":"gpl",
              "RILLFRAME_ANDROID_EVIDENCE_PUBLISH":"false",
              "RILLFRAME_CANDIDATE_VERSION":d["candidateVersion"],
              "GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime",
              "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/main",
              "GITHUB_WORKFLOW_REF":"blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main",
              "GITHUB_SHA":d["recipeRevision"],"GITHUB_RUN_ID":str(d["runId"]),"GITHUB_RUN_ATTEMPT":"1"}
    require(all(env.get(k)==v for k,v in expected.items()),"OWNER_OPT_IN")

# Conservative excluded families, including LLVM ELF linker aliases documented
# in llvmorg-21.1.0 lld/ELF/Options.td. This is not a full actual NDK option
# allowlist or a substitute for read-only mounts/cgroup/output containment.
SIDE_CHANNEL_FAMILIES=("reproduce","map","print-map","why-extract","trace",
    "print-archive-stats","print-symbol-order","print-memory-usage","stats",
    "dependency-file","out-implib","in-implib","cmse-implib","save-temps",
    "plugin","load-pass-plugin","mllvm","thinlto","lto","opt-remarks",
    "time-trace","error-handling-script","chroot","remap-inputs",
    "script","default-script","rsp-quoting","response-file")

# NDK 30.0.16248370 API 23 Clang -###, Meson 1.12.1, dav1d 12da134e.
# Never return an unknown token or its hash.
DAV1D_TARGETS = {
    "arm64": ("aarch64linux", "/system/bin/linker64", "generic"),
    "armv7l": ("armelf_linux_eabi", "/system/bin/linker", "generic"),
    "x86_64": ("elf_x86_64", "/system/bin/linker64", "x86-64"),
}
OPTION_CLASSES = {"-plugin": "PLUGIN_SINGLE", "--plugin": "PLUGIN_DOUBLE",
                  "-plugin-opt": "PLUGIN_OPT_SINGLE", "--plugin-opt": "PLUGIN_OPT_DOUBLE",
                  "-plugin-opt=mcpu=generic": "CPU_GENERIC", "-plugin-opt=mcpu=x86-64": "CPU_X86_64",
                  "-plugin-opt=-emulated-tls": "EMULATED_TLS", "-plugin-opt=-enable-tlsdesc": "TLSDESC"}


def dav1d_options(arch):
    return ("-plugin-opt=mcpu=" + DAV1D_TARGETS[arch][2], "-plugin-opt=-emulated-tls") + (
        ("-plugin-opt=-enable-tlsdesc",) if arch == "arm64" else ())


def blocked_family(arg):
    if not arg.startswith("-"):
        return None
    if arg == "--" or arg.startswith(("-T", "-dT", "-y", "-Wl,")) or arg in ("-M", "-t"):
        return "SHORT_OR_FORWARD"
    name = arg.lstrip("-").split("=", 1)[0].casefold()
    return next((f for f in SIDE_CHANNEL_FAMILIES if name == f or name.startswith(f + "-")), None)


def dav1d_context(args, cwd, work):
    for arch, (machine, loader, _) in DAV1D_TARGETS.items():
        if cwd != work / "mpv-android/buildscripts/deps/dav1d" / ("_build_" + arch):
            continue
        if any(a in ("-shared", "--shared", "-r", "--relocatable", "--version") for a in args):
            return None
        if (args.count("-pie") != 1 or args.count("tools/dav1d.p/dav1d.c.o") != 1 or
                args.count("tools/dav1d.p/dav1d_cli_parse.c.o") != 1):
            return None
        for flag, value in (("-m", machine), ("-dynamic-linker", loader), ("-o", "tools/dav1d")):
            if args.count(flag) != 1 or args[args.index(flag)+1:args.index(flag)+2] != [value]:
                return None
        return arch
    return None


class OptionRefused(ValueError):
    def __init__(self, args, index, family, context, role):
        super().__init__("OWNER_UNKNOWN_OPTION")
        arg = args[index]
        # A diagnostic shape only, never an authorization or compiler identity.
        if (role == "OTHER" and index == 0 and arg == "-plugin" and len(args) >= 3
                and re.fullmatch(r"/usr/lib(?:exec)?/gcc/x86_64-linux-gnu/[0-9]+/liblto_plugin\.so", args[1])
                and "--version" in args and not any(a in ("-shared", "--shared") for a in args)):
            role = "GCC_VERSION_SHAPE"
        self.detail = dict(family=family, ordinal=index + 1, role=role,
                           form="INLINE" if "=" in arg else "TOKEN",
                           operand=OPTION_CLASSES.get(arg, "OTHER"), combination=context or "OTHER")


def public_option(detail):
    # Revalidate the private refusal file before projecting fixed public enums.
    require(type(detail) is dict and set(detail) == {"family", "ordinal", "role", "form", "operand", "combination"}
            and detail["family"] in (*SIDE_CHANNEL_FAMILIES, "SHORT_OR_FORWARD")
            and type(detail["ordinal"]) is int and 1 <= detail["ordinal"] <= C.MAX_EXPANDED_ARGS
            and detail["role"] in ("DAV1D_CLI", "SELECTED", "OTHER", "GCC_VERSION_SHAPE")
            and detail["form"] in ("INLINE", "TOKEN")
            and detail["operand"] in (*OPTION_CLASSES.values(), "OTHER")
            and detail["combination"] in (*DAV1D_TARGETS, "OTHER"), "OWNER_UNKNOWN_OPTION")
    token = next((t for t, label in OPTION_CLASSES.items() if label == detail["operand"]), None)
    if detail["role"] == "GCC_VERSION_SHAPE":
        require(token == "-plugin" and detail["ordinal"] == 1 and detail["combination"] == "OTHER",
                "OWNER_UNKNOWN_OPTION")
    if token:
        require(detail["family"] == "plugin" and detail["form"] == ("INLINE" if "=" in token else "TOKEN"),
                "OWNER_UNKNOWN_OPTION")
    return dict(detail, knownTokenSha256=sha(token.encode()) if token else None)


def dav1d_cli(args, cwd, arch, index):
    """Only r30's contiguous integrated LTO scalars for the auxiliary CLI."""
    machine, loader, _ = DAV1D_TARGETS[arch]
    target = ["-m", machine, "-pie", "-dynamic-linker", loader, "-o", "tools/dav1d"]
    start = args.index("-m")
    objects = ["tools/dav1d.p/dav1d.c.o", "tools/dav1d.p/dav1d_cli_parse.c.o"]
    end = index + len(dav1d_options(arch))
    if (args[start:start+len(target)] != target or start + len(target) > index or
            args[end:end+2] != objects or any("@" in a for a in args)):
        return False
    archives = ["src/libdav1d.a", "tools/libdav1d_input.a", "tools/libdav1d_output.a"]
    project = objects + ["--as-needed", "--no-undefined", "-O1", "-O1", "--icf=safe",
                         "-z", "max-page-size=16384", "--start-group"] + archives
    if args[end:end+len(project)] != project:
        return False
    tail = args[end+len(project):]
    # libm may be in the Meson dependency group or immediately after it.
    for group in (["--end-group", "-lm"], ["-lm", "--end-group"], ["--end-group"]):
        if tail[:len(group)] == group:
            tail = tail[len(group):]
            break
    else:
        return False
    head = args[:start]
    flags = {"arm64": ["-EL", "--fix-cortex-a53-843419"], "armv7l": ["-EL"], "x86_64": []}
    page = "4096" if arch == "armv7l" else "16384"
    expected = flags[arch] + ["-z", "now", "-z", "relro", "-z", "max-page-size=" + page,
                              "--no-rosegment"] + (["-X"] if arch == "armv7l" else [])
    if head != expected + ["--hash-style=gnu", "--eh-frame-hdr"]:
        return False
    search = args[start+len(target):index]
    sdk = cwd.parents[2] / "sdk/android-ndk-r30"
    if not sdk.is_symlink():
        return False
    base = sdk.resolve(strict=True) / "toolchains/llvm/prebuilt/linux-x86_64"
    cpu = {"arm64": "aarch64", "armv7l": "arm", "x86_64": "x86_64"}[arch]
    triple = cpu + ("-linux-androideabi" if arch == "armv7l" else "-linux-android")
    lib = base / "sysroot/usr/lib"
    resource = base / "lib/clang/21/lib/linux"
    api = lib / triple / "23"
    paths = [resource / cpu, api, lib / triple, lib]
    if arch == "armv7l":
        paths.append(lib)
    if not search or any(not a.startswith("-L/") for a in search[1:]):
        return False
    if [Path(a[2:]).resolve(strict=True) for a in search[1:]] != paths:
        return False
    if len(tail) != 8 or not all(a.startswith("/") for a in (search[0], tail[0], tail[-1])):
        return False
    runtime = [tail[0], "-l:libunwind.a", "-ldl"]
    if tail[:-1] != runtime + ["-lc"] + runtime:
        return False
    for name, expected_path in ((search[0], api / "crtbegin_dynamic.o"),
                                (tail[-1], api / "crtend_android.o"),
                                (tail[0], resource / ("libclang_rt.builtins-" + cpu + "-android.a"))):
        if Path(name).resolve(strict=True) != expected_path or not expected_path.is_file():
            return False
    try:
        for name in objects + archives:
            C.ordinary(cwd / name)
    except (ValueError, OSError):
        return False
    return True


def deny_side_channels(args, cwd, work, responses):
    blocked = [(i, family) for i, arg in enumerate(args) if (family := blocked_family(arg))]
    if not blocked:
        return
    i, family = blocked[0]
    arch = dav1d_context(args, cwd, work) if not responses else None
    context = None
    if arch and blocked == [(i+j, "plugin") for j in range(len(dav1d_options(arch)))] and (
            tuple(args[i:i+len(blocked)]) == dav1d_options(arch)):
        context = arch
        try:
            if dav1d_cli(args, cwd, arch, i):
                return
        except (OSError, RuntimeError):
            pass
    role = "DAV1D_CLI" if arch else "OTHER"
    try:
        if C.command_output(args, cwd) in C.exact_roles(work):
            role = "SELECTED"
    except ValueError:
        pass
    raise OptionRefused(args, i, family, context, role)


# libxml2 v2.15.4, Meson 1.12.1. This default-built module has no
# SONAME or install rule. It is not a library in the runtime contract.
XML_SOURCES = {
    "meson.build": "93ec777cd13a9f8ab280e7f05319769b0192024b53163edc97c9d65c79bc1939",
    "testdso.c": "081394d3a4df71e770c27bec223d843325b6838c4a3e63f55e4c867bbd59dedd",
}
XML_OBJECT = "testdso.so.p/testdso.c.o"


def xml_dir(work, arch):
    return work / "mpv-android/buildscripts/deps/libxml2" / ("_build_" + arch)


def xml_args(work, arch):
    sdk = work / "mpv-android/buildscripts/sdk/android-ndk-r30"
    require(sdk.is_symlink(), "SDK_ALIAS")
    base = sdk.resolve(strict=True) / "toolchains/llvm/prebuilt/linux-x86_64"
    cpu = {"arm64":"aarch64", "armv7l":"arm", "x86_64":"x86_64"}[arch]
    triple = cpu + ("-linux-androideabi" if arch == "armv7l" else "-linux-android")
    lib = base / "bin/../sysroot/usr/lib"
    api = lib / triple / "23"
    resource = base / "lib/clang/21/lib/linux"
    paths = [resource / cpu, api, lib / triple, lib] + ([lib] if arch == "armv7l" else [])
    head = {"arm64": ["-EL", "--fix-cortex-a53-843419"], "armv7l": ["-EL"], "x86_64": []}[arch]
    page = "4096" if arch == "armv7l" else "16384"
    head += ["-z", "now", "-z", "relro", "-z", "max-page-size=" + page, "--no-rosegment"]
    if arch == "armv7l":
        head.append("-X")
    runtime = [str(resource / ("libclang_rt.builtins-" + cpu + "-android.a")), "-l:libunwind.a", "-ldl"]
    return head + ["--hash-style=gnu", "--eh-frame-hdr", "-m", DAV1D_TARGETS[arch][0],
                   "-shared", "-o", "testdso.so", str(api / "crtbegin_so.o"),
                   *("-L" + str(d) for d in paths), XML_OBJECT, "--as-needed", "--allow-shlib-undefined",
                   "-O1", "-O1", "--icf=safe", "-z", "max-page-size=16384", "-rpath", "lib",
                   *runtime, "-lc", *runtime, str(api / "crtend_so.o")]


def xml_binding(cwd, binding):
    for name, pin in XML_SOURCES.items():
        require(C.digest(cwd.parent / name)["sha256"] == pin, "SOURCE_CHANGED")
    info = cwd / "meson-info"
    targets, raw = bounded_json(info / "intro-targets.json")
    tests = [t for t in targets if t["name"] == "testdso"]
    require(len(tests) == 1 and tests[0]["type"] == "shared module" and
            tests[0]["installed"] is False and tests[0]["build_by_default"] is True and
            tests[0]["filename"] == [str(cwd / "testdso.so")], "OWNER_UNKNOWN_SHARED")
    _, installed = bounded_json(info / "intro-installed.json")
    require(b"testdso" not in installed, "OWNER_UNKNOWN_SHARED")
    return sha((binding + sha(raw) + sha(installed) + C.digest(cwd / XML_OBJECT)["sha256"]).encode())


class SharedRefused(ValueError):
    def __init__(self, args, out, arch, responses):
        super().__init__("OWNER_UNKNOWN_SHARED")
        ordinal = next(i+1 for i, a in enumerate(args) if a in ("-o","--output") or a.startswith("--output="))
        name = {"testdso.so":"TESTDSO", "libxml2.so":"LIBXML2", "conftest.so":"CONFTEST"}.get(out.name, "OTHER")
        prefix = next((k for k in ("testdso","libxml2","conftest") if out.name.startswith(k)), "OTHER")
        self.detail = dict(output=name, prefix=prefix, arch=arch or "OTHER", phase="XML_BUILD" if arch else "OTHER",
                           shape="VERSIONED" if ".so." in out.name else "SO", ordinal=ordinal,
                           role="SHARED" if "-shared" in args or "--shared" in args else "OTHER",
                           form="RESPONSE" if responses else "DIRECT")


def public_shared(row):
    require(type(row) is dict and set(row) == {"output","prefix","arch","phase","shape","ordinal","role","form"}
            and row["output"] in ("TESTDSO","LIBXML2","CONFTEST","OTHER")
            and row["prefix"] in ("testdso","libxml2","conftest","OTHER")
            and row["arch"] in (*C.ARCH,"OTHER")
            and row["phase"] == ("OTHER" if row["arch"] == "OTHER" else "XML_BUILD")
            and row["shape"] in ("VERSIONED","SO") and row["role"] in ("SHARED","OTHER")
            and row["form"] in ("RESPONSE","DIRECT")
            and type(row["ordinal"]) is int and 1 <= row["ordinal"] <= C.MAX_EXPANDED_ARGS,
            "OWNER_UNKNOWN_SHARED")
    return dict(row)


def libass_dir(work, arch):
    return work / "mpv-android/buildscripts/deps/libass" / ("_build_" + arch)


def libass_arch(cwd, work):
    return next((a for a in C.ARCH if cwd == libass_dir(work,a)), None)


def metadata_binding(query, relative):
    # Record only a bounded lexical work-relative cwd in the private ledger.
    # This is not a replay input: exact direct metadata has no operands.
    require(type(query) is str and query in LIBASS_QUERY_ARGS and
            type(relative) is str and 0<len(relative)<=512 and
            (relative=="." or all(re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}",part)
                                  and part not in (".","..") for part in relative.split("/"))),
            "OWNER_METADATA_SCOPE")
    return sha(json.dumps({"argv":[query],"cwd":relative},sort_keys=True,separators=(",",":")).encode())


@contextlib.contextmanager
def held_metadata_cwd(cwd, work):
    # The trusted runner is not an adversarial sandbox. Hold and recheck
    # the ordinary directory identity over the exact no-input child.
    cwd=C.canonical(cwd);work=C.canonical(work)
    require(C.beneath(cwd,work),"OWNER_METADATA_SCOPE")
    before=cwd.stat()
    require(stat.S_ISDIR(before.st_mode),"OWNER_METADATA_SCOPE")
    fd=None
    try:
        if sys.platform=="linux":
            require(before.st_uid==os.getuid() and not before.st_mode&0o022,
                    "OWNER_METADATA_SCOPE")
            fd=os.open(cwd,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            require(os.path.samestat(before,os.fstat(fd)),"OWNER_METADATA_SCOPE")
        yield
        after=C.canonical(cwd).stat()
        require(stat.S_ISDIR(after.st_mode) and os.path.samestat(before,after) and
                (fd is None or (os.path.samestat(after,os.fstat(fd)) and
                               after.st_uid==os.getuid() and not after.st_mode&0o022)),
                "OWNER_METADATA_SCOPE")
    finally:
        if fd is not None:os.close(fd)


class OutputRefused(ValueError):
    def __init__(self, args, out, cwd, work, responses):
        super().__init__("OWNER_OUTPUT_SCOPE")
        self.detail = dict(scope="NO_OUTPUT" if out is None else "OUTSIDE_WORK",
                           arch=libass_arch(cwd,work) or "OTHER",
                           form="RESPONSE" if responses else "DIRECT", argCount=len(args),
                           query={"-v":"VERSION_SHORT", "--help":"HELP", "--version":"VERSION_LONG"}.get(
                               args[0], "OTHER") if len(args)==1 else "OTHER")


def public_output(row):
    require(type(row) is dict and set(row)=={"scope","arch","form","argCount","query"}
            and row["scope"] in ("NO_OUTPUT","OUTSIDE_WORK")
            and row["arch"] in (*C.ARCH,"OTHER")
            and row["form"] in ("DIRECT","RESPONSE")
            and type(row["argCount"]) is int and 0<=row["argCount"]<=C.MAX_EXPANDED_ARGS
            and row["query"] in ("VERSION_SHORT","HELP","VERSION_LONG","OTHER"),
            "OWNER_OUTPUT_SCOPE")
    return dict(row)


def classify(argv,cwd,work,*,trusted_metadata=False):
    """Selected output, owned nonshared output or the exact XML test module.
    Nonselected is never evidence of actual link closure."""
    cwd=C.canonical(cwd);work=C.canonical(work)
    require(C.beneath(cwd,work),"OWNER_CWD")
    args,responses=C.expand(argv,cwd,work)
    binding=sha(json.dumps({"args":args,"responses":[[str(p),m] for p,m,_ in responses]},
                          sort_keys=True,separators=(",",":")).encode())
    deny_side_channels(args, cwd, work, responses)
    if args==list(SAFE_QUERY):
        require(argv==list(SAFE_QUERY),"OWNER_QUERY_RESPONSE")
        return ("QUERY",None,binding)
    if len(args)==1 and args[0] in LIBASS_QUERY_ARGS and argv==args and not responses:
        arch=libass_arch(cwd,work)
        if arch:
            require(C.digest(cwd.parent/"configure.ac")["sha256"]==LIBASS_CONFIGURE_AC,
                    "SOURCE_CHANGED")
            return ("LIBASS_QUERY",None,sha((binding+LIBASS_CONFIGURE_AC).encode()))
        if trusted_metadata:
            require(cwd.is_dir(),"OWNER_METADATA_SCOPE")
            return ("METADATA_QUERY",None,metadata_binding(args[0],cwd.relative_to(work).as_posix()))
    out=C.command_output(args,cwd)
    if out is None or not C.beneath(out,work):
        raise OutputRefused(args,out,cwd,work,responses)
    require(C.canonical(out.parent)==out.parent,"OWNER_OUTPUT_PARENT")
    if out.exists() or out.is_symlink():C.ordinary(out)
    roles=C.exact_roles(work)
    if out not in roles and re.search(r"\.so(?:\.|$)",out.name):
        arch = next((a for a in C.ARCH if cwd == xml_dir(work,a)), None)
        if arch and out.name == "testdso.so" and not responses:
            try:
                if args == xml_args(work,arch):
                    return ("XML_TEST_MODULE",None,xml_binding(cwd,binding))
            except (ValueError, OSError, RuntimeError, KeyError, TypeError):
                pass
        raise SharedRefused(args,out,arch,responses)
    # No downstream use of the test module or its object, even via response.
    require(not any("testdso.so" in a or a.endswith("/testdso.c.o") or a == "testdso.c.o"
                    for a in args), "OWNER_UNKNOWN_SHARED")
    if out in roles:return ("SELECTED",roles[out],binding)
    # Only finite exact lock-group and test-mktmp roots.
    roots=[work/"mpv-android/buildscripts/deps"/g for g in DEP_GROUPS]
    roots += [work/".link-tmp",work/"mpv-android/app/src/main/obj"]
    require(any(C.beneath(out,root) for root in roots),"OWNER_UNKNOWN_OUTPUT")

    return ("OWNED_NONSHARED",None,binding)

def launcher_bytes(config,sha_pin,python,owner):
    # Exact paths and digest baked into a fresh script. No ambient PATH for Python
    # or linker; no caller-selected config path accepted by installed launcher.
    for p in (config,python,owner):
        require(Path(p).is_absolute() and "\x00" not in str(p) and "\n" not in str(p),"OWNER_LAUNCH_PATH")
    require(bool(C.HEX.fullmatch(sha_pin)),"OWNER_CONFIG_PIN")
    tokens=[str(python),"-I","-B",str(owner),"invoke",str(config),sha_pin]
    return ("#!/bin/sh\nexec "+" ".join(map(shlex.quote,tokens))+' -- "$@"\n').encode()

def validate_layout(d,config_path,config_sha,owner_path,capture_path):
    work=private_dir(d["work"]); evidence=private_dir(d["evidence"]); overlay=private_dir(d["overlay"])
    disjoint(work,evidence,overlay)
    tool=C.canonical(d["realTool"])
    launcher=overlay/"toolchains/llvm/prebuilt/linux-x86_64/bin/ld.lld"
    # Original is a separate private sibling role within the overlay; basename
    # preserved so capture and executable identity remain unambiguous.
    require(tool==overlay/"rillframe-real/ld.lld" and C.digest(tool)["sha256"]==d["toolSha256"],"OWNER_REAL_TOOL")
    require(C.digest(owner_path)["sha256"]==d["ownerSha256"] and
            C.digest(capture_path)["sha256"]==d["captureSha256"],"OWNER_CODE_PIN")
    python=C.canonical(d["python"])
    require(C.digest(python)["sha256"]==d["pythonSha256"],"OWNER_PYTHON_PIN")
    expected=launcher_bytes(config_path,config_sha,python,owner_path)
    require(C.digest(launcher)["sha256"]==sha(expected),"OWNER_LAUNCHER_PIN")
    _,a=C.ordinary(tool);_,b=C.ordinary(launcher)
    require((a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino),"OWNER_RECURSION")
    return work,evidence,tool

def prepare_launcher(config,expected_sha,owner_path,capture_path):
    """Explicit future installer for an already-created private overlay.
    No overwrite/copy of NDK binaries; caller must create exact realTool first."""
    require(sys.platform=="linux","OWNER_LINUX_ONLY")
    config=C.canonical(config);_,raw=bounded_json(config,32768);d=config_view(raw,expected_sha)
    request_scope(os.environ,d)
    work=private_dir(d["work"]); evidence=private_dir(d["evidence"]); overlay=private_dir(d["overlay"])
    disjoint(work,evidence,overlay)
    tool=C.canonical(d["realTool"]);python=C.canonical(d["python"])
    require(tool==overlay/"rillframe-real/ld.lld" and C.digest(tool)["sha256"]==d["toolSha256"],"OWNER_REAL_TOOL")
    require(C.digest(python)["sha256"]==d["pythonSha256"] and C.digest(owner_path)["sha256"]==d["ownerSha256"]
            and C.digest(capture_path)["sha256"]==d["captureSha256"],"OWNER_CODE_PIN")
    launcher=overlay/"toolchains/llvm/prebuilt/linux-x86_64/bin/ld.lld"
    require(C.canonical(launcher.parent)==launcher.parent and not launcher.exists() and not launcher.is_symlink(),"OWNER_LAUNCHER_EXISTS")
    raw=launcher_bytes(config,expected_sha,python,owner_path)
    fd=os.open(launcher,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o700)
    with os.fdopen(fd,"wb") as f:f.write(raw)
    validate_layout(d,config,expected_sha,owner_path,capture_path)
    return {"launcherSha256":sha(raw),"realToolSha256":d["toolSha256"],**FALSE}

def link_environment(d,work):
    """No inherited secrets/PATH/LD_PRELOAD/config variables reach the linker."""
    tmp=private_dir(work/".link-tmp")
    binpath=C.canonical(Path(d["overlay"])/"toolchains/llvm/prebuilt/linux-x86_64/bin")
    return {"PATH":str(binpath)+":/usr/bin:/bin","TMPDIR":str(tmp),
            "LANG":"C","LC_ALL":"C","TZ":"UTC","SOURCE_DATE_EPOCH":str(d["sourceDateEpoch"])}

def state_path(evidence):return evidence/"owner-state.json"
def initial_state(evidence,config_sha,now):
    evidence=private_dir(evidence)
    require(not any(evidence.iterdir()),"OWNER_STATE_NOT_FRESH")
    (evidence/"calls").mkdir(mode=0o700)
    (evidence/"captures").mkdir(mode=0o700)
    (evidence/"owner.lock").touch(mode=0o600,exist_ok=False)
    d={"schema":"android-private-link-state-v1","configSha256":config_sha,
       "startNs":now,"calls":0,"bytes":0,"completedRoles":[],"slotPins":{},"pending":None,
       "failed":False,**FALSE}
    C.write_json(state_path(evidence),d)
    return d

def load_state(evidence,config_sha):
    d,_=bounded_json(state_path(evidence),MAX_STATE_BYTES)
    require(d["schema"]=="android-private-link-state-v1" and d["configSha256"]==config_sha and
            all(d[k] is False for k in FALSE) and type(d["calls"]) is int and
            0<=d["calls"]<=MAX_CALLS and type(d["bytes"]) is int and 0<=d["bytes"]<=MAX_TOTAL and
            type(d["startNs"]) is int and
            len(d["completedRoles"])==len(set(d["completedRoles"]))<=27 and
            set(d["completedRoles"])<={a+"-"+r for a,r in C.exact_roles(Path("/")).values()} and
            type(d["slotPins"]) is dict and
            set(d["slotPins"])=={f"{n:04d}" for n in range(1,d["calls"]+1)} and
            all(type(v) is dict and set(v)=={"call","capture"} and
                bool(C.HEX.fullmatch(v["call"])) and
                (v["capture"] is None or bool(C.HEX.fullmatch(v["capture"]))) for v in d["slotPins"].values()) and
            d["pending"] is None and d["failed"] is False,"OWNER_STATE_REFUSED")
    return d

def save_state(evidence,d):
    tmp=evidence/"owner-state.next"
    raw=(json.dumps(d,sort_keys=True,separators=(",",":"))+"\n").encode("utf-8")
    require(0<len(raw)<=MAX_STATE_BYTES,"OWNER_JSON_SIZE")
    with tmp.open("xb") as stream:stream.write(raw)
    os.replace(tmp,state_path(evidence))

def remaining_seconds(d,now):
    elapsed=now-d["startNs"]
    require(0<=elapsed<MAX_WALL_NS,"OWNER_DEADLINE")
    return min(MAX_CHILD_SECONDS,(MAX_WALL_NS-elapsed)/10**9)

def slot_file(path,cap):
    """Bounded exact ordinary file digest, including zero-byte streams."""
    p,before=C.ordinary(path);require(0<=before.st_size<=cap,"OWNER_SLOT_FILE_CAP")
    def identity(st):
        common=(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)
        # Linux actual owner additionally verifies change time. Windows pure
        # fixture stat/fstat creation-time representations may differ.
        return common+(st.st_ctime_ns,) if sys.platform=="linux" else common
    h=hashlib.sha256();total=0
    with p.open("rb") as f:
        require(identity(os.fstat(f.fileno()))==identity(before),"OWNER_SLOT_IDENTITY")
        while True:
            b=f.read(min(1024*1024,before.st_size-total+1))
            if not b:break
            total+=len(b)
            require(total<=before.st_size and total<=cap,"OWNER_SLOT_FILE_CAP")
            h.update(b)
        require(total==before.st_size and identity(os.fstat(f.fileno()))==identity(before),
                "OWNER_SLOT_IDENTITY")
    require(identity(C.ordinary(p)[1])==identity(before),"OWNER_SLOT_IDENTITY")
    return {"bytes":total,"sha256":h.hexdigest()}

def slot_manifest(root,cap):
    """Exact flat private slot census; canonical name/size/hash digest."""
    root=private_dir(root);rows={};total=0
    for p in root.iterdir():
        require(p.parent==root and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",p.name))
                and p.name not in rows,"OWNER_SLOT_SCOPE")
        require(len(rows)<MAX_PRIVATE_FILES,"OWNER_SLOT_QUOTA")
        rows[p.name]=slot_file(p,cap);total+=rows[p.name]["bytes"]
        require(total<=MAX_TOTAL,"OWNER_SLOT_QUOTA")
    return rows,total,sha(json.dumps(rows,sort_keys=True,separators=(",",":")).encode())

def account_tree(root,cap):
    return slot_manifest(root,cap)[1]

def capture_names(slot):
    start,_=bounded_json(slot/"start.json",1024*1024)
    require(start["schema"]=="android-private-lld-capture-start-v1" and
            type(start["responses"]) is list and len(start["responses"])<=8,"OWNER_CAPTURE_START")
    return {"start.json","terminal.json","reproduce.tar","link.map","why.txt","trace.txt",
            *(f"input-rsp-{i}.bin" for i in range(len(start["responses"])))}
def ndk_overlay(work, evidence):
    sdk = work / "mpv-android/buildscripts/sdk/android-ndk-r30"
    return sdk.is_symlink() and sdk.resolve(strict=True) == evidence.parent / "ndk"


def run_one(d,config_sha,work,evidence,tool,argv,cwd,runner,clock=time.monotonic_ns):
    """Requires exclusive outer flock (Linux entrypoint below). Fake runner tests
    exercise real ledger transitions without executing any tool."""
    state=load_state(evidence,config_sha)
    try:
        remaining_seconds(state,clock())
        require(state["calls"]<MAX_CALLS,"OWNER_CALL_LIMIT")
        trusted_metadata = d.get("mode")==TRUSTED_MODE
        kind,role,binding=classify(argv,cwd,work,trusted_metadata=trusted_metadata)
        role_name=None if role is None else "-".join(role)
        extra = {}
        if kind == "LIBASS_QUERY":
            require(d.get("mode")==TRUSTED_MODE and d["toolSha256"]==GPL_LINKER_SHA
                    and ndk_overlay(work,evidence), "OWNER_OUTPUT_SCOPE")
            extra["libassQuery"] = dict(arch=libass_arch(cwd,work), query=argv[0], binding=binding)
        if kind == "METADATA_QUERY":
            require(trusted_metadata and d["toolSha256"]==GPL_LINKER_SHA
                    and C.digest(tool)["sha256"]==GPL_LINKER_SHA and ndk_overlay(work,evidence),
                    "OWNER_METADATA_SCOPE")
            extra["metadataQuery"] = dict(query=argv[0],cwd=cwd.relative_to(work).as_posix(),binding=binding)
        if kind == "XML_TEST_MODULE":
            require(d["toolSha256"] == GPL_LINKER_SHA and ndk_overlay(work,evidence)
                    and not (cwd/"testdso.so").exists(), "OWNER_UNKNOWN_SHARED")
            extra["xmlTest"] = dict(arch=cwd.name[len("_build_"):], binding=binding)
        if any(arg.startswith("-plugin-opt=") for arg in argv):
            require(kind == "OWNED_NONSHARED" and role is None and d["toolSha256"] == GPL_LINKER_SHA and
                    ndk_overlay(work, evidence),
                    "OWNER_UNKNOWN_OPTION")
            extra["dav1d"] = dict(arch=dav1d_context(argv, cwd, work), argv=list(argv), binding=binding)
            require(len(json.dumps(extra)) <= 12000, "OWNER_CALL_LIMIT")
        require(role_name not in state["completedRoles"],"OWNER_ROLE_DUPLICATE")
        # Strict reserved file cardinality and real disk free-space leave room
        # for the private evidence slot. Whole-build quota is a separate gate.
        available=min(MAX_TOTAL-state["bytes"],shutil.disk_usage(evidence).free-MIN_DISK_RESERVE)
        cap=min(FILE_CAP,available//(MAX_PRIVATE_FILES+2))
        require(cap>=C.MAX_RESPONSE,"OWNER_BYTE_BUDGET")
        if kind=="METADATA_QUERY":cap=min(cap,METADATA_QUERY_CAP)
        num=state["calls"]+1
        state["calls"]=num;state["pending"]={"ordinal":num,"kind":kind,"role":role_name}
        save_state(evidence,state)
        private_dir(evidence/"calls");private_dir(evidence/"captures")
        call_slot=evidence/"calls"/f"{num:04d}"
        call_slot.mkdir(mode=0o700,exist_ok=False)
        capture_slot=None if role_name is None else evidence/"captures"/role_name
        # Runner must verify the real tool and keep streams private; selected
        # capture receives unchanged raw argv/response. Unknown never executes.
        def run(command,where,trace):
            require(command[0]==str(tool),"OWNER_EXEC_TOOL")
            require(classify(argv,cwd,work,trusted_metadata=trusted_metadata)==(kind,role,binding),"OWNER_RSP_BINDING_CHANGED")
            if kind=="METADATA_QUERY":
                require(where==cwd and trace is None,"OWNER_METADATA_SCOPE")
                with held_metadata_cwd(cwd,work):
                    rc=runner(command,where,trace,call_slot,cap,remaining_seconds(state,clock()))
            else:
                rc=runner(command,where,trace,call_slot,cap,remaining_seconds(state,clock()))
            require(classify(argv,cwd,work,trusted_metadata=trusted_metadata)==(kind,role,binding),"OWNER_RSP_BINDING_CHANGED")
            return rc
        if kind=="SELECTED":
            rc=C.observe(tool,d["toolSha256"],work,evidence/"captures",
                         d["seedMetadataSha256"],argv,cwd,run)
        else:
            rc=run([str(tool),*argv],cwd,None)
        if kind in ("LIBASS_QUERY","METADATA_QUERY"):
            require(rc == 0, "OWNER_CAPTURE_NONPASS")
        if kind == "XML_TEST_MODULE":
            require(rc == 0, "OWNER_CAPTURE_NONPASS")
            extra["xmlTest"]["output"] = C.digest(cwd/"testdso.so")
        C.write_json(call_slot/"call.json",{"schema":"android-private-link-call-v1",
            "ordinal":num,"kind":kind,"role":role_name,"exitCode":rc,**extra,**FALSE})
        call_rows,count,call_pin=slot_manifest(call_slot,cap)
        require(set(call_rows)==({"call.json","stderr.bin"} if kind=="SELECTED" else
                                 {"call.json","stdout.bin","stderr.bin"}),"OWNER_CALL_FILES")
        if kind=="METADATA_QUERY":
            require(0<call_rows["stdout.bin"]["bytes"]<=METADATA_QUERY_CAP and
                    call_rows["stderr.bin"]["bytes"]==0,"OWNER_METADATA_SCOPE")
        capture_pin=None
        if capture_slot is not None:
            cap_rows,cap_bytes,capture_pin=slot_manifest(capture_slot,cap)
            require(set(cap_rows)==capture_names(capture_slot) and rc==0,"OWNER_CAPTURE_NONPASS")
            count+=cap_bytes
        require(state["bytes"]+count<=MAX_TOTAL,"OWNER_BYTE_BUDGET")
        remaining_seconds(state,clock())
        state["bytes"]+=count
        state["slotPins"][f"{num:04d}"]={"call":call_pin,"capture":capture_pin}
        state["pending"]=None
        if kind=="SELECTED":state["completedRoles"].append(role_name)
        save_state(evidence,state)
        # Nonselected configure test exit codes are genuine; these calls are
        # never counted as selected coverage.
        return rc
    except Exception:
        state["failed"]=True
        save_state(evidence,state)
        raise

def summarize(evidence,config_sha,d,now):
    """Read-only final census. Covers retained capture slots, not link closure."""
    state=load_state(evidence,config_sha)
    remaining_seconds(state,now)
    expected={a+"-"+r for a,r in C.exact_roles(Path("/")).values()}
    require(set(state["completedRoles"])==expected,"OWNER_INCOMPLETE_ROLES")
    calls=private_dir(evidence/"calls");captures=private_dir(evidence/"captures")
    require({x.name for x in calls.iterdir()}=={f"{n:04d}" for n in range(1,state["calls"]+1)}
            and {x.name for x in captures.iterdir()}==expected,"OWNER_SLOT_CENSUS")
    count=0;selected=set();other=0;capture_pins={}
    for n in range(1,state["calls"]+1):
        key=f"{n:04d}";slot=private_dir(calls/key);pin=state["slotPins"][key]
        call_rows,call_bytes,actual_pin=slot_manifest(slot,FILE_CAP)
        require(actual_pin==pin["call"],"OWNER_SLOT_CHANGED")
        row,raw=bounded_json(slot/"call.json",16384)
        require("dav1d" in row or len(raw)<=4096, "OWNER_JSON_SIZE")
        if row.get("kind") == "LIBASS_QUERY":
            record=row.pop("libassQuery",None)
            require(type(record) is dict and set(record)=={"arch","query","binding"}
                    and record["arch"] in C.ARCH and record["query"] in LIBASS_QUERY_ARGS
                    and row["exitCode"]==0 and d.get("mode")==TRUSTED_MODE
                    and d["toolSha256"]==GPL_LINKER_SHA and "dav1d" not in row, "OWNER_CALL_SCHEMA")
            work=Path(d["work"])
            require(ndk_overlay(work,evidence) and
                    classify([record["query"]],libass_dir(work,record["arch"]),work)
                    ==("LIBASS_QUERY",None,record["binding"]), "OWNER_CALL_SCHEMA")
        if row.get("kind") == "METADATA_QUERY":
            record=row.pop("metadataQuery",None)
            require(type(record) is dict and set(record)=={"query","cwd","binding"} and
                    row["exitCode"]==0 and d.get("mode")==TRUSTED_MODE and
                    d["toolSha256"]==GPL_LINKER_SHA and "dav1d" not in row and
                    set(call_rows)=={"call.json","stdout.bin","stderr.bin"} and
                    0<call_rows["stdout.bin"]["bytes"]<=METADATA_QUERY_CAP and
                    call_rows["stderr.bin"]["bytes"]==0,"OWNER_CALL_SCHEMA")
            work=Path(d["work"])
            require(ndk_overlay(work,evidence) and
                    metadata_binding(record["query"],record["cwd"])==record["binding"] and
                    not libass_arch(work/record["cwd"],work),"OWNER_CALL_SCHEMA")
            # Cwd was canonical, owned and reclassified before/after execution.
            # A private metadata query can run from a temporary work directory;
            # no downstream input, replay or selected role depends on it.
        if row.get("kind") == "XML_TEST_MODULE":
            record = row.pop("xmlTest", None)
            require(type(record) is dict and set(record) == {"arch","binding","output"}
                    and record["arch"] in C.ARCH and row["exitCode"] == 0 and "dav1d" not in row
                    and d["toolSha256"] == GPL_LINKER_SHA, "OWNER_CALL_SCHEMA")
            work, arch = Path(d["work"]), record["arch"]
            cwd = xml_dir(work,arch)
            require(ndk_overlay(work,evidence) and C.digest(cwd/"testdso.so") == record["output"]
                    and classify(xml_args(work,arch),cwd,work) == ("XML_TEST_MODULE",None,record["binding"]),
                    "OWNER_CALL_SCHEMA")
        if "dav1d" in row:
            record = row.pop("dav1d")
            require(row["kind"] == "OWNED_NONSHARED" and d["toolSha256"] == GPL_LINKER_SHA and
                    set(record) == {"arch", "argv", "binding"} and record["arch"] in DAV1D_TARGETS and
                    type(record["argv"]) is list and all(type(a) is str and not a.startswith("@") for a in record["argv"])
                    and any(a.startswith("-plugin-opt=") for a in record["argv"]), "OWNER_CALL_SCHEMA")
            work = Path(d["work"])
            cwd = work / "mpv-android/buildscripts/deps/dav1d" / ("_build_" + record["arch"])
            require(ndk_overlay(work, evidence) and
                    classify(record["argv"], cwd, work) == ("OWNED_NONSHARED", None, record["binding"]),
                    "OWNER_CALL_SCHEMA")
        require(set(row)=={"schema","ordinal","kind","role","exitCode",*FALSE} and
                row["schema"]=="android-private-link-call-v1" and row["ordinal"]==n and
                type(row["exitCode"]) is int and all(row[k] is False for k in FALSE),"OWNER_CALL_SCHEMA")
        if row["kind"]=="SELECTED":
            r=row["role"]
            require(r in expected and r not in selected and row["exitCode"]==0,"OWNER_CALL_ROLE")
            require(pin["capture"] is not None and set(call_rows)=={"call.json","stderr.bin"},"OWNER_CALL_FILES")
            selected.add(r);capture_pins[r]=pin["capture"]
        else:
            require(row["kind"] in ("QUERY","OWNED_NONSHARED","XML_TEST_MODULE","LIBASS_QUERY","METADATA_QUERY") and row["role"] is None,"OWNER_CALL_ROLE")
            require(pin["capture"] is None and set(call_rows)=={"call.json","stdout.bin","stderr.bin"},"OWNER_CALL_FILES")
            other+=1
        count+=call_bytes
    require(selected==expected,"OWNER_INCOMPLETE_ROLES")
    for role in expected:
        slot=private_dir(captures/role);rows,slot_bytes,actual_pin=slot_manifest(slot,FILE_CAP)
        require(actual_pin==capture_pins[role] and set(rows)==capture_names(slot),"OWNER_SLOT_CHANGED")
        r,_=bounded_json(slot/"terminal.json",4096)
        require(r["schema"]=="android-private-lld-capture-terminal-v1" and
                r["abi"]+"-"+r["role"]==role and r["exitCode"]==0 and
                r["seedSha256"]==d["seedMetadataSha256"] and r["toolSha256"]==d["toolSha256"] and
                all(r[k] is False for k in FALSE),"OWNER_TERMINAL_BINDING")
        require(set(r["materials"])=={"reproduce.tar","link.map","why.txt","trace.txt"},"OWNER_MATERIALS")
        for name,meta in r["materials"].items():require(C.digest(slot/name)==meta,"OWNER_MATERIAL_CHANGED")
        count+=slot_bytes
        require(count<=MAX_TOTAL,"OWNER_BYTE_BUDGET")
    require(count==state["bytes"],"OWNER_BYTE_CENSUS")
    return {"schema":"android-private-link-owner-census-v1","configSha256":config_sha,
            "selectedCaptureSlots":len(selected),"nonselectedCalls":other,
            "observedPrivateBytes":count,"elapsedNs":now-state["startNs"],
            "allExpectedCaptureSlotsObserved":True,"actualLinkClosureVerified":False,
            "relinkVerified":False,"completeCorrespondingSourceVerified":False,
            "distributionRightsVerified":False,"releaseAuthorized":False}

@contextlib.contextmanager
def owner_lock(evidence):
    require(sys.platform=="linux","OWNER_LINUX_ONLY")
    import fcntl
    p,_=C.ordinary(evidence/"owner.lock")
    with p.open("r+b") as f:
        # Bounded acquisition; caller also checks the persistent global clock.
        deadline=time.monotonic()+MAX_CHILD_SECONDS
        while True:
            try:fcntl.flock(f.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB);break
            except BlockingIOError:
                require(time.monotonic()<deadline,"OWNER_LOCK_TIMEOUT")
                time.sleep(.05)
        try:yield
        finally:fcntl.flock(f.fileno(),fcntl.LOCK_UN)

def linux_runner(command,cwd,trace,slot,cap,seconds,tool_sha,env):
    """Exact original regular ELF fd, bounded private streams and owned pgid."""
    require(sys.platform=="linux","OWNER_LINUX_ONLY")
    import resource,signal
    original=Path(command[0]);_,pre=C.ordinary(original)
    fd=os.open(original,os.O_RDONLY|os.O_NOFOLLOW)
    def held_digest():
        st=os.fstat(fd);require((st.st_dev,st.st_ino,st.st_size)==(pre.st_dev,pre.st_ino,pre.st_size),"OWNER_HELD_TOOL")
        h=hashlib.sha256();offset=0
        while offset<st.st_size:
            b=os.pread(fd,min(1024*1024,st.st_size-offset),offset)
            require(bool(b),"OWNER_HELD_TOOL");h.update(b);offset+=len(b)
        require(h.hexdigest()==tool_sha,"OWNER_HELD_TOOL")
    try:
        held_digest()
        def limit():resource.setrlimit(resource.RLIMIT_FSIZE,(cap,cap))
        with (trace or slot/"stdout.bin").open("xb") as stdout,(slot/"stderr.bin").open("xb") as stderr:
            child=subprocess.Popen(command,executable=f"/proc/self/fd/{fd}",pass_fds=(fd,),cwd=cwd,stdout=stdout,stderr=stderr,
                start_new_session=True,preexec_fn=limit,env=env)
            try:rc=child.wait(timeout=seconds)
            except subprocess.TimeoutExpired:
                if child.poll() is None:os.killpg(child.pid,signal.SIGKILL)
                child.wait(timeout=10)
                raise ValueError("OWNER_CHILD_TIMEOUT")
        try:os.killpg(child.pid,0)
        except ProcessLookupError:pass
        else:raise ValueError("OWNER_DESCENDANT_UNVERIFIED")
        held_digest()
        require(C.digest(original)["sha256"]==tool_sha,"OWNER_NAMED_TOOL")
        # Only exact public version query may emit a single constrained line.
        if command[1:]==list(SAFE_QUERY) and rc==0:
            with (slot/"stdout.bin").open("rb") as f:line=f.read(257)
            require(len(line)<=256 and bool(re.fullmatch(rb"LLD [0-9]+(?:\.[0-9]+){1,3}(?: \([0-9a-f]{7,64}\))? \(compatible with GNU linkers\)\n?",line)),
                    "OWNER_QUERY_OUTPUT")
            # Future actual query shape must be independently matched; no raw path.
            sys.stdout.buffer.write(line)
        return rc
    finally:os.close(fd)

def invoke(config,expected_sha,argv):
    require(sys.platform=="linux","OWNER_LINUX_ONLY")
    config=C.canonical(config);d,raw=bounded_json(config,32768);d=config_view(raw,expected_sha)
    request_scope(os.environ,d)
    owner=C.canonical(Path(__file__).resolve());capture=C.canonical(Path(C.__file__).resolve())
    work,evidence,tool=validate_layout(d,config,expected_sha,owner,capture)
    env=link_environment(d,work)
    with owner_lock(evidence):
        return run_one(d,expected_sha,work,evidence,tool,argv,Path.cwd(),
            lambda a,c,t,s,cap,sec:linux_runner(a,c,t,s,cap,sec,d["toolSha256"],env))

if __name__=="__main__":
    # This entrypoint is not referenced by any current producer/workflow. It
    # cannot initialize an owner or install an overlay from ambient inputs.
    try:
        require(len(sys.argv)>=5 and sys.argv[1]=="invoke" and sys.argv[4]=="--","OWNER_CLI")
        sys.exit(invoke(Path(sys.argv[2]),sys.argv[3],sys.argv[5:]))
    except Exception:
        print("ANDROID_PRIVATE_LINK_OWNER_NONPASS",file=sys.stderr);sys.exit(125)
