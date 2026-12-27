"""Disconnected deterministic adapter for the future direct-media offline target.

This module takes only exact pinned small source bytes and returns derived bytes
and a patch receipt. It never writes, downloads, launches or authorizes a build.
The future guest must independently verify all retained same-run source/vendor
material and its physical isolation before consuming any returned script.
"""
import difflib
import hashlib
import json

import direct_media_profile as profile

SCHEMA = "direct-media-offline-adapter-v2"
COMMAND_CONTEXT = "subrandr/xtask/src/command_context.rs"
COMMAND_CONTEXT_SHA = "7927d83f4225b116b6c023ea995280aaef4c85615a689e0c4c589594624b42cd"
PRODUCER = "producer/build.sh"
MINGW = "mpv/ci/build-mingw64-full.sh"
COMMON = "mpv/ci/build-common.sh"
RUSTC = "subrandr/xtask/src/build.rs"
VULKAN = "producer/windows/ffmpeg-vulkan-portability-subset.patch"
INPUTS = (PRODUCER, MINGW, COMMON, RUSTC, COMMAND_CONTEXT, VULKAN)
CARGO_CONFIG = b'''[source.crates-io]
replace-with = "rillframe-direct-vendor"
[source.rillframe-direct-vendor]
directory = "/work/cargo-vendor"
[net]
offline = true
'''


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def replace_one(raw, old, new):
    need(raw.count(old)==1, "offline adapter source seam differs")
    return raw.replace(old,new,1)


def checksum_line(digest, path):
    # Only internal literal paths. Not an arbitrary shell escaping helper.
    need(profile.SHA256.fullmatch(digest) and all(c.isascii() and (c.isalnum() or c in "/._-") for c in path),"unsafe fixed checksum argument")
    return f'echo "{digest}  {path}" | sha256sum --strict -c -\n'.encode("ascii")


def bash_error_trap(role):
    # The original two top-level Bash scripts already use set -euo pipefail.
    # Do NOT enable errtrace, change errexit or add an explicit exit: retain
    # Bash's native ERR/errexit semantics. Report only literal role and numeric
    # failing line/status; no BASH_COMMAND, arguments, environment or paths.
    need(role in ("producer","mingw"),"fixed error trace role")
    return (b"trap 'rf_failure_rc=$?; printf \"RF_WHOLE_RUNTIME_ERR "+role.encode("ascii")+
            b" %s %s\\n\" \"$LINENO\" \"$rf_failure_rc\" >&2' ERR\n")


def transform_mingw(raw):
    raw=replace_one(raw,b"set -euo pipefail\n",b"set -euo pipefail\n"+bash_error_trap("mingw"))
    # Exact original CI script has these five direct clones; subrandr is in
    # build-common, and windows-rs is a separate sparse moving clone.
    for line in (
        b'$gitclone https://github.com/FFmpeg/FFmpeg.git ffmpeg\n',
        b'$gitclone -b v2.1 https://github.com/LuaJIT/LuaJIT.git\n',
        b'$gitclone https://github.com/saitoha/libsixel.git\n',
        b'$gitclone https://github.com/libarchive/libarchive.git\n',
        b'$gitclone -b v0.0.8 https://gitlab.freedesktop.org/uchardet/uchardet.git\n',
        b'gitclone="git clone --depth=1 --recursive --shallow-submodules"\n',
        b'windows_rs_ver=73\n',
    ):
        raw=replace_one(raw,line,b'')
    old=(b'wget -q "https://github.com/microsoft/cppwinrt/archive/${cppwinrt_ver}.tar.gz" \\\n'
         b'     -O "cppwinrt-$cppwinrt_ver.tar.gz"\n'
         b'tar -xzf "cppwinrt-$cppwinrt_ver.tar.gz"\n'
         b'git clone --depth=1 --filter=blob:none --sparse -b "$windows_rs_ver" \\\n'
         b'    https://github.com/microsoft/windows-rs.git\n'
         b'git -C windows-rs sparse-checkout set crates/libs/bindgen/default\n')
    cpp=profile.CPP_ARCHIVE
    new=checksum_line(cpp[3],cpp[0])+b'[[ -d "cppwinrt-$cppwinrt_ver" && ! -L "cppwinrt-$cppwinrt_ver" ]]\n[[ -d windows-rs/crates/libs/bindgen/default ]]\n'
    # The original C++/WinRT CMakeLists declares a Ninja ExternalProject
    # fetching winmd unless this include directory is explicitly supplied.
    # Both the exact upstream CMake declaration and its local header tree
    # are checked before running CMake; no download fallback in network-none.
    new+=checksum_line(profile.CPP_CMAKE_SHA,"cppwinrt-2.0.250303.1/CMakeLists.txt")
    new+=b'[[ -d winmd/src && ! -L winmd && ! -L winmd/src && -f winmd/src/winmd_reader.h && ! -L winmd/src/winmd_reader.h ]]\n'
    new+=b'[[ $(realpath -- winmd/src) == /work/producer/work/mpv/winmd/src ]]\n'
    raw=replace_one(raw,old,new)
    raw=replace_one(raw,b'          -DCPPWINRT_BUILD_VERSION="$cppwinrt_ver" ..\n',
                    b'          -DCPPWINRT_BUILD_VERSION="$cppwinrt_ver" -DEXTERNAL_WINMD_INCLUDE_DIR=/work/producer/work/mpv/winmd/src ..\n')
    wrap=[]
    for n,_,_,digest in profile.WRAP_ASSETS:
        path="subprojects/mujs.wrap" if n=="mujs.wrap" else "subprojects/packagecache/"+n
        wrap.append(checksum_line(digest,path))
    raw=replace_one(raw,b'mkdir -p subprojects\nmeson wrap install mujs\nmeson subprojects download\n',b''.join(wrap))
    raw=replace_one(raw,b'meson setup build "${mpv_args[@]}"\n',b'meson setup build --wrap-mode=nodownload "${mpv_args[@]}"\n')
    return raw


def transform_common(raw):
    raw=replace_one(raw,b'    git clone --depth=1 https://github.com/afishhh/subrandr.git\n',b'')
    # The exact staged .cargo/config alias expanded to `run --package xtask --`.
    return replace_one(raw,b'    cargo xtask install --prefix "$@"\n',b'    cargo run --locked --offline --package xtask -- install --prefix "$@"\n')


def transform_rustc(raw):
    # The upstream metadata call in command_context is already locked/offline;
    # add both flags to the actual nested `cargo rustc`, not a shell alias.
    return replace_one(raw,b'        .arg("rustc")\n',b'        .arg("rustc")\n        .arg("--locked")\n        .arg("--offline")\n')


def transform_producer(raw, original, derived):
    raw=replace_one(raw,b'mkdir work out\n',b'''# Generated offline adapter: requires a separately verified guest handoff.
[[ "$PWD" == /work/producer && -d work/mpv && ! -e out ]]
[[ ${CARGO_HOME:-} == /work/cargo-home && -d /work/cargo-vendor && ! -L /work/cargo-vendor && ! -e /work/cargo-home/config && ! -L /work/cargo-home/config && ! -L /work/cargo-home/config.toml ]]
'''+checksum_line(sha(CARGO_CONFIG),"/work/cargo-home/config.toml")+b'''export CARGO_NET_OFFLINE=true
mkdir out
''')
    old=(b'    git init -q "$dir"\n'
         b'    git -C "$dir" remote add origin "$url"\n'
         b'    git -C "$dir" fetch --depth=1 origin "$revision"\n'
         b'    git -C "$dir" checkout --quiet --detach FETCH_HEAD\n'
         b'    [[ $(git -C "$dir" rev-parse HEAD) == "$revision" ]]\n')
    # The original function archives local source projections and collects
    # licenses; retain this for private guest evidence, never authorize upload.
    cases=[]
    for pin in profile.GIT:
        cases.append(f'        {pin.role}) [[ "$url" == "{pin.url}" && "$revision" == {pin.commit} ]]; tree={pin.tree} ;;\n'.encode("ascii"))
    local=b'''    local tree
    case "$dir" in
'''+b''.join(cases)+b'''        *) return 1 ;;
    esac
    [[ -d "$dir" && ! -L "$dir" ]]
    [[ $(git -C "$dir" rev-parse HEAD) == "$revision" ]]
    [[ $(git -C "$dir" rev-parse 'HEAD^{tree}') == "$tree" ]]
    [[ -z $(git -C "$dir" status --porcelain --untracked-files=no) ]]
'''
    raw=replace_one(raw,old,local)
    need(raw.count(b"fetch_source")==8,"direct source invocation count")
    raw=raw.replace(b"fetch_source",b"verify_staged_source")
    winmd=profile.WINMD
    raw=replace_one(raw,b'SUBRANDR_LOCK_SHA=$(sha256sum subrandr/Cargo.lock)\n',
                    f'verify_staged_source {winmd.role} {winmd.url} {winmd.commit}\n'.encode("ascii")+
                    b'SUBRANDR_LOCK_SHA=$(sha256sum subrandr/Cargo.lock)\n')
    raw=replace_one(raw,b'git -C ffmpeg apply --check "$root/windows/ffmpeg-vulkan-portability-subset.patch"\n',checksum_line(sha(original[VULKAN]),"/work/producer/windows/ffmpeg-vulkan-portability-subset.patch")+b'git -C ffmpeg apply --check "$root/windows/ffmpeg-vulkan-portability-subset.patch"\n')
    raw=replace_one(raw,b'SUBRANDR_LOCK_SHA=$(sha256sum subrandr/Cargo.lock)\nSUBRANDR_LOCK_SHA=${SUBRANDR_LOCK_SHA%% *}\n',b'SUBRANDR_LOCK_SHA=67eac5608b98706aea0fd5c543110e15c671ccabb2a413fe754ebf390b796f17\n'+checksum_line('67eac5608b98706aea0fd5c543110e15c671ccabb2a413fe754ebf390b796f17','subrandr/Cargo.lock'))
    old=(b'# The pinned upstream script clones these projects from moving branches.\n'
         b'# Replace only the clone steps, retaining the upstream configure and build logic.\n'
         b"sed -i '/^\\$gitclone /d' ci/build-mingw64-full.sh\n"
         b"sed -i '/git clone .*subrandr.git/d' ci/build-common.sh\n"
         b'''sed -i '/^tar -xzf "cppwinrt/i echo "da75b7047f4615a3db582ed8c75ee327f228b05bb47750621593594d2d0459e1  cppwinrt-$cppwinrt_ver.tar.gz" | sha256sum -c -' ci/build-mingw64-full.sh\n''')
    updates=b'''# Exact original Windows metadata tree, before any generator invocation.
[[ $(git -C windows-rs rev-parse HEAD) == 65c0c07b5b88ac031cf56acddd9f892efee1634a ]]
[[ $(git -C windows-rs rev-parse 'HEAD^{tree}') == 09b1ae7373df1f42a84b9abe3c5bda6d6aec4626 ]]
[[ -z $(git -C windows-rs status --porcelain --untracked-files=no) ]]
# Only derived bytes from the independently verified read-only adapter stage.
'''
    for role,path in ((MINGW,"ci/build-mingw64-full.sh"),(COMMON,"ci/build-common.sh"),(RUSTC,"subrandr/xtask/src/build.rs")):
        src="/stage/adapter/"+role
        updates+=checksum_line(sha(original[role]),path)+checksum_line(sha(derived[role]),src)
        updates+=f'cp -- "{src}" "{path}"\n'.encode("ascii")+checksum_line(sha(derived[role]),path)
    updates+=checksum_line(COMMAND_CONTEXT_SHA,"subrandr/xtask/src/command_context.rs")
    raw=replace_one(raw,old,updates)
    raw=replace_one(raw,b'cp cppwinrt-*.tar.gz subprojects/packagecache/mujs* "$root/out/sources/"\n',b'''cp cppwinrt-2.0.250303.1.tar.gz subprojects/mujs.wrap subprojects/packagecache/mujs-1.3.8.tar.gz subprojects/packagecache/mujs_1.3.8-1_patch.zip "$root/out/sources/"
git -C subrandr diff -- xtask/src/build.rs > "$root/out/build/subrandr-offline.patch"
''')
    raw=replace_one(raw,b'cp build.sh .github/workflows/windows.yml windows/link_evidence.py windows/archive_evidence.py windows/candidate_manifest.py out/build/\n',b'cp docs/experiments/workflows/{build.sh,windows.yml} windows/link_evidence.py windows/archive_evidence.py windows/candidate_manifest.py out/build/\ncp /stage/adapter/producer/build-offline.sh /stage/adapter/forward-offline.patch /stage/adapter/adapter-receipt.json out/build/\n')
    # Newer producer candidates must preserve the post-test actual input
    # inventory and candidate generation; unlike the earlier build recipe,
    # do not derive a script that silently omits the former.  Pin the exact
    # adjacent sequence before returning any executable bytes.
    candidate_tail = (b'    cp "$root/windows/link_material_preservation.py" "$root/out/build/"\n'
                      b'    python3 -B "$root/windows/link_material_preservation.py" "$root/out" "$root/review-evidence" "$PWD/build" "$FFBUILD_PREFIX"\n'
                      b'    python3 -B "$root/windows/candidate_manifest.py" "$root/out" "$root/review-evidence"\n')
    need(raw.count(candidate_tail)==1,"post-test candidate material receipt seam differs")
    # Fixed, literal phase breadcrumbs in the existing derived script. They
    # are emitted only to the private runtime log, scanned after failure by a
    # fixed-enum parser. The original recipe and all success checks are intact.
    def before(seam, label):
        nonlocal raw
        marker=b"printf '%s\\n' 'RF_WHOLE_RUNTIME_STAGE "+label.encode("ascii")+b"'\n"
        raw=replace_one(raw,seam,marker+seam)
    before(b'set -euo pipefail\n',"setup")
    raw=replace_one(raw,b"set -euo pipefail\n",b"set -euo pipefail\n"+bash_error_trap("producer"))
    before(b'verify_staged_source mpv ',"source_verification")
    before(b'LC_ALL=C ./ci/build-mingw64-full.sh ',"compile")
    before(b'echo "$SUBRANDR_LOCK_SHA  subrandr/Cargo.lock"',"postcompile")
    before(b'python3 -B "$root/windows/link_evidence.py" collect ',"link_evidence")
    before(b'(cd artifact && wine ./mpv.com -v --no-config)',"wine_smoke")
    before(b'meson test -C build --print-errorlogs',"meson_tests")
    before(b'python3 -B "$root/windows/link_evidence.py" verify-pointer ',"verify_pointer")
    before(b'    cp "$root/windows/link_material_preservation.py" ',"preserve_material")
    before(b'    python3 -B "$root/windows/candidate_manifest.py" ',"candidate_manifest")
    before(b'find . -type f ! -name SHA256SUMS ',"output_checksums")
    raw=replace_one(raw,b"sha256sum -c SHA256SUMS\n",b"sha256sum -c SHA256SUMS\nprintf '%s\\n' 'RF_WHOLE_RUNTIME_STAGE complete'\n")
    # The wrapper remains responsible for candidate/link evidence upload
    # policy. This script never invokes upload.
    return raw


def material_handoff_contract():
    """Expected retained guest mapping, not an acceptance of any JSON receipt."""
    return {"schema":"direct-media-retained-handoff-required-v2","source_partition_names":list(profile.PARTITIONS),
            "same_run_partition_receipt_schema_required":"direct-media-material-review-v2",
            "retained_handoff_schema_required":"direct-media-retained-v2",
            "required_vendor_inventory_policy":"fixed-lock-ordinal-inventory-v2",
            "required_vendor_chunk_ranges":[[1,128],[129,192],[193,224],[225,255]],
            "metadata_only_review_is_insufficient":True,"actual_retained_material_verified":False,
            "required_guest_roots":{"producer":"/work/producer","read_only_adapter":"/stage/adapter","verified_vendor":"/work/cargo-vendor","isolated_cargo_home":"/work/cargo-home"},
            "required_git_worktrees":[{"path":"/work/producer/work/mpv"+("" if p.role=="mpv" else "/"+p.role),"commit":p.commit,"tree":p.tree,"authentic_index_required":True} for p in profile.GIT],
            "required_archives":["/work/producer/work/mpv/cppwinrt-2.0.250303.1.tar.gz","/work/producer/work/mpv/subprojects/mujs.wrap","/work/producer/work/mpv/subprojects/packagecache/mujs-1.3.8.tar.gz","/work/producer/work/mpv/subprojects/packagecache/mujs_1.3.8-1_patch.zip"],
            "required_preextracted_tree":"/work/producer/work/mpv/cppwinrt-2.0.250303.1",
            "required_vendor_registry_count":255,"required_vendor_lock_sha256":"67eac5608b98706aea0fd5c543110e15c671ccabb2a413fe754ebf390b796f17",
            "vendor_extraction_and_cargo_validation_required":True,"network_none_enforced_by_future_wrapper":True,
            "no_writable_host_bind_required":True,"bounded_guest_scratch_required":True,
            "required_image_manifest_sha256":"dab52ef55a953011d2b476462d16ca5948f982fad4f9c4cca2662b441ee6bedf",
            "required_image_config_sha256":"8618bd6ba164ac73f566c1dd08914802943498e20ad1f5cdb33f489891e41f42",
            "source_complete":False,"release_authorized":False}


def derive(inputs):
    """Pure exact-byte transformation; returns data, not an executable action."""
    need(type(inputs) is dict and set(inputs)==set(INPUTS),"offline adapter exact input role set")
    for role,raw in inputs.items():
        if role==COMMAND_CONTEXT:
            need(type(raw) is bytes and len(raw)==5682 and sha(raw)==COMMAND_CONTEXT_SHA,"subrandr metadata source identity differs")
            need(b'.arg("metadata")\n            .arg("--locked")\n            .arg("--offline")' in raw,"metadata locked/offline seam differs")
        else:profile.verify_small(role,raw)
    derived={MINGW:transform_mingw(inputs[MINGW]),COMMON:transform_common(inputs[COMMON]),RUSTC:transform_rustc(inputs[RUSTC])}
    derived[PRODUCER]=transform_producer(inputs[PRODUCER],inputs,derived)
    # Explicit deterministic forward patch, not a reconstruction of earlier
    # historical producer source. Original Vulkan patch separately unchanged.
    chunks=[]
    for role in sorted(derived):
        old=inputs[role].decode("utf-8").splitlines(keepends=True);new=derived[role].decode("utf-8").splitlines(keepends=True)
        chunks.extend(difflib.unified_diff(old,new,fromfile="a/"+role,tofile="b/"+role))
    patch="".join(chunks).encode("utf-8")
    output={"producer/build-offline.sh":derived.pop(PRODUCER),**derived,"cargo-home/config.toml":CARGO_CONFIG,"forward-offline.patch":patch}
    receipt={"schema":SCHEMA,"inputs":[{"role":role,"sha256":sha(inputs[role]),"bytes":len(inputs[role])} for role in sorted(inputs)],
             "derived":[{"role":role,"sha256":sha(raw),"bytes":len(raw)} for role,raw in sorted(output.items())],
             "forward_patch_sha256":sha(patch),"vulkan_patch_sha256":sha(inputs[VULKAN]),"required_handoff":material_handoff_contract(),
             "actual_retained_material_verified":False,"network_isolation_verified":False,"build_executed":False,"linked_runtime_verified":False,
             "source_correspondence_verified":False,"source_complete":False,"notice_policy_approved":False,"relink_verified":False,"release_authorized":False}
    output["adapter-receipt.json"]=(json.dumps(receipt,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
    return output,receipt
