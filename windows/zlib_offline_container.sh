#!/usr/bin/env bash
# Runs only inside the exact pinned image, with no network and read-only stage.
set -euo pipefail
umask 022
export LC_ALL=C TZ=UTC HOME=/tmp
[[ "${VARIANT:-}" == lgpl* && "${FFBUILD_TOOLCHAIN:-}" == x86_64-w64-mingw32 ]]
[[ "${FFBUILD_PREFIX:-}" == /opt/ffbuild && "${FFBUILD_CROSS_PREFIX:-}" == x86_64-w64-mingw32- ]]
# Deliberately explicit selected compiler environment; do not infer historical
# cached-build environment or post-install strip equivalence.
export CC="${FFBUILD_CROSS_PREFIX}gcc" AR="${FFBUILD_CROSS_PREFIX}ar" RANLIB="${FFBUILD_CROSS_PREFIX}ranlib"
[[ $(ls -1 /sys/class/net) == lo ]]
[[ $("$CC" -dumpmachine) == x86_64-w64-mingw32 ]]
tool_receipt() {
    printf 'network_interfaces=lo\nvariant=%s\nffbuild_toolchain=%s\nffbuild_prefix=%s\n' "$VARIANT" "$FFBUILD_TOOLCHAIN" "$FFBUILD_PREFIX"
    printf 'CC=%q\nAR=%q\nRANLIB=%q\nCFLAGS=%q\nCPPFLAGS=%q\nLDFLAGS=%q\n' "$CC" "$AR" "$RANLIB" "${CFLAGS:-}" "${CPPFLAGS:-}" "${LDFLAGS:-}"
    local tool p
    for tool in "$CC" "$AR" "$RANLIB" "${FFBUILD_CROSS_PREFIX}objdump" make bash python3 nproc sh tar sha256sum; do
        p=$(readlink -f "$(command -v "$tool")")
        [[ -f "$p" && -x "$p" && "$p" == /* ]]
        sha256sum "$p"
    done
}
postprocess_tool_receipt() {
    local strip_bin="${STRIP:-${FFBUILD_CROSS_PREFIX}strip}" ranlib_bin="${RANLIB:-${FFBUILD_CROSS_PREFIX}ranlib}" p tool
    printf 'postprocess_STRIP=%q\npostprocess_RANLIB=%q\npostprocess_ADDINS_STR=%q\n' "$strip_bin" "$ranlib_bin" "${ADDINS_STR:-}"
    for tool in "$strip_bin" "$ranlib_bin"; do
        p=$(readlink -f "$(command -v "$tool")")
        [[ -f "$p" && -x "$p" && "$p" == /* ]]
        sha256sum "$p"
        "$tool" --version
    done
}
case "${1:-}" in
    tools) tool_receipt ;;
    tools-postprocess) tool_receipt; postprocess_tool_receipt ;;
    build|build-postprocess)
        [[ $# == 2 && "$2" =~ ^[0-9a-f]{64}$ && -d /stage && -d /out && -d /work ]]
        ulimit -f 32768
        # The exact reviewed stage is mounted read-only, and the separately
        # passed expected digest is pinned before build. No source fetch.
        python3 -B /stage/tools/staged_source_manifest.py verify /stage --manifest /evidence/staged.json --sha256 "$2" > /out/stage-verification.json
        postprocess=false
        [[ "$1" != build-postprocess ]] || postprocess=true
        { tool_receipt; if $postprocess; then postprocess_tool_receipt; fi; } > /work/toolchain.current
        cmp /stage/tools/toolchain.txt /work/toolchain.current
        cp -a /stage/sources/zlib /work/zlib
        cd /work/zlib
        export FFBUILD_DESTDIR=/work/install
        # Original verified 454-byte upstream recipe, no rewrite of its function.
        echo '6c5b86437a89edb3ee7399a441cc7c036d0a2108b9c94ed8cdf571a3d4ef3556  /stage/recipes/20-zlib.sh' | sha256sum -c - >&2
        source /stage/recipes/20-zlib.sh
        (
            set -x
            ffbuild_dockerbuild
        ) > /out/build.log 2>&1
        archive=/work/install/opt/ffbuild/lib/libz.a
        [[ -f "$archive" && ! -L "$archive" ]]
        size=$(stat -c %s "$archive")
        [[ "$size" -gt 0 && "$size" -le 16777216 ]]
        "$AR" t "$archive" > /out/archive-members.txt
        [[ $(wc -l < /out/archive-members.txt) -gt 0 && $(wc -l < /out/archive-members.txt) -le 1024 ]]
        "${FFBUILD_CROSS_PREFIX}objdump" -f "$archive" > /out/archive-architecture.txt
        [[ $(grep -c 'file format pe-x86-64' /out/archive-architecture.txt) == $(wc -l < /out/archive-members.txt) ]]
        if grep 'file format ' /out/archive-architecture.txt | grep -v 'file format pe-x86-64'; then exit 2; fi
        cp "$archive" /out/libz.a
        results=(libz.a build.log archive-members.txt archive-architecture.txt stage-verification.json)
        if $postprocess; then
            python3 -B /stage/tools/zlib_postprocess_projection.py validate-install "$FFBUILD_DESTDIR"
            python3 -B /stage/tools/zlib_postprocess_projection.py derive /stage/recipes/run_stage.sh.txt > /out/postprocess-projection.sh
            # Preserve upstream block semantics, including unset ADDINS_STR
            # and strip-failure/no-shrink fallback. Never source full script.
            (
                set +u
                set +o pipefail
                set -x
                source /out/postprocess-projection.sh
            ) > /out/postprocess.log 2>&1
            python3 -B /stage/tools/zlib_postprocess_projection.py validate-install "$FFBUILD_DESTDIR"
            cp "$archive" /out/libz-postprocess.a
            [[ $(stat -c %s /out/libz-postprocess.a) -le $(stat -c %s /out/libz.a) ]]
            # If no replacement observed, must be exactly original bytes.
            if [[ $(stat -c %s /out/libz-postprocess.a) == $(stat -c %s /out/libz.a) ]]; then
                cmp /out/libz.a /out/libz-postprocess.a
            fi
            "$AR" t "$archive" > /out/postprocess-archive-members.txt
            cmp /out/archive-members.txt /out/postprocess-archive-members.txt
            "${FFBUILD_CROSS_PREFIX}objdump" -f "$archive" > /out/postprocess-archive-architecture.txt
            [[ $(grep -c 'file format pe-x86-64' /out/postprocess-archive-architecture.txt) == $(wc -l < /out/postprocess-archive-members.txt) ]]
            if grep 'file format ' /out/postprocess-archive-architecture.txt | grep -v 'file format pe-x86-64'; then exit 2; fi
            results+=(libz-postprocess.a postprocess.log postprocess-archive-members.txt postprocess-archive-architecture.txt postprocess-projection.sh)
        fi
        # The only result channel is a bounded, fixed-name regular USTAR
        # stream. The host independently validates every header and payload
        # before writing a file. No guest path is mounted writable on host.
        python3 -B - /out "$postprocess" <<'PY'
import stat,sys
from pathlib import Path
p=Path(sys.argv[1]); limits={"libz.a":16*1024**2,"build.log":16*1024**2,"archive-members.txt":128*1024,"archive-architecture.txt":1024*1024,"stage-verification.json":64*1024}
if sys.argv[2]=="true":
    limits.update({"libz.a":8*1024**2,"build.log":8*1024**2,"libz-postprocess.a":8*1024**2,
        "postprocess.log":1024*1024,"postprocess-archive-members.txt":128*1024,
        "postprocess-archive-architecture.txt":1024*1024,"postprocess-projection.sh":4096})
assert set(x.name for x in p.iterdir())==set(limits)
total=0
for name,maximum in limits.items():
    info=(p/name).lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and 0<info.st_size<=maximum
    total+=info.st_size
assert total<=32*1024**2
PY
        tar --format=ustar -C /out -cf - "${results[@]}"
        ;;
    *) exit 2 ;;
esac
