#!/usr/bin/env bash
# exact source group + runner script mounted read-only by independent host verifier
set -euo pipefail
umask 022
[[ $# == 1 && "$1" =~ ^[0-9a-f]{64}$ ]]
[[ "${VARIANT:-}" == lgpl* && "${FFBUILD_TOOLCHAIN:-}" == x86_64-w64-mingw32 ]]
[[ "${FFBUILD_PREFIX:-}" == /opt/ffbuild && "${FFBUILD_CROSS_PREFIX:-}" == x86_64-w64-mingw32- ]]
[[ $(ls -1 /sys/class/net) == lo && $(id -u) -gt 0 ]]
export LC_ALL=C TZ=UTC HOME=/tmp
export PKG_CONFIG_LIBDIR=/opt/ffbuild/lib/pkgconfig PKG_CONFIG_PATH=
python3 -B /runner/fresh_ffbuild_zlib_prefix_guest.py pre "$1"
export CC="${FFBUILD_CROSS_PREFIX}gcc" AR="${FFBUILD_CROSS_PREFIX}ar" RANLIB="${FFBUILD_CROSS_PREFIX}ranlib"
[[ $("$CC" -dumpmachine) == x86_64-w64-mingw32 ]]
ulimit -f 32768
python3 -B /stage/tools/staged_source_manifest.py verify /stage --manifest /evidence/staged.json --sha256 "$1" > /out/stage-verification.json
{
    printf 'network_interfaces=lo\nvariant=%s\nffbuild_toolchain=%s\nffbuild_prefix=%s\n' "$VARIANT" "$FFBUILD_TOOLCHAIN" "$FFBUILD_PREFIX"
    printf 'CC=%q\nAR=%q\nRANLIB=%q\nCFLAGS=%q\nCPPFLAGS=%q\nLDFLAGS=%q\n' "$CC" "$AR" "$RANLIB" "${CFLAGS:-}" "${CPPFLAGS:-}" "${LDFLAGS:-}"
    for tool in "$CC" "$AR" "$RANLIB" "${FFBUILD_CROSS_PREFIX}objdump" make bash python3 nproc sh tar sha256sum; do
        p=$(readlink -f "$(command -v "$tool")")
        [[ -f "$p" && -x "$p" && "$p" == /* ]]
        sha256sum "$p"
    done
    "$CC" --version; "$AR" --version; "$RANLIB" --version
} > /out/toolchain.txt
cp -a /stage/sources/zlib /work/zlib
cd /work/zlib
export FFBUILD_DESTDIR=/work/install
echo '6c5b86437a89edb3ee7399a441cc7c036d0a2108b9c94ed8cdf571a3d4ef3556  /stage/recipes/20-zlib.sh' | sha256sum -c - >&2
source /stage/recipes/20-zlib.sh
echo "RF_ZLIB_PREFIX_PHASE recipe" >&2
(set -x; ffbuild_dockerbuild) > /out/build.log 2>&1
echo "RF_ZLIB_PREFIX_PHASE recipe_ok" >&2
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
python3 -B /runner/fresh_ffbuild_zlib_prefix_guest.py post "$1"
# Fixed, size-bounded regular USTAR stream, not arbitrary docker cp.
python3 -B - <<'PY'
import stat
from pathlib import Path
p=Path("/out")
limits={"libz.a":16*1024**2,"build.log":8*1024**2,"toolchain.txt":64*1024,
        "archive-members.txt":128*1024,"archive-architecture.txt":1024*1024,"stage-verification.json":64*1024,"development-prefix.tar":18*1024**2,"prefix-mask.json":64*1024}
assert {x.name for x in p.iterdir()}==set(limits)
total=0
for name,maximum in limits.items():
    info=(p/name).lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and 0<info.st_size<=maximum
    total+=info.st_size
assert total<=32*1024**2
PY
tar --format=ustar -C /out -cf - libz.a build.log toolchain.txt archive-members.txt archive-architecture.txt stage-verification.json development-prefix.tar prefix-mask.json
