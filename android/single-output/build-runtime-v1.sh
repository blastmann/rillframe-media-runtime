#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tools="${1:?verified Android toolchain root}"
media="${2:?locked independent media runtime archive}"
headers="${3:?pinned mpv include directory}"
out="${4:?new private output directory}"
abi="${5:-x86_64}"
case "$abi" in
  x86_64) target=x86_64 ;;
  arm64-v8a) target=aarch64 ;;
  *) echo "unsupported eval ABI: $abi" >&2; exit 2 ;;
esac
test ! -e "$out"
mkdir -p "$out"/{media,include}
cp "$here/runtime-v1.h" "$out/include/"
[[ "${6:-}" == "--external-structure" ]]
avheaders="${7:?configured exact FFmpeg d32b387f source root}"
qualification_args=(-DRILLFRAME_QUALIFIED_EVAL -DRILLFRAME_EXTERNAL_STRUCTURE -I "$avheaders"
  "$here/../ffmpeg-sdr-admission/admission-v1.cpp")
qualification_libs=(-lavformat -lavcodec -Wl,--exclude-libs,ALL)
version_map="$here/qualified-callback-v1.map"
cp "$here"/{qualified-v1,qualified-callback-v1}.h "$out/include/"
python3 - "$media" "$out" "$abi" <<'PY'
import hashlib,sys,zipfile
from pathlib import Path
archive,output,abi=Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3]
with archive.open("rb") as source:
    assert hashlib.file_digest(source,"sha256").hexdigest()=="5358779925749dcbb27ab70fcae1cb4a81965f708fb56beb5293a990fe2f29c2"
with zipfile.ZipFile(archive) as source:
    for name in source.namelist():
        if name.startswith(f"lib/{abi}/") and name.endswith(".so"):
            (output/"media"/Path(name).name).write_bytes(source.read(name))
PY
clang="$tools/sdk/ndk/30.0.16248370/toolchains/llvm/prebuilt/linux-x86_64/bin/$target-linux-android30-clang++"
"$clang" -std=c++17 -Wall -Wextra -Werror -Wunguarded-availability -O2 -fPIC -shared \
  -I "$headers" -Wl,--no-undefined,-z,max-page-size=16384,-soname,librillframe_single_output_v1.so -Wl,--version-script="$version_map" -static-libstdc++ \
  "$here/runtime-v1.cpp" "${qualification_args[@]}" -o "$out/librillframe_single_output_v1.so" -L "$out/media" \
  -lmpv -lavutil -landroid -llog -lEGL -lGLESv2 "${qualification_libs[@]}"
sha256sum "$out/librillframe_single_output_v1.so"
