#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
here=android/single-output
input=$(realpath "${1:?approved dependency staging directory}")
out=$(realpath -m "${2:?new artifact directory}")
sdk=$(realpath "${ANDROID_HOME:?Android SDK required}")
test ! -e "$out"
ndk="$sdk/ndk/30.0.16248370"
grep -Ex 'Pkg.Revision[[:space:]]*=[[:space:]]*30\.0\.16248370' "$ndk/source.properties"
for spec in mpv:55de5f1627c4a1b308fb08d420a34d09798a34ec ffmpeg:d32b387f2b0a484599d4587d651891f0c63c4238; do
    repo="$input/${spec%:*}"
    [[ "$(git -C "$repo" rev-parse HEAD)" == "${spec#*:}" ]]
    git -C "$repo" diff --exit-code HEAD --
    test -z "$(git -C "$repo" ls-files --others --exclude-standard)"
done
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
ln -s "$sdk" "$stage/sdk"
mkdir -p "$stage/mpv-include/mpv" "$stage/package"/{lib,include,licenses,provenance}
for h in client.h render.h stream_cb.h; do
    git -C "$input/mpv" show "HEAD:include/mpv/$h" > "$stage/mpv-include/mpv/$h"
done
# Configure verified clean FFmpeg in scratch, never consume staged generated headers.
git -C "$input/ffmpeg" archive HEAD | tar -xf - -C "$stage" --transform='s,^,ffmpeg/,'
(
    cd "$stage/ffmpeg"
    ./configure --disable-everything --disable-autodetect --disable-programs --disable-doc \
      --disable-network --disable-x86asm --disable-avdevice --disable-avfilter \
      --disable-swresample --disable-swscale --enable-demuxer=mov --enable-decoder=h264 > "$stage/configure.log"
)
for abi in arm64-v8a x86_64; do
    bash "$here/build-runtime-v1.sh" "$stage" "$input/android-runtime.zip" "$stage/mpv-include" \
      "$stage/$abi" "$abi" --external-structure "$stage/ffmpeg"
    install -D -m644 "$stage/$abi/librillframe_single_output_v1.so" \
      "$stage/package/lib/$abi/librillframe_single_output_v1.so"
done
cp LICENSE "$stage/package/licenses/runtime.txt"
cp "$input/mpv/Copyright" "$stage/package/licenses/mpv.txt"
cp "$input/ffmpeg/COPYING.LGPLv2.1" "$stage/package/licenses/ffmpeg-lgpl-2.1.txt"
cp "$input/ffmpeg/COPYING.GPLv2" "$stage/package/licenses/ffmpeg-gpl-2.txt"
cp "$ndk/source.properties" "$stage/package/provenance/ndk.properties"
cp android/sources.lock "$here/independent-inputs.json" "$stage/package/provenance/"
git rev-parse HEAD > "$stage/package/provenance/runtime-recipe.txt"
cp "$here"/{runtime-v1,qualified-v1,qualified-callback-v1}.h "$stage/package/include/"
python3 "$here/independent-package.py" "$stage/package" \
    "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
(
    cd "$stage/package"
    find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS
    sha256sum -c SHA256SUMS
)
mv -- "$stage/package" "$out"
