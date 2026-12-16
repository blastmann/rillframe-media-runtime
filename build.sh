#!/usr/bin/env bash
set -euo pipefail
[[ ${VARIANT:-} == lgpl* && ${FFBUILD_TOOLCHAIN:-} == x86_64-w64-mingw32 ]]
root=$PWD
mkdir work out
mkdir out/{runtime,sources,licenses,build}
cp build.sh .github/workflows/windows.yml out/build/
echo "${GITHUB_SHA:-$(git rev-parse HEAD)}" > out/build/recipe.txt
cd work
fetch_source() {
    local dir=$1 url=$2 revision=$3
    git init -q "$dir"
    git -C "$dir" remote add origin "$url"
    git -C "$dir" fetch --depth=1 origin "$revision"
    git -C "$dir" checkout --quiet --detach FETCH_HEAD
    [[ $(git -C "$dir" rev-parse HEAD) == "$revision" ]]
    git -C "$dir" archive --prefix="$dir/" --format=tar.gz -o "$root/out/sources/$dir.tar.gz" HEAD
    mkdir "$root/out/licenses/$dir"
    find "$dir" -maxdepth 1 -type f \( -iname 'license*' -o -iname 'copying*' -o -iname 'copyright*' \) -exec cp {} "$root/out/licenses/$dir/" \;
}
fetch_source mpv https://github.com/mpv-player/mpv.git 97f1d50712d2f1256a6a99a5031a91ba9804e65b
cd mpv
# Explicit evaluation input only. The stable recipe remains unchanged.
if [[ ${RILLFRAME_WINDOWS_FRAME_RECEIPT_EVAL:-0} == 1 ]]; then
    git apply --check "$root/windows/mpv-render-receipt-v1.patch"
    git apply "$root/windows/mpv-render-receipt-v1.patch"
    git apply --check "$root/windows/mpv-render-receipt-diagnostic.patch"
    git apply "$root/windows/mpv-render-receipt-diagnostic.patch"
    git apply --check "$root/windows/mpv-render-receipt-homogeneous-queue.patch"
    git apply "$root/windows/mpv-render-receipt-homogeneous-queue.patch"
    install -m 644 "$root/windows/render-receipt-v1.h" video/out/rillframe_render_receipt.h
    install -m 644 "$root/windows/mpv-render-receipt-v1.patch" "$root/out/build/"
    install -m 644 "$root/windows/render-receipt-v1.h" "$root/out/build/"
    install -m 644 "$root/windows/mpv-render-receipt-diagnostic.patch" "$root/windows/mpv-render-receipt-homogeneous-queue.patch" "$root/out/build/"
fi
fetch_source ffmpeg https://github.com/FFmpeg/FFmpeg.git 6821e70fc6c4ed591f2772de32eb5f3796fe7dd7
fetch_source LuaJIT https://github.com/LuaJIT/LuaJIT.git b82d612fe6d4d9901e63cb9fb9d7ddd201b03180
fetch_source libsixel https://github.com/saitoha/libsixel.git c6df738c808e73d60ef641f9561c8158e3ec9543
fetch_source libarchive https://github.com/libarchive/libarchive.git d8f47bcb67378c00ec2000e5f2fd092dcd52351d
fetch_source uchardet https://gitlab.freedesktop.org/uchardet/uchardet.git ae6302a016088ad07177f86d417b20010053632b
fetch_source subrandr https://github.com/afishhh/subrandr.git d73d44a65e318580e60f153fa84be5a90dde72df
# The pinned upstream script clones these projects from moving branches.
# Replace only the clone steps, retaining the upstream configure and build logic.
sed -i '/^\$gitclone /d' ci/build-mingw64-full.sh
sed -i '/git clone .*subrandr.git/d' ci/build-common.sh
sed -i '/^tar -xzf "cppwinrt/i echo "da75b7047f4615a3db582ed8c75ee327f228b05bb47750621593594d2d0459e1  cppwinrt-$cppwinrt_ver.tar.gz" | sha256sum -c -' ci/build-mingw64-full.sh
if [[ ${RILLFRAME_WINDOWS_FRAME_RECEIPT_EVAL:-0} == 1 ]]; then
    # Build the same pinned LGPL FFmpeg CLI only to generate synthetic fixtures.
    grep -q 'doc,programs' ci/build-mingw64-full.sh
    sed -i 's/--disable-{doc,programs}/--disable-doc/' ci/build-mingw64-full.sh
fi
./ci/build-mingw64-full.sh
[[ $(git -C windows-rs rev-parse HEAD) == 65c0c07b5b88ac031cf56acddd9f892efee1634a ]]
grep -q '^#define CONFIG_GPL 0$' ffmpeg/config.h
grep -q '^#define CONFIG_NONFREE 0$' ffmpeg/config.h
cp artifact-libmpv/{libmpv-2.dll,LICENSE.LGPL,build-details.md} "$root/out/runtime/"
cp ffmpeg/config.h build/meson-info/intro-dependencies.json "$root/out/build/"
git diff -- ci > "$root/out/build/mpv-build.patch"
cp cppwinrt-*.tar.gz subprojects/packagecache/mujs* "$root/out/sources/"
(cd artifact && wine ./mpv.com -v --no-config)
meson test -C build --print-errorlogs
if [[ ${RILLFRAME_WINDOWS_FRAME_RECEIPT_EVAL:-0} == 1 ]]; then
    mkdir -p "$root/out/evaluation-inputs/include/mpv" "$root/out/evaluation-inputs/fixtures"
    cp include/mpv/{client.h,render.h,render_d3d11.h} "$root/out/evaluation-inputs/include/mpv/"
    cd "$root/out/evaluation-inputs/fixtures"
    ffmpeg="$root/work/mpv/ffmpeg/ffmpeg.exe"
    ffprobe="$root/work/mpv/ffmpeg/ffprobe.exe"
    for trc in bt709 smpte2084; do
        primaries=bt709; matrix=bt709
        if [[ $trc == smpte2084 ]]; then primaries=bt2020; matrix=bt2020nc; fi
        wine "$ffmpeg" -hide_banner -loglevel error -f lavfi -i 'testsrc2=size=320x180:rate=24:duration=3' \
            -an -c:v mpeg2video -pix_fmt yuv420p -color_primaries "$primaries" -color_trc "$trc" \
            -colorspace "$matrix" -f mpegts "$trc.ts"
        wine "$ffprobe" -v error -select_streams v:0 \
            -show_entries stream=color_space,color_transfer,color_primaries -of csv=p=0 "$trc.ts" \
            | tr -d '\r' | grep -F "$matrix,$trc,$primaries"
    done
fi
cd "$root/out"
find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
sha256sum -c SHA256SUMS
