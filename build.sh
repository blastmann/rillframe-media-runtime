#!/usr/bin/env bash
set -euo pipefail
[[ ${VARIANT:-} == lgpl* && ${FFBUILD_TOOLCHAIN:-} == x86_64-w64-mingw32 ]]
root=$PWD
mkdir work out
mkdir out/{runtime,sources,licenses,build}
cp build.sh docs/experiments/workflows/windows.yml windows/link_evidence.py windows/archive_evidence.py windows/candidate_manifest.py out/build/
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
# Reproducible source date, not the time of the current CI invocation.
# Keep MPV build-date enabled; GCC and GNU Binutils honour SOURCE_DATE_EPOCH.
SOURCE_DATE_EPOCH=$(git show -s --format=%ct HEAD)
[[ "$SOURCE_DATE_EPOCH" == 1796309951 ]]
export SOURCE_DATE_EPOCH TZ=UTC LC_ALL=C
fetch_source ffmpeg https://github.com/FFmpeg/FFmpeg.git 6821e70fc6c4ed591f2772de32eb5f3796fe7dd7
# FFmpeg upstream fix 8538c652: Vulkan-Headers 1.4.370 removed the macro.
# Keep the exact FFmpeg revision and original source archive, and retain the patch.
git -C ffmpeg apply --check "$root/windows/ffmpeg-vulkan-portability-subset.patch"
git -C ffmpeg apply "$root/windows/ffmpeg-vulkan-portability-subset.patch"
cp "$root/windows/ffmpeg-vulkan-portability-subset.patch" "$root/out/build/"
fetch_source LuaJIT https://github.com/LuaJIT/LuaJIT.git b82d612fe6d4d9901e63cb9fb9d7ddd201b03180
fetch_source libsixel https://github.com/saitoha/libsixel.git c6df738c808e73d60ef641f9561c8158e3ec9543
fetch_source libarchive https://github.com/libarchive/libarchive.git d8f47bcb67378c00ec2000e5f2fd092dcd52351d
fetch_source uchardet https://gitlab.freedesktop.org/uchardet/uchardet.git ae6302a016088ad07177f86d417b20010053632b
fetch_source subrandr https://github.com/afishhh/subrandr.git d73d44a65e318580e60f153fa84be5a90dde72df
SUBRANDR_LOCK_SHA=$(sha256sum subrandr/Cargo.lock)
SUBRANDR_LOCK_SHA=${SUBRANDR_LOCK_SHA%% *}
export SUBRANDR_LOCK_SHA
# The pinned upstream script clones these projects from moving branches.
# Replace only the clone steps, retaining the upstream configure and build logic.
sed -i '/^\$gitclone /d' ci/build-mingw64-full.sh
sed -i '/git clone .*subrandr.git/d' ci/build-common.sh
sed -i '/^tar -xzf "cppwinrt/i echo "da75b7047f4615a3db582ed8c75ee327f228b05bb47750621593594d2d0459e1  cppwinrt-$cppwinrt_ver.tar.gz" | sha256sum -c -' ci/build-mingw64-full.sh
# Resolve the exact packaging strip tool once and bind it to reproduction.
RILLFRAME_PROOF_STRIP=$(readlink -f "$(command -v "${FFBUILD_CROSS_PREFIX}strip")")
[[ -x "$RILLFRAME_PROOF_STRIP" ]]
RILLFRAME_PROOF_STRIP_SHA=$(sha256sum "$RILLFRAME_PROOF_STRIP")
RILLFRAME_PROOF_STRIP_SHA=${RILLFRAME_PROOF_STRIP_SHA%% *}
export RILLFRAME_PROOF_STRIP RILLFRAME_PROOF_STRIP_SHA
python3 -B "$root/windows/link_evidence.py" prepare .
LC_ALL=C ./ci/build-mingw64-full.sh 2>&1 | tee "$root/work/producer-verbose.log"
echo "$SUBRANDR_LOCK_SHA  subrandr/Cargo.lock" | sha256sum --strict -c -
echo "$RILLFRAME_PROOF_STRIP_SHA  $RILLFRAME_PROOF_STRIP" | sha256sum --strict -c -
[[ $(git -C windows-rs rev-parse HEAD) == 65c0c07b5b88ac031cf56acddd9f892efee1634a ]]
grep -q '^#define CONFIG_GPL 0$' ffmpeg/config.h
grep -q '^#define CONFIG_NONFREE 0$' ffmpeg/config.h
grep -q '^#define CONFIG_VULKAN 1$' ffmpeg/config.h
cp artifact-libmpv/{libmpv-2.dll,LICENSE.LGPL,build-details.md} "$root/out/runtime/"
cp ffmpeg/config.h build/meson-info/intro-dependencies.json "$root/out/build/"
git diff -- ci meson.build > "$root/out/build/mpv-build.patch"
cp cppwinrt-*.tar.gz subprojects/packagecache/mujs* "$root/out/sources/"
python3 -B "$root/windows/link_evidence.py" collect \
    --source "$PWD" --packaged "$root/out/runtime/libmpv-2.dll" \
    --log "$root/work/producer-verbose.log" --output "$root/review-evidence" \
    --recipe "$root/out/build/recipe.txt" --pointer "$root/out/build/link-evidence-identity.json" \
    --ffbuild-prefix "$FFBUILD_PREFIX" --ar "$AR" \
    --strip "$RILLFRAME_PROOF_STRIP" --objdump "${FFBUILD_CROSS_PREFIX}objdump"
# Freeze link command/map/response bytes before tests are allowed to rebuild.
# The final packaged binary and linked binary must both still match the
# captured hashes after upstream tests.
(cd artifact && wine ./mpv.com -v --no-config)
meson test -C build --print-errorlogs
python3 -B "$root/windows/link_evidence.py" verify-pointer \
    --linked "$PWD/build/libmpv-2.dll" --packaged "$root/out/runtime/libmpv-2.dll" \
    --evidence "$root/review-evidence" --pointer "$root/out/build/link-evidence-identity.json"
if [[ -n "${RILLFRAME_CANDIDATE_VERSION:-}" ]]; then
    cp "$root/windows/link_material_preservation.py" "$root/out/build/"
    python3 -B "$root/windows/link_material_preservation.py" "$root/out" "$root/review-evidence" "$PWD/build" "$FFBUILD_PREFIX"
    python3 -B "$root/windows/candidate_manifest.py" "$root/out" "$root/review-evidence"
fi
cd "$root/out"
find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
sha256sum -c SHA256SUMS
