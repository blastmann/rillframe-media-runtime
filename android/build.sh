#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
trusted_mode=${RILLFRAME_ANDROID_TRUSTED_EVIDENCE-off}
if [[ "$trusted_mode" != off || ${1-} == --trusted-sources-only ]]; then
    [[ "$trusted_mode" == gpl-trusted-public-observation-v1 && $# == 1 && $1 == --trusted-sources-only &&
       ${RILLFRAME_ANDROID_PROFILE-} == gpl && ${RILLFRAME_ANDROID_LINK_EVIDENCE-} == off &&
       ${RILLFRAME_ANDROID_EVIDENCE_PUBLISH-} == false && -n ${RILLFRAME_CANDIDATE_VERSION-} ]] ||
        { echo "TRUSTED_SOURCE_REQUEST_REFUSED" >&2; exit 125; }
fi
link_evidence=${RILLFRAME_ANDROID_LINK_EVIDENCE:-off}
if [[ "$link_evidence" != off ]]; then
    python3 -B release-tools/android_link_fresh_source.py request
fi
mkdir work out
if [[ "$link_evidence" != off ]]; then chmod 700 work; fi
mkdir out/{sources,licenses,build}
cp android/{build.sh,package.py,sources.lock,end-file-reason.patch,test_track_snapshot_wire.cpp,test_track_snapshot_wire.py} .github/workflows/android.yml out/build/
cp LICENSE out/build/
git rev-parse HEAD > out/build/recipe.txt
candidate=${RILLFRAME_CANDIDATE_VERSION:-}
profile=${RILLFRAME_ANDROID_PROFILE-gpl}
[[ "$profile" == gpl || ( "$profile" == lgpl && -n "$candidate" ) ]]
if [[ "$profile" == lgpl ]]; then
    python3 -B android/licence_profile.py validate-request
fi
if [[ -n "$candidate" ]]; then
    cp android/{source_cache.py,candidate_manifest.py,source_evidence.py,licence_profile.py} docs/experiments/workflows/build-runtime-candidate.yml out/build/
    python3 -B android/source_cache.py validate
fi
src=$root/work/mpv-android
build=$src/buildscripts
while read -r name pin url; do
    dir=$build/deps/$name
    case $name in
        mpv-android|gas-preprocessor) dir=$root/work/$name ;;
    esac
    mkdir -p "$dir"
    if [[ $url == *.git ]]; then
        git init -q "$dir"
        git -C "$dir" fetch --quiet --depth=1 "$url" "$pin" </dev/null
        git -C "$dir" checkout -q --detach FETCH_HEAD
        [[ $(git -C "$dir" rev-parse HEAD) == "$pin" ]]
        if [[ $name == mpv-android && -z "$candidate" ]]; then
            git -C "$dir" apply --whitespace=error "$root/android/end-file-reason.patch"
        fi
        if [[ $name == freetype2 || $name == libplacebo ]]; then
            git -C "$dir" remote add origin "$url"
            git -C "$dir" submodule update --init --recursive </dev/null
            git -C "$dir" submodule status --recursive > "out/build/$name-submodules.txt"
        fi
        tar --exclude=.git -czf "out/sources/$name.tar.gz" -C "$dir" .
    else
        archive="out/sources/${url##*/}"
        if [[ -n "$candidate" ]]; then
            python3 -B android/source_cache.py materialize "$pin" "$archive" "$url"
        else
            curl -fsSL --retry 3 "$url" -o "$archive"
        fi
        echo "$pin  $archive" | sha256sum -c -
        if [[ -n "$candidate" ]]; then
            python3 -B android/source_evidence.py preflight "$name"
        fi
        tar -xf "$archive" --strip-components=1 -C "$dir"
    fi
    if [[ -n "$candidate" ]]; then
        python3 -B android/source_evidence.py record "$name"
        if [[ $name == mpv-android ]]; then
            git -C "$dir" apply --check --whitespace=error "$root/android/end-file-reason.patch"
            git -C "$dir" apply --whitespace=error "$root/android/end-file-reason.patch"
            python3 -B android/source_evidence.py patch
        fi
    else
        mkdir "out/licenses/$name"
        find "$dir" -maxdepth 1 -type f \( -iname 'copying*' -o -iname 'license*' -o -iname 'copyright*' \) \
            -exec cp -t "out/licenses/$name" {} +
    fi
done < android/sources.lock
python3 -B android/test_track_snapshot_wire.py --event "$src/app/src/main/jni/event.cpp" --include "$build/deps/mpv/include"
if [[ -n "$candidate" ]]; then
    python3 -B android/source_evidence.py finalize
    if [[ "$trusted_mode" != off ]]; then
        python3 -B android/source_cache.py validate-complete
        exit 0
    fi
    if [[ "$profile" == lgpl ]]; then
        python3 -B android/licence_profile.py apply
    fi
fi

# Explicit separate source-bound evidence route. Never fall through to the
# installed NDK build if private outer admission/continuation is not ready.
if [[ "$link_evidence" != off ]]; then
    evidence_private=$(mktemp -d "${RUNNER_TEMP:?}/rillframe-gpl-private-evidence-XXXXXXXX")
    chmod 700 "$evidence_private"
    python3 -B release-tools/android_link_fresh_source.py bind "$root" "$evidence_private"
    # The separately reviewed namespace/cgroup/NDK continuation is not yet
    # provisioned by this workflow. No ordinary build or artifact upload here.
    echo "ANDROID_PRIVATE_GPL_OUTER_ADMISSION_NOT_PROVISIONED" >&2
    exit 125
fi

cd "$build"
source include/depinfo.sh
ndk=${ANDROID_HOME:?}/ndk/$v_ndk_n
grep -F "$v_ndk_n" "$ndk/source.properties"
build_ndk=$ndk
ordinary_link=${RILLFRAME_ANDROID_ORDINARY_SELECTED_LINK-off}
if [[ "$ordinary_link" != off ]]; then
    [[ "$ordinary_link" == ordinary-selected-link-v1 && "$profile" == gpl && -n "$candidate" && "$link_evidence" == off && "$trusted_mode" == off ]]
    ordinary_private=$(mktemp -d "${RUNNER_TEMP:?}/rf-android-ordinary-link-XXXXXXXX")
    trap 'rc=$?; trap - EXIT; python3 -IB "$root/release-tools/android_ordinary_selected_link.py" cleanup "$root" "$ordinary_private" || rc=125; exit "$rc"' EXIT
    ordinary_pin=$(python3 -IB "$root/release-tools/android_ordinary_selected_link.py" prepare "$root" "$ndk" "$ordinary_private")
    [[ "$ordinary_pin" =~ ^[0-9a-f]{64}$ ]]
    build_ndk="$ordinary_private/ndk"
fi
mkdir -p sdk/bin
ln -s "$build_ndk" "sdk/android-ndk-$v_ndk"
install -m755 "$root/work/gas-preprocessor/gas-preprocessor.pl" sdk/bin/
cp "$ndk/source.properties" "$root/out/build/ndk.properties"
meson --version > "$root/out/build/meson.txt"
for arch in arm64 armv7l x86_64; do
    ./buildall.sh --arch "$arch" mpv
    cp "deps/ffmpeg/_build_$arch/config.h" "$root/out/build/ffmpeg-$arch.h"
    cp "deps/mpv/_build_$arch/config.h" "$root/out/build/mpv-$arch.h"
    if [[ "$profile" == lgpl ]]; then
        cp "deps/ffmpeg/_build_$arch/config_components.h" "$root/out/build/ffmpeg-components-$arch.h"
        (cd "$root"; python3 -B android/licence_profile.py verify-config "$arch")
    fi
    if [[ -n "$candidate" ]]; then
        (cd "$root"; python3 -B android/source_evidence.py generated "$arch")
    fi
done
PREFIX64="$build/prefix/arm64" PREFIX32="$build/prefix/armv7l" PREFIX_X64="$build/prefix/x86_64" \
    "$build_ndk/ndk-build" -C "$src/app/src/main" -j"$(nproc)"
cd "$root"
export PATH="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
if [[ -n "$candidate" ]]; then
    python3 -B android/source_evidence.py verify-generated-jni
fi
python3 android/package.py "$src/app/src/main/libs" out
if [[ -n "$candidate" ]]; then
    python3 -B android/source_cache.py validate-complete
    python3 -B android/source_evidence.py native-link
    python3 -B android/source_evidence.py validate-output
    if [[ "$profile" == lgpl ]]; then
        python3 -B android/licence_profile.py verify-final
    fi
    python3 -B android/candidate_manifest.py out "$ndk"
    if [[ "$profile" == gpl ]]; then
        cp release-tools/android_ordinary_materials.py out/build/
        python3 -B release-tools/android_ordinary_materials.py "$root" "$ndk"
        if [[ "$ordinary_link" == ordinary-selected-link-v1 ]]; then
            python3 -IB release-tools/android_ordinary_selected_link.py finish "$root" "$ndk" "$ordinary_private" "$ordinary_pin"
            cp release-tools/android_ordinary_selected_link.py out/build/
        fi
    fi
fi
cd out
find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS
sha256sum -c SHA256SUMS
