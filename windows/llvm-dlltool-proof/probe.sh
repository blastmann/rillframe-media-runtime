#!/usr/bin/env bash
# Standalone proof, no downloads, installs, public runtime or release output.
set -euo pipefail
ulimit -f 131072 # bounded individual generated file (128 MiB on bash/Linux)
root=$(cd "$(dirname "$0")/../.." && pwd)
src="$root/windows/llvm-dlltool-proof"
out="$root/dlltool-probe-evidence"
mkdir "$out"
trap 'rc=$?; printf "FAIL: fixture did not complete (exit=%s)\n" "$rc" >> "$out/status.txt"; exit "$rc"' ERR
block() { echo "BLOCKED: $*" | tee -a "$out/status.txt" >&2; exit 1; }
[[ ${FFBUILD_TOOLCHAIN:-} == x86_64-w64-mingw32 && ${VARIANT:-} == lgpl* ]] || block 'wrong pinned image environment'
export SOURCE_DATE_EPOCH=1796309951 TZ=UTC LC_ALL=C WINEDEBUG=-all
for tool in llvm-dlltool rustup wine python3 timeout sha256sum cmp; do
    command -v "$tool" >/dev/null || block "required existing tool not present: $tool"
done
llvm=$(command -v llvm-dlltool)
# Preserve argv0: llvm-dlltool may be a multicall symlink to llvm-ar.
[[ "$llvm" == /* && -x "$llvm" ]] || block 'llvm-dlltool invocation path not absolute/executable'
gnu=$(command -v "${FFBUILD_CROSS_PREFIX}dlltool") || block 'GNU dlltool missing'
cc=$(command -v "$CC") || block 'cross GCC missing'
objdump=$(command -v "${FFBUILD_CROSS_PREFIX}objdump") || block 'cross objdump missing'
ar=$(command -v "$AR") || block 'cross ar missing'
rustc=$(rustup which rustc) || block 'pinned Rust toolchain not available'
[[ "$rustc" == /opt/rustup/toolchains/* && -x "$rustc" ]] || block 'selected rustc outside existing pinned toolchain'
# Exact tool name, resolved bytes and owning package/version when available.
resolved=$(readlink -f "$llvm")
{
    for path in "$llvm" "$gnu" "$cc" "$objdump" "$ar" "$rustc" "$(command -v wine)"; do
        echo "invocation=$path resolved=$(readlink -f "$path")"
        sha256sum "$(readlink -f "$path")"
    done
    "$gnu" --version
    "$cc" --version
    "$objdump" --version
    "$ar" --version
    "$rustc" -vV
    wine --version
    ld_path=$(command -v "$LD")
    selected_ld_name=$("$cc" -print-prog-name=ld)
    selected_ld=$(command -v "$selected_ld_name") || block 'GCC-selected ld unavailable'
    echo "configured_ld=$ld_path resolved=$(readlink -f "$ld_path")"
    echo "gcc_selected_ld=$selected_ld resolved=$(readlink -f "$selected_ld")"
    sha256sum "$(readlink -f "$ld_path")" "$(readlink -f "$selected_ld")"
    "$ld_path" --version
    "$selected_ld" --version
    python3 -B "$src/check.py" ld "$ld_path" "$selected_ld" > "$out/ld-equivalence.json" \
        || block 'configured and selected ld not the exact pinned byte-equivalent pair'
} > "$out/tools.txt"
if command -v dpkg-query >/dev/null; then
    owner=$(dpkg-query -S "$resolved") || block 'LLVM executable version cannot be attributed'
    package=${owner%%: *}
    dpkg-query -W -f='${Package} ${Version}\n' "$package" >> "$out/tools.txt" || block 'LLVM package version unavailable'
else
    block 'LLVM package version evidence unavailable; do not install tools'
fi
if command -v llvm-config >/dev/null; then llvm-config --version >> "$out/tools.txt"; fi
scratch_parent=$(realpath -e "${RUNNER_TEMP:-/tmp}")
work=$(mktemp -d "$scratch_parent/rf-dlltool-probe.XXXXXXXX")
cleanup() {
    [[ -d "$work" && ! -L "$work" && $(realpath -e "$work") == "$work" && $(dirname "$work") == "$scratch_parent" && $(basename "$work") == rf-dlltool-probe.* ]] || return 0
    rm -rf -- "$work"
}
trap cleanup EXIT
mkdir -p "$work/tmp"
export TMPDIR="$work/tmp"
wrapper="$work/argv-capture.py"
cp "$src/argv-capture.py" "$wrapper"
chmod 700 "$wrapper"
sha256sum "$wrapper" >> "$out/tools.txt"
# The runner is ephemeral; do not copy generated libraries/exes into evidence.
export WINEPREFIX="$work/wine-prefix"
mkdir -p "$work/gnu" "$work/llvm" "$work/direct-a" "$work/direct-b" "$work/direct-disjoint"
"$cc" -shared -o "$work/fixture.dll" "$src/fixture.c"
# Exact rustc x64 dlltool argument forms. Rust rejects any stderr.
make_import() {
    local tool=$1 def=$2 target=$3 label=$4
    (cd "$(dirname "$target")" && "$tool" -d "$def" -D fixture.dll -l "$target" \
        -m i386:x86-64 -f --64 --no-leading-underscore --temp-prefix fixture.dll) \
        > "$out/$label.stdout.txt" 2> "$out/$label.stderr.txt" || block "dlltool command failed: $label"
    [[ ! -s "$out/$label.stderr.txt" ]] || block "dlltool stderr (rustc rejects this): $label"
    [[ -s "$target" ]] || block "dlltool did not create archive: $label"
}
make_import "$llvm" "$src/alpha.def" "$work/direct-a/fixture_alpha.a" llvm-alpha-a
make_import "$llvm" "$src/alpha.def" "$work/direct-b/fixture_alpha.a" llvm-alpha-b
sha256sum "$work/direct-a/fixture_alpha.a" "$work/direct-b/fixture_alpha.a" > "$out/absolute-path-comparison.txt"
cmp -s "$work/direct-a/fixture_alpha.a" "$work/direct-b/fixture_alpha.a" || block 'LLVM same DEF bytes differ by absolute output path'
make_import "$llvm" "$src/beta.def" "$work/direct-disjoint/fixture_beta.a" llvm-beta
"$cc" -o "$work/direct.exe" "$src/direct.c" "$work/direct-a/fixture_alpha.a" "$work/direct-disjoint/fixture_beta.a"
"$objdump" -p "$work/direct.exe" > "$out/direct-pe.txt"
python3 -B "$src/check.py" imports "$out/direct-pe.txt"
(cd "$work" && timeout 120s wine ./direct.exe) > "$out/direct-wine.txt" 2>&1 || block 'LLVM direct same-DLL disjoint import execution failed'
tr -d '\r' < "$out/direct-wine.txt" | grep -Fxq RILLFRAME_DLLTOOL_DIRECT_PASS || block 'direct fixture returned without positive marker'
# Two distinct Rust rlibs with the exact windows-link 0.1.1 x64 raw-dylib
# declaration forms, combined into a staticlib (like subrandr). No Cargo fetch.
for mode in gnu llvm; do
    if [[ "$mode" == gnu ]]; then dlltool="$gnu"; else dlltool="$llvm"; fi
    target="$work/$mode"
    export RILLFRAME_PROBE_WORK="$work" RILLFRAME_PROBE_EVIDENCE="$out" RILLFRAME_PROBE_MODE="$mode" RILLFRAME_PROBE_REAL_DLLTOOL="$dlltool"
    tool_digest=$(sha256sum "$(readlink -f "$dlltool")")
    export RILLFRAME_PROBE_REAL_DLLTOOL_SHA="${tool_digest%% *}"
    export RILLFRAME_PROBE_ARGV_LOG="$out/$mode-rustc-dlltool-argv.jsonl"
    : > "$RILLFRAME_PROBE_ARGV_LOG"
    for name in alpha beta; do
        "$rustc" --edition=2021 --target x86_64-pc-windows-gnu --crate-name "probe_$name" --crate-type rlib \
            -C panic=abort -C opt-level=2 -C "dlltool=$wrapper" "$src/$name.rs" -o "$target/libprobe_$name.rlib"
    done
    "$rustc" --edition=2021 --target x86_64-pc-windows-gnu --crate-name probe_aggregate --crate-type staticlib \
        -C panic=abort -C opt-level=2 -C "dlltool=$wrapper" --extern "probe_alpha=$target/libprobe_alpha.rlib" \
        --extern "probe_beta=$target/libprobe_beta.rlib" --print native-static-libs \
        "$src/aggregate.rs" -o "$target/libprobe.a" > "$out/$mode-rustc.stdout.txt" 2> "$out/$mode-rustc.stderr.txt" || block "Rust staticlib failed: $mode"
    [[ -s "$target/libprobe.a" ]] || block "Rust staticlib missing: $mode"
    python3 -B "$src/check.py" argv "$RILLFRAME_PROBE_ARGV_LOG" "$mode" "$dlltool" "$RILLFRAME_PROBE_REAL_DLLTOOL_SHA" "$work"
    native_line=$(sed -n 's/^note: native-static-libs: //p' "$out/$mode-rustc.stderr.txt")
    [[ "$native_line" != *$'\n'* ]] || block "ambiguous native-static-libs: $mode"
    read -r -a native <<< "$native_line"
    for token in "${native[@]}"; do
        [[ "$token" =~ ^-l[A-Za-z0-9_.+-]+$ ]] || block "unsupported native-static-libs flag: $mode"
    done
    "$cc" -o "$work/raw-$mode.exe" "$src/raw.c" "$target/libprobe.a" "${native[@]}" -Wl,-Map="$target/raw-link.map"
    "$objdump" -p "$work/raw-$mode.exe" > "$out/$mode-raw-pe.txt"
    python3 -B "$src/check.py" imports "$out/$mode-raw-pe.txt"
    python3 -B "$src/check.py" archive "$target/raw-link.map" "$target/libprobe.a" "$ar" "$out/$mode-archive.json"
    (cd "$work" && timeout 120s wine "./raw-$mode.exe") > "$out/$mode-raw-wine.txt" 2>&1 || block "Rust raw-dylib runtime failed: $mode"
    tr -d '\r' < "$out/$mode-raw-wine.txt" | grep -Fxq RILLFRAME_DLLTOOL_RAW_DYLIB_PASS || block "Rust runtime returned without positive marker: $mode"
done
# Metadata only; enforce per-file and total cap before positive result.
python3 -B "$src/check.py" bounds "$out"
printf '%s\n' 'PASS: tiny direct and Rust raw-dylib fixtures only; no full media compatibility, release or toolchain switch approval' > "$out/status.txt"
