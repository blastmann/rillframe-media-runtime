#!/usr/bin/env bash
# Standalone GNU descriptor-label fixture; no production build or install.
set -euo pipefail
ulimit -f 131072
ulimit -c 0 # no core dumps in the proof runner
root=$(cd "$(dirname "$0")/../.." && pwd)
src="$root/windows/llvm-dlltool-proof" # reuse unchanged tiny C/Rust fixtures
own="$root/windows/gnu-dlltool-proof"
out="$root/gnu-dlltool-probe-evidence"
mkdir "$out"
trap 'rc=$?; printf "FAIL: GNU fixture incomplete (exit=%s)\n" "$rc" >> "$out/status.txt"; exit "$rc"' ERR
block() { echo "BLOCKED: $*" | tee -a "$out/status.txt" >&2; exit 1; }
[[ ${FFBUILD_TOOLCHAIN:-} == x86_64-w64-mingw32 && ${VARIANT:-} == lgpl* ]] || block 'wrong pinned image environment'
export SOURCE_DATE_EPOCH=1796309951 TZ=UTC LC_ALL=C
# Same container-local prefix as the successful full producer Wine checks.
[[ ${WINEPREFIX:-} == /tmp/wine ]] || block 'unexpected Wine prefix (expected producer /tmp/wine)'
for tool in rustup wine python3 timeout sha256sum cmp; do command -v "$tool" >/dev/null || block "existing tool absent: $tool"; done
gnu=$(command -v "${FFBUILD_CROSS_PREFIX}dlltool")
[[ "$gnu" == /opt/ct-ng/bin/x86_64-w64-mingw32-dlltool ]] || block 'unexpected GNU dlltool path'
[[ $(sha256sum "$gnu" | cut -d' ' -f1) == 6936e4822d5c79b3d20cf6936d94eb46094e6f7047486bf614a7157cbbc0bd4a ]] || block 'GNU dlltool bytes changed'
cc=$(command -v "$CC"); objdump=$(command -v "${FFBUILD_CROSS_PREFIX}objdump"); ar=$(command -v "$AR")
rustc=$(rustup which rustc)
[[ "$rustc" == /opt/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc ]] || block 'unexpected rustc path'
[[ $(sha256sum "$rustc" | cut -d' ' -f1) == 4b5fa0c9e8728ad557ac46724cfeee63b8e5849dd3c3e93f9f21ff32967730df ]] || block 'rustc bytes changed'
{
    for path in "$gnu" "$cc" "$objdump" "$ar" "$rustc" "$(command -v wine)"; do echo "invocation=$path";sha256sum "$(readlink -f "$path")"; done
    "$gnu" --version; "$cc" --version; "$objdump" --version; "$ar" --version; "$rustc" -vV; wine --version
} > "$out/tools.txt"
ld_path=$(command -v "$LD"); selected_ld=$(command -v "$("$cc" -print-prog-name=ld)")
python3 -B "$src/check.py" ld "$ld_path" "$selected_ld" > "$out/ld-equivalence.json" || block 'configured/selected ld not exact pinned pair'
scratch_parent=$(realpath -e "${RUNNER_TEMP:-/tmp}")
work=$(mktemp -d "$scratch_parent/rf-gnu-dlltool-probe.XXXXXXXX")
cleanup() {
    [[ -d "$work" && ! -L "$work" && $(realpath -e "$work") == "$work" && $(dirname "$work") == "$scratch_parent" && $(basename "$work") == rf-gnu-dlltool-probe.* ]] || return 0
    rm -rf -- "$work"
}
trap cleanup EXIT
export TMPDIR="$work/tmp" RF_GNU_PROBE_WORK="$work"
mkdir "$TMPDIR"
wrapper="$work/fixture-gnu-adapter.py"
cp "$own/adapter.py" "$wrapper"; chmod 700 "$wrapper"; sha256sum "$wrapper" >> "$out/tools.txt"
# Establish the runtime environment independently of any raw-dylib import.
# Only Wine children lose the fixture TMPDIR. Do not suppress Wine diagnostics.
"$cc" -o "$work/control.exe" "$own/control.c"
(cd "$work" && env -u TMPDIR -u WINEDEBUG timeout 120s wine ./control.exe) > "$out/wine-control.txt" 2>&1 || block 'ordinary C Wine control failed; no GNU baseline or stable trials'
tr -d '\r' < "$out/wine-control.txt" | grep -Fxq RILLFRAME_WINE_CONTROL_PASS || block 'ordinary C Wine control marker missing; no GNU baseline or stable trials'
"$cc" -shared -o "$work/fixture.dll" "$src/fixture.c"
for trial_name in baseline stable-one stable-two; do
    trial="$work/$trial_name"
    mkdir -p "$trial/alpha" "$trial/beta" "$trial/aggregate"
    export RF_GNU_PROBE_TRIAL="$trial" RF_GNU_PROBE_LOG="$out/$trial_name-adapter.jsonl"
    : > "$RF_GNU_PROBE_LOG"
    if [[ "$trial_name" == baseline ]]; then export RF_GNU_PROBE_MODE=baseline; else export RF_GNU_PROBE_MODE=stable; fi
    for context in alpha beta; do
        export RF_GNU_PROBE_CONTEXT="$context"
        "$rustc" --edition=2021 --target x86_64-pc-windows-gnu --crate-name "probe_$context" --crate-type rlib \
            -C panic=abort -C opt-level=2 -C "dlltool=$wrapper" "$src/$context.rs" -o "$trial/$context/libprobe_$context.rlib"
    done
    # No extra raw-dylib import generation is expected in this aggregate crate.
    export RF_GNU_PROBE_CONTEXT=aggregate
    "$rustc" --edition=2021 --target x86_64-pc-windows-gnu --crate-name probe_aggregate --crate-type staticlib \
        -C panic=abort -C opt-level=2 -C "dlltool=$wrapper" --extern "probe_alpha=$trial/alpha/libprobe_alpha.rlib" \
        --extern "probe_beta=$trial/beta/libprobe_beta.rlib" --print native-static-libs \
        "$src/aggregate.rs" -o "$trial/aggregate/libprobe.a" > "$out/$trial_name-rustc.stdout.txt" 2> "$out/$trial_name-rustc.stderr.txt" || block "Rust staticlib failed: $trial_name"
    [[ -s "$trial/aggregate/libprobe.a" ]] || block "Rust staticlib missing: $trial_name"
    native_line=$(sed -n 's/^note: native-static-libs: //p' "$out/$trial_name-rustc.stderr.txt")
    [[ "$native_line" != *$'\n'* ]] || block "ambiguous native-static-libs: $trial_name"
    read -r -a native <<< "$native_line"
    for token in "${native[@]}"; do [[ "$token" =~ ^-l[A-Za-z0-9_.+-]+$ ]] || block "unsupported native-static-libs flag: $trial_name"; done
    "$cc" -o "$trial/raw.exe" "$src/raw.c" "$trial/aggregate/libprobe.a" "${native[@]}" -Wl,-Map="$trial/raw-link.map"
    "$objdump" -p "$trial/raw.exe" > "$out/$trial_name-pe.txt"
    python3 -B "$src/check.py" imports "$out/$trial_name-pe.txt"
    python3 -B "$own/check.py" labels "$RF_GNU_PROBE_LOG" "$trial_name" "$trial/raw-link.map"
    python3 -B "$src/check.py" archive "$trial/raw-link.map" "$trial/aggregate/libprobe.a" "$ar" "$out/$trial_name-archive.json"
    (cd "$work" && env -u TMPDIR -u WINEDEBUG timeout 120s wine "./$trial_name/raw.exe") > "$out/$trial_name-wine.txt" 2>&1 || block "Rust runtime failed: $trial_name"
    tr -d '\r' < "$out/$trial_name-wine.txt" | grep -Fxq RILLFRAME_DLLTOOL_RAW_DYLIB_PASS || block "Rust runtime marker missing: $trial_name"
    sha256sum "$trial/alpha/libprobe_alpha.rlib" "$trial/beta/libprobe_beta.rlib" "$trial/aggregate/libprobe.a" "$trial/raw.exe" > "$out/$trial_name-hashes.txt"
done
python3 -B "$own/check.py" compare "$out/stable-one-adapter.jsonl" "$out/stable-two-adapter.jsonl" > "$out/import-comparison.json"
for path in alpha/libprobe_alpha.rlib beta/libprobe_beta.rlib aggregate/libprobe.a; do
    cmp -s "$work/stable-one/$path" "$work/stable-two/$path" || block "stable cross-root archive bytes differ: $path"
done
cmp -s "$work/stable-one/raw.exe" "$work/stable-two/raw.exe" || block 'stable cross-root linked fixture EXE bytes differ'
printf '%s\n' 'PASS: tiny GNU baseline and deterministic adapter fixtures only; no production adapter, media compatibility or release approval' > "$out/status.txt"
python3 -B "$src/check.py" bounds "$out"
