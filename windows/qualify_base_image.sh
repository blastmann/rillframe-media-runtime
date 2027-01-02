#!/usr/bin/env bash
# Explicit read-only qualification; no native build, package retention, or release.
set -euo pipefail
[[ "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
[[ "$(git ls-remote --exit-code https://github.com/blastmann/rillframe-media-runtime.git refs/heads/main)" == "$GITHUB_SHA"$'\t'refs/heads/main ]]
plan="$(python3 -B windows/base_image_qualification.py plan windows)"
readfield() { python3 -c 'import json,sys;print(json.loads(sys.argv[1])[sys.argv[2]])' "$plan" "$1"; }
src="$(readfield source)"; idx="$(readfield index)"; man="$(readfield manifest)"; cfg="$(readfield config)"
work="$(mktemp -d "${RUNNER_TEMP}/windows-base-qualification.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
cp windows/base-image-candidate-lock.json "$work/"
# Exact official ORAS release asset; metadata only (no image layer fetch here).
curl --fail --silent --show-error --location --max-time 120 --max-filesize 7000000 \
  https://github.com/oras-project/oras/releases/download/v1.5.0/oras_1.5.0_linux_amd64.tar.gz -o "$work/oras.tar.gz"
printf '%s  %s\n' a3f9600ede822fa0eacc1160cb27243c1253f62cf2ddada7bebe203c551e6bb6 "$work/oras.tar.gz" | sha256sum --check --status
tar -xzf "$work/oras.tar.gz" -C "$work" oras
oras="$work/oras"
(ulimit -f 1024; timeout 60 "$oras" manifest fetch "$src@$idx" --output "$work/index.json")
(ulimit -f 1024; timeout 60 "$oras" manifest fetch "$src@$man" --output "$work/manifest.json")
(ulimit -f 1024; timeout 60 "$oras" blob fetch "$src@$cfg" --output "$work/config.json")
python3 -B windows/base_image_qualification.py verify "$work"
image="$src@$man"
# Pull only the exact immutable child, no tag fallback or graph build.
timeout 1800 docker pull --platform linux/amd64 "$image"
[[ "$(docker image inspect --format '{{.Id}}' "$image")" == "$cfg" ]]
# No writable host bind: the existing observer writes only to container-private
# tmpfs. The fixed wrapper's stdout is capped and kept private, stderr discarded.
if (ulimit -f 1024 && timeout 180 docker run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --ulimit fsize=1048576:1048576 --entrypoint /usr/bin/python3 --user 0:0 \
  --mount "type=bind,src=$PWD/windows/fresh_whole_prefix.py,dst=/observer.py,readonly" \
  --mount "type=bind,src=$PWD/windows/base_image_qualification.py,dst=/qualification.py,readonly" \
  --tmpfs /evidence:rw,noexec,nodev,nosuid,size=1m,mode=0700,uid=0,gid=0 \
  "$image" -B /qualification.py prefix-container >"$work/base-prefix.json") 2>/dev/null; then
  :
else
  case "$?" in
    71) echo "BASE_PREFIX_PRIVATE_OUTPUT_REFUSED" >&2 ;;
    72) echo "BASE_PREFIX_OBSERVER_NONZERO" >&2 ;;
    73) echo "BASE_PREFIX_EVIDENCE_INVALID" >&2 ;;
    *) echo "BASE_PREFIX_PROBE_FAILED" >&2 ;;
  esac
  exit 1
fi
# Fixed public compiler identity only; no native graph, linker or runtime invocation.
if ! (ulimit -f 64 && timeout 120 docker run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --entrypoint /bin/bash -i "$image" -s >"$work/probe.txt" 2>/dev/null <<'PROBE'
set -euo pipefail
cc=x86_64-w64-mingw32-gcc
"$cc" -dumpfullversion -dumpversion
"$cc" -dumpmachine
printf '#include <_mingw.h>\n' | "$cc" -dM -E - | grep -E '^#define __MINGW64_VERSION_(MAJOR|MINOR|BUGFIX) [0-9]+$' | sort
for role in gcc g++ ld ar gcc-ar; do
  p="$(realpath -e -- "$(command -v "x86_64-w64-mingw32-$role")")"
  [[ "$p" == /opt/ct-ng/* && -f "$p" ]]
  printf '%s %s %s\n' "$role" "$(stat -c %s -- "$p")" "$(sha256sum -- "$p" | cut -d ' ' -f1)"
done
PROBE
) 2>/dev/null; then
  echo "BASE_COMPILER_PROBE_FAILED" >&2; exit 1
fi
[[ "$(docker image inspect --format '{{.Id}}' "$image")" == "$cfg" ]]
python3 -B windows/base_image_qualification.py probe "$work"
