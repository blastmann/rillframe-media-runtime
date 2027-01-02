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
mkdir -- "$work/evidence"
# Existing producer observer, isolated runner and read-only source mount. No
# network or host credential/user directory supplied to the candidate container.
if ! timeout 180 docker run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --ulimit fsize=1048576:1048576 --entrypoint /usr/bin/python3 \
  --mount "type=bind,src=$PWD/windows/fresh_whole_prefix.py,dst=/observer.py,readonly" \
  --mount "type=bind,src=$work/evidence,dst=/evidence" \
  "$image" -B /observer.py observe-base-prefix /opt/ffbuild /evidence/base-prefix.json >/dev/null 2>/dev/null; then
  echo "BASE_PREFIX_PROBE_FAILED" >&2; exit 1
fi
python3 - "$work" <<'PY'
from pathlib import Path
import os,stat,sys
d=Path(sys.argv[1])
p=d/"evidence"/"base-prefix.json"
with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
    s=os.fstat(f.fileno())
    if not stat.S_ISREG(s.st_mode) or not 0<s.st_size<=1024*1024: raise ValueError("prefix evidence is not a bounded regular file")
    raw=f.read(1024*1024+1)
    if len(raw)!=s.st_size: raise ValueError("prefix evidence changed")
(d/"base-prefix.json").write_bytes(raw)
PY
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
