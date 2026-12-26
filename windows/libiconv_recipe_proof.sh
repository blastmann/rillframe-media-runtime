#!/usr/bin/env bash
# Exact original libiconv recipe and bounded postprocess proof; no release.
set -euo pipefail
umask 022
# Keep token as an unexported shell local; only the intake process receives it.
artifact_token=${GH_TOKEN:?}
unset GH_TOKEN GITHUB_TOKEN
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_OS:-}" == Linux && "${GITHUB_REPOSITORY:-}" == blastmann/rillframe-media-runtime && "${GITHUB_EVENT_NAME:-}" == push && "${GITHUB_REF:-}" == refs/heads/proof/windows-media-libiconv-full-recipe-20261226 ]]
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ ]]
root=$(pwd -P)
[[ $(git rev-parse HEAD) == "$GITHUB_SHA" && -z $(git status --porcelain) ]]
test -n "${RUNNER_TEMP:-}" && [[ "$RUNNER_TEMP" == /* ]]
[[ $(df -PB1 "$RUNNER_TEMP" | awk 'NR==2 {print $4}') -ge 12884901888 ]]
work=$(mktemp -d "$RUNNER_TEMP/libiconv-full-recipe-proof.XXXXXX")
cid=
cleanup() {
    [[ -z "$cid" ]] || docker rm -f "$cid" >/dev/null 2>&1 || true
    [[ "$work" == "$RUNNER_TEMP"/libiconv-full-recipe-proof.* ]] && rm -rf -- "$work"
}
host_phase=artifact_intake
finish() {
    local rc=$?
    trap - EXIT
    if (( rc != 0 )); then
        # Only fixed enum and bounded file length/hash, never raw stderr or stdout.
        python3 -B windows/libiconv_recipe_diagnostics.py "$work" "$host_phase" "$rc" || true
    fi
    local cleanup_rc=0
    cleanup || cleanup_rc=$?
    if (( rc == 0 && cleanup_rc != 0 )); then
        rc=$cleanup_rc
    fi
    exit "$rc"
}
trap finish EXIT
# First verify and materialize exact immutable artifacts. Token passed only
# to this one process; unset before any Docker/guest work.
GH_TOKEN="$artifact_token" python3 -B windows/libiconv_index_intake.py "$work"
unset artifact_token
host_phase=prepare_tools
mkdir "$work/evidence/tools"
cp windows/{full_git_stage.py,staged_source_manifest.py,libiconv_commit_metadata.py,libiconv_index_intake.py,libiconv_index_guest.py,libiconv_bootstrap_guest.py,libiconv_recipe_guest.py,libiconv_recipe_segments.py,libiconv_recipe_diagnostics.py,zlib_ffbuild_run_stage.sh.txt} "$work/evidence/tools/"
image=ghcr.io/ffmpeg-builds/ffmpeg-builds/win64-lgpl@sha256:dab52ef55a953011d2b476462d16ca5948f982fad4f9c4cca2662b441ee6bedf
config=sha256:8618bd6ba164ac73f566c1dd08914802943498e20ad1f5cdb33f489891e41f42
host_phase=image_manifest
(ulimit -f 1024; timeout 60s docker manifest inspect "$image" > "$work/oci-manifest.json")
python3 -B - "$work/oci-manifest.json" "$config" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1]);assert 0<p.stat().st_size<=1024*1024
x=json.loads(p.read_bytes());assert x["schemaVersion"]==2 and x["config"]["digest"]==sys.argv[2]
assert 0<len(x["layers"])<=128 and all(type(y["size"]) is int and 0<y["size"]<=4*1024**3 for y in x["layers"])
assert sum(y["size"] for y in x["layers"])<=4*1024**3
PY
host_phase=image_pull
timeout 300s docker pull --platform linux/amd64 "$image"
host_phase=image_verify
[[ $(docker image inspect --format '{{.Id}}' "$image") == "$config" ]]
[[ $(docker image inspect --format '{{.Architecture}}/{{.Os}}' "$image") == amd64/linux ]]
[[ $(docker image inspect --format '{{.Size}}' "$image") -le 8589934592 ]]
[[ $(df -PB1 "$RUNNER_TEMP" | awk 'NR==2 {print $4}') -ge 2147483648 ]]
[[ $(id -u) -gt 0 ]]
common=(--pull never --platform linux/amd64 --network none --read-only --cap-drop ALL --security-opt no-new-privileges --log-driver none --ipc private --user "$(id -u):$(id -g)" --memory 2g --cpus 2 --pids-limit 128 --tmpfs /work:rw,exec,nosuid,nodev,size=512m,mode=1777 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777 --tmpfs /out:rw,noexec,nosuid,nodev,size=32m,mode=1777 --entrypoint /bin/bash)
host_phase=container_create
cid=$(docker create "${common[@]}" --mount "type=bind,src=$work/stage,dst=/stage,readonly,bind-propagation=rprivate" --mount "type=bind,src=$work/evidence,dst=/evidence,readonly,bind-propagation=rprivate" "$image" -c 'exec python3 -B /evidence/tools/libiconv_recipe_guest.py')
[[ "$cid" =~ ^[0-9a-f]{64}$ ]]
host_phase=container_inspect
docker inspect "$cid" | python3 -B windows/libiconv_recipe_boundary.py "$cid" "$config" "$(id -u):$(id -g)" "$work/stage" "$work/evidence" > "$work/container-boundary.json"
# Fixed guest metadata/log USTAR, no arbitrary path or writable host bind.
host_phase=guest_execute
if (ulimit -f 34816; timeout 600s docker start -a "$cid" > "$work/recipe-output.tar" 2> "$work/container.stderr"); then
    :
else
    rc=$?
    exit "$rc"
fi
host_phase=guest_exit
[[ $(docker inspect --format '{{.State.ExitCode}}' "$cid") == 0 ]]
docker rm "$cid" >/dev/null
cid=
host_phase=output_verify
[[ $(stat -c %s "$work/recipe-output.tar") -gt 0 && $(stat -c %s "$work/recipe-output.tar") -le 35651584 ]]
# Recheck the immutable stage after guest exits and cross-check fixed result fields.
host_phase=result_validate
python3 -B windows/libiconv_recipe_result.py "$work" "$GITHUB_SHA"
host_phase=result_move
[[ ! -e "$root/libiconv-full-recipe-proof-out" ]]
mv "$work/result" "$root/libiconv-full-recipe-proof-out"
