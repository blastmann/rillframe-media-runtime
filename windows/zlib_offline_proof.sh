#!/usr/bin/env bash
# Proof-only hosted runner. Never execute on a developer worktree/machine.
set -euo pipefail
umask 022
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_OS:-}" == Linux && "${GITHUB_REPOSITORY:-}" == blastmann/rillframe-media-runtime ]]
postprocess=false
tool_cmd=tools
build_cmd=build
inspect_cmd=inspect
extract_cmd=extract
output_dir=zlib-offline-proof-evidence
case "${GITHUB_REF:-}:${1:-}" in
    refs/heads/proof/windows-media-zlib-offline-stage-20261226:) [[ $# == 0 ]] ;;
    refs/heads/proof/windows-media-zlib-postprocess-20261226:--postprocess)
        [[ $# == 1 ]]
        postprocess=true; tool_cmd=tools-postprocess; build_cmd=build-postprocess
        inspect_cmd=inspect-postprocess; extract_cmd=extract-postprocess
        output_dir=zlib-postprocess-proof-evidence
        ;;
    *) exit 2 ;;
esac
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ ]]
root=$(pwd -P)
[[ $(git rev-parse HEAD) == "$GITHUB_SHA" && -z $(git status --porcelain) ]]
test -n "${RUNNER_TEMP:-}" && [[ "$RUNNER_TEMP" == /* ]]
[[ $(df -PB1 "$RUNNER_TEMP" | awk 'NR==2 {print $4}') -ge 12884901888 ]]
work=$(mktemp -d "$RUNNER_TEMP/zlib-offline-proof.XXXXXX")
cid=
cleanup() {
    [[ -z "$cid" ]] || docker rm -f "$cid" >/dev/null 2>&1 || true
    # Only the mktemp-created scoped runner scratch is removed.
    [[ "$work" == "$RUNNER_TEMP"/zlib-offline-proof.* ]] && rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$work/stage" "$work/stage/sources" "$work/stage/recipes" "$work/stage/tools" "$work/evidence"
image=ghcr.io/ffmpeg-builds/ffmpeg-builds/win64-lgpl@sha256:dab52ef55a953011d2b476462d16ca5948f982fad4f9c4cca2662b441ee6bedf
config=sha256:8618bd6ba164ac73f566c1dd08914802943498e20ad1f5cdb33f489891e41f42
export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
# Fixed source only, no credential helper or moving refs. No source build
# executes until the independent offline container boundary below.
git init --bare -q "$work/git"
timeout 120s git -C "$work/git" -c credential.helper= -c http.followRedirects=false fetch --depth=1 https://github.com/madler/zlib.git 3a4e51569cbdf19726935cd308e69d395d051935
[[ $(git -C "$work/git" rev-parse FETCH_HEAD) == 3a4e51569cbdf19726935cd308e69d395d051935 ]]
[[ $(du -sb "$work/git" | cut -f1) -le 67108864 ]]
python3 -B windows/zlib_full_git_tree.py "$work/git" "$work/stage/sources/zlib" > "$work/evidence/full-git-tree.json"
cp windows/zlib_ffbuild_recipe.sh "$work/stage/recipes/20-zlib.sh"
echo "6c5b86437a89edb3ee7399a441cc7c036d0a2108b9c94ed8cdf571a3d4ef3556  $work/stage/recipes/20-zlib.sh" | sha256sum -c -
cp windows/{zlib_offline_container.sh,staged_source_manifest.py,zlib_full_git_tree.py,zlib_offline_proof.sh,zlib_proof_boundary.py} "$work/stage/tools/"
if $postprocess; then
    cp windows/zlib_ffbuild_run_stage.sh.txt "$work/stage/recipes/run_stage.sh.txt"
    cp windows/zlib_postprocess_projection.py "$work/stage/tools/"
    python3 -B windows/zlib_postprocess_projection.py derive "$work/stage/recipes/run_stage.sh.txt" > /dev/null
fi
# Preflight the digest-pinned OCI manifest; layer sizes bound compressed
# download, image size checked after pull (not an extraction-time hard cap).
(ulimit -f 1024; timeout 60s docker manifest inspect "$image" > "$work/evidence/oci-manifest.json")
python3 -B - "$work/evidence/oci-manifest.json" "$config" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1])
assert 0<p.stat().st_size<=1024*1024
x=json.loads(p.read_bytes()); assert x["schemaVersion"]==2 and x["config"]["digest"]==sys.argv[2]
assert 0<len(x["layers"])<=128 and all(type(y["size"]) is int and 0<y["size"]<=4*1024**3 for y in x["layers"])
assert sum(y["size"] for y in x["layers"])<=4*1024**3
PY
timeout 300s docker pull --platform linux/amd64 "$image"
[[ $(docker image inspect --format '{{.Id}}' "$image") == "$config" ]]
[[ $(docker image inspect --format '{{.Architecture}}/{{.Os}}' "$image") == amd64/linux ]]
[[ $(docker image inspect --format '{{.Size}}' "$image") -le 8589934592 ]]
[[ $(df -PB1 "$RUNNER_TEMP" | awk 'NR==2 {print $4}') -ge 2147483648 ]]
[[ $(id -u) -gt 0 ]]
common=(--pull never --platform linux/amd64 --network none --read-only --cap-drop ALL --security-opt no-new-privileges --log-driver none --ipc private --user "$(id -u):$(id -g)" --memory 2g --cpus 2 --pids-limit 128 --tmpfs /work:rw,exec,nosuid,nodev,size=512m,mode=1777 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777 --tmpfs /out:rw,noexec,nosuid,nodev,size=32m,mode=1777 --entrypoint /bin/bash)
cid=$(docker create "${common[@]}" --mount "type=bind,src=$work/stage,dst=/stage,readonly,bind-propagation=rprivate" "$image" /stage/tools/zlib_offline_container.sh "$tool_cmd")
[[ "$cid" =~ ^[0-9a-f]{64}$ ]]
docker inspect "$cid" | python3 -B windows/zlib_proof_boundary.py "$inspect_cmd" "$cid" "$config" "$(id -u):$(id -g)" "$work/stage" > "$work/evidence/tool-container-boundary.json"
(ulimit -f 128; timeout 30s docker start -a "$cid" > "$work/stage/tools/toolchain.txt")
[[ $(docker inspect --format '{{.State.ExitCode}}' "$cid") == 0 ]]
docker rm "$cid" >/dev/null
cid=
[[ $(stat -c %s "$work/stage/tools/toolchain.txt") -gt 0 && $(stat -c %s "$work/stage/tools/toolchain.txt") -le 65536 ]]
python3 -B windows/staged_source_manifest.py capture "$work/stage" --recipe-revision "$GITHUB_SHA" > "$work/evidence/staged.json"
digest=$(sha256sum "$work/evidence/staged.json" | cut -d' ' -f1)
[[ "$digest" =~ ^[0-9a-f]{64}$ ]]
# Capture from same exact tree; digest guards against mutation within this
# run, not an independently approved historic source claim.
cid=$(docker create "${common[@]}" --mount "type=bind,src=$work/stage,dst=/stage,readonly,bind-propagation=rprivate" --mount "type=bind,src=$work/evidence,dst=/evidence,readonly,bind-propagation=rprivate" "$image" /stage/tools/zlib_offline_container.sh "$build_cmd" "$digest")
[[ "$cid" =~ ^[0-9a-f]{64}$ ]]
# The exact selected configuration is checked before starting the container.
# Raw inspect stays in a pipe; only a safe projected receipt is retained.
docker inspect "$cid" | python3 -B windows/zlib_proof_boundary.py "$inspect_cmd" "$cid" "$config" "$(id -u):$(id -g)" "$work/stage" "$work/evidence" "$digest" > "$work/evidence/container-boundary.json"
# No writable host mount. The fixed 32-MiB guest tmpfs emits a bounded
# regular-file ustar stream while the container is still alive. Docker logs
# disabled and a separate RLIMIT_FSIZE bounds the host spool during execution.
(ulimit -f 34816; timeout 240s docker start -a "$cid" > "$work/output.tar" 2> "$work/container.stderr")
[[ $(docker inspect --format '{{.State.ExitCode}}' "$cid") == 0 ]]
docker rm "$cid" >/dev/null
cid=
python3 -B windows/staged_source_manifest.py verify "$work/stage" --manifest "$work/evidence/staged.json" --sha256 "$digest" > "$work/evidence/stage-post-verify.json"
# Only exact named regular results, no links/extensions/extra paths; the
# entire bounded stream is validated before creating any host result files.
python3 -B windows/zlib_proof_boundary.py "$extract_cmd" "$work/output.tar" "$work/out"
python3 -B windows/zlib_proof_boundary.py compare "$work/out/stage-verification.json" "$work/evidence/stage-post-verify.json"
# Package the complete staged input tree (not the mutable build dir).
tar --format=posix -C "$work" -czf "$work/evidence/staged-tree.tar.gz" stage
[[ $(stat -c %s "$work/evidence/staged-tree.tar.gz") -le 16777216 ]]
cp "$work/stage/tools/toolchain.txt" "$work/evidence/toolchain.txt"
cp "$work/out/"{libz.a,build.log,archive-members.txt,archive-architecture.txt,stage-verification.json} "$work/evidence/"
if $postprocess; then
    cp "$work/out/"{libz-postprocess.a,postprocess.log,postprocess-archive-members.txt,postprocess-archive-architecture.txt,postprocess-projection.sh} "$work/evidence/"
    python3 -B windows/zlib_postprocess_projection.py derive "$work/stage/recipes/run_stage.sh.txt" | cmp - "$work/evidence/postprocess-projection.sh"
    cmp "$work/evidence/archive-members.txt" "$work/evidence/postprocess-archive-members.txt"
fi
python3 -B - "$work/evidence" "$digest" "$config" "$GITHUB_SHA" "$postprocess" <<'PY'
import hashlib,json,sys
from pathlib import Path
p=Path(sys.argv[1]); names={"full-git-tree.json","oci-manifest.json","container-boundary.json","tool-container-boundary.json","staged.json","stage-post-verify.json","stage-verification.json","staged-tree.tar.gz","toolchain.txt","libz.a","build.log","archive-members.txt","archive-architecture.txt"}
postprocess=sys.argv[5]=="true"
if postprocess: names.update({"libz-postprocess.a","postprocess.log","postprocess-archive-members.txt","postprocess-archive-architecture.txt","postprocess-projection.sh"})
assert {x.name for x in p.iterdir()}==names
files={n:{"sha256":hashlib.sha256((p/n).read_bytes()).hexdigest(),"bytes":(p/n).stat().st_size} for n in sorted(names)}
assert all(x["bytes"]>0 for x in files.values()) and sum(x["bytes"] for x in files.values())<=48*1024**2
assert files["staged.json"]["sha256"]==sys.argv[2]
prior="7b6c348debe7654a2ef898e262710bda1e722d9a8af40bb478a31e2c8a599930"
receipt={"schema":"zlib-offline-recipe-poc-v1","recipe_revision":sys.argv[4],"ffbuild_recipe_commit":"a205323295fe2ab7b3b7c459c73cd5b025fdce48","ffbuild_recipe_path":"scripts.d/20-zlib.sh","ffbuild_recipe_sha256":"6c5b86437a89edb3ee7399a441cc7c036d0a2108b9c94ed8cdf571a3d4ef3556","image_manifest":"sha256:dab52ef55a953011d2b476462d16ca5948f982fad4f9c4cca2662b441ee6bedf","image_config":sys.argv[3],"stage_manifest_sha256":sys.argv[2],"files":files,
"original_recipe_function_executed":True,"network_none_container_verified":True,"zero_writable_host_bind_verified":True,"guest_and_host_stage_verification_identical":True,
"raw_install_archive_sha256":files["libz.a"]["sha256"],"prior_archive_sha256":prior,
"raw_hash_equals_prior_hash_observation":files["libz.a"]["sha256"]==prior,
"historical_postprocessing_equivalence_verified":False,"historical_binary_correspondence_verified":False,"all_required_inputs_verified":False,"actual_complete_toolchain_source_verified":False,
"source_assembly_verified":False,"actual_link_closure_verified":False,"relink_verified":False,"release_authorized":False}
if postprocess:
    raw=files["libz.a"]; final=files["libz-postprocess.a"]
    assert final["bytes"]<=raw["bytes"] and (final["bytes"]<raw["bytes"] or final["sha256"]==raw["sha256"])
    assert files["postprocess-projection.sh"]["sha256"]=="dc60156df100514e3a49a33b6475a5c8a63047868cec3bfe55acafddb8e170d4"
    receipt.update(schema="zlib-offline-postprocess-poc-v1",
        upstream_run_stage_blob="f1c42bb24252b0ed75576fefec49302c64258cd7",
        upstream_run_stage_sha256="99de8aa4f18cd7d8fb90b36ddd040ae6b383b3814a87b693d884e99f12150fc5",
        upstream_projection_lines=[29,58],upstream_projection_sha256=files["postprocess-projection.sh"]["sha256"],
        new_projection_executed=True,new_postprocess_archive_sha256=final["sha256"],
        archive_replacement_observed=final["bytes"]<raw["bytes"],postprocess_hash_equals_prior_hash_observation=final["sha256"]==prior,
        previous_raw_poc_sha256="c39d8cf55e95cfff04ee5d7a1d100b10e518c5dac3d13c2f1bb01d4be85470c8",
        raw_hash_equals_previous_poc_observation=raw["sha256"]=="c39d8cf55e95cfff04ee5d7a1d100b10e518c5dac3d13c2f1bb01d4be85470c8",
        historical_strip_environment_verified=False,historical_cached_source_verified=False,
        exact_historical_run_stage_replayed=False,complete_tool_invocation_trace_verified=False)
(p/"receipt.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
PY
# No existing output directory is overwritten, success-only upload by workflow.
[[ ! -e "$root/$output_dir" ]]
mv "$work/evidence" "$root/$output_dir"
