"""Pure candidate OCI identity validator; no network, copy, login or publish."""
import hashlib
import json
import re
from pathlib import Path
import sys

INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
SOURCE = "ghcr.io/ffmpeg-builds/ffmpeg-builds/base-win64"
MAX_METADATA = 1024 * 1024
MAX_LAYERS = 64
MAX_COMPRESSED = 4 * 1024**3

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def uniq(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, "duplicate JSON key")
        out[k] = v
    return out

def parse(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_METADATA, "metadata byte cap")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=uniq)
    require(type(doc) is dict, "JSON object")
    return doc

def identity(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()

def digest(value):
    return type(value) is str and re.fullmatch("sha256:[0-9a-f]{64}", value) is not None

def descriptor(row, media, maximum):
    require(type(row) is dict and set(row) == {"mediaType", "digest", "size"}, "unexpected descriptor fields")
    require(row["mediaType"] == media and digest(row["digest"]), "descriptor media/digest")
    require(type(row["size"]) is int and 0 < row["size"] <= maximum, "descriptor bounded size")

def verify(lock, index_raw, manifest_raw, config_raw):
    require(type(lock) is dict and set(lock) == {"schema", "source", "index", "manifest", "config"}, "lock fields")
    require(lock["schema"] == "windows-base-oci-candidate-v1" and lock["source"] == SOURCE, "lock schema/source")
    values = {"index": index_raw, "manifest": manifest_raw, "config": config_raw}
    for role, raw in values.items():
        require(digest(lock[role]) and identity(raw) == lock[role], "raw digest " + role)
    index, manifest, config = (parse(values[k]) for k in ("index", "manifest", "config"))
    require(set(index) == {"schemaVersion", "mediaType", "manifests"} and type(index["schemaVersion"]) is int and index["schemaVersion"] == 2 and index["mediaType"] == INDEX, "index shape")
    require(type(index["manifests"]) is list and len(index["manifests"]) == 1, "sole reviewed linux/amd64 image")
    row = index["manifests"][0]
    require(type(row) is dict and row.get("platform") == {"architecture": "amd64", "os": "linux"}, "platform")
    descriptor({k: v for k, v in row.items() if k != "platform"}, MANIFEST, MAX_METADATA)
    require(row["digest"] == lock["manifest"] and row["size"] == len(manifest_raw), "index child exact identity/size")
    require(set(manifest) == {"schemaVersion", "mediaType", "config", "layers"} and type(manifest["schemaVersion"]) is int and manifest["schemaVersion"] == 2 and manifest["mediaType"] == MANIFEST, "manifest shape")
    descriptor(manifest["config"], CONFIG, MAX_METADATA)
    require(manifest["config"]["digest"] == lock["config"] and manifest["config"]["size"] == len(config_raw), "config exact identity/size")
    layers = manifest["layers"]
    require(type(layers) is list and 0 < len(layers) <= MAX_LAYERS, "layer count")
    for l in layers:
        descriptor(l, LAYER, MAX_COMPRESSED)
    total = sum(l["size"] for l in layers)
    require(total <= MAX_COMPRESSED and len({l["digest"] for l in layers}) == len(layers), "layer aggregate/duplicates")
    require(config.get("architecture") == "amd64" and config.get("os") == "linux", "config platform")
    root = config.get("rootfs")
    require(type(root) is dict and set(root) == {"type", "diff_ids"} and root["type"] == "layers", "config rootfs")
    diffs = root["diff_ids"]
    require(type(diffs) is list and len(diffs) == len(layers) and all(digest(x) for x in diffs), "config layer closure")
    return {"status": "METADATA_IDENTITY_ONLY", "index": lock["index"], "manifest": lock["manifest"], "config": lock["config"], "layer_count": len(layers), "compressed_bytes": total, "distribution_reviewed": False, "layer_bytes_verified": False, "toolchain_qualified": False}

# Existing producer expected versions; base header before the reviewed 10-mingw overlay.
ROLES=("gcc","g++","ld","ar","gcc-ar")
def qualification_intent(env):
    require(env.get("BASE_QUALIFICATION")=="true" and env.get("VERSION")=="base-qualification",
            "explicit base-only mode")
    require(all(env.get(k)=="false" for k in ("WHOLE","OFFLINE","OBSERVED","PACKAGE","UPLOAD","PUBLISH"))
            and env.get("SCOPE_SHA")=="","base qualification cannot combine with native or publication")
    require(env.get("GITHUB_REPOSITORY")=="blastmann/rillframe-media-runtime"
            and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch"
            and env.get("GITHUB_REF")=="refs/heads/main"
            and env.get("GITHUB_RUN_ATTEMPT")=="1"
            and env.get("GITHUB_WORKFLOW_REF")=="blastmann/rillframe-media-runtime/.github/workflows/windows-whole-fresh-prefix.yml@refs/heads/main",
            "exact main first-attempt qualification scope")
    require(re.fullmatch("[0-9a-f]{40}",env.get("GITHUB_SHA","")) is not None,"current head identity")

def probe_result(metadata,prefix_raw,probe_raw):
    require(metadata["status"]=="METADATA_IDENTITY_ONLY", "metadata precondition")
    prefix=parse(prefix_raw)
    require(prefix=={"schema":"fresh-whole-prefix-inventory-v1","files":{},"payload_bytes":0}
            and type(prefix["payload_bytes"]) is int,"unexpected prepopulated base prefix")
    require(type(probe_raw) is bytes and len(probe_raw)<=65536,"base probe byte cap")
    lines=probe_raw.decode("ascii").splitlines()
    require(lines[:5]==["16.2.0","x86_64-w64-mingw32","#define __MINGW64_VERSION_BUGFIX 0",
                       "#define __MINGW64_VERSION_MAJOR 14","#define __MINGW64_VERSION_MINOR 0"]
            and len(lines)==5+len(ROLES),"base compiler/target/header identity")
    rows=[]
    for role,line in zip(ROLES,lines[5:]):
        match=re.fullmatch(re.escape(role)+r" ([1-9][0-9]{0,11}) ([0-9a-f]{64})",line)
        require(match is not None,"base toolchain finite row identity")
        rows.append({"role":role,"bytes":int(match[1]),"sha256":match[2]})
    return {**metadata,"status":"BASE_PROBE_OBSERVED_REVIEW_REQUIRED","base_prefix_sha256":identity(prefix_raw),
            "base_prefix_entries":0,"base_prefix_bytes":0,"gcc_version":"16.2.0","mingw_base_header_version":"14.0.0",
            "target":"x86_64-w64-mingw32","tools":rows,"retained":False,"native_runtime_built":False,
            "actual_link_relink_verified":False,"release_authorized":False}

class PrefixProbeRefused(Exception):
    def __init__(self, phase): self.phase=phase


def capture_prefix(observer, directory):
    """Container-only output; return bounded observer bytes, never raw stderr."""
    import os
    import stat
    import subprocess
    out=directory/"base-prefix.json"
    try:
        s=directory.lstat()
        require(directory.resolve(strict=True)==directory and stat.S_ISDIR(s.st_mode)
                and stat.S_IMODE(s.st_mode)==0o700 and s.st_uid==os.geteuid() and s.st_gid==os.getegid()
                and not any(directory.iterdir()),"private output directory")
        marker=directory/".write-probe"
        with marker.open("xb") as f: f.write(b"probe")
        marker.unlink()
    except (OSError,ValueError):
        raise PrefixProbeRefused(71) from None
    try:
        subprocess.run([sys.executable,"-B",str(observer),"observe-base-prefix","/opt/ffbuild",str(out)],
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=90,check=True)
    except (OSError,subprocess.SubprocessError):
        raise PrefixProbeRefused(72) from None
    try:
        with os.fdopen(os.open(out,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
            s=os.fstat(f.fileno())
            require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=MAX_METADATA,"ordinary bounded prefix output")
            raw=f.read(MAX_METADATA+1)
            require(len(raw)==s.st_size,"prefix evidence changed")
        # Only the exact observer schema is passed to the finite host verifier.
        doc=parse(raw)
        require(set(doc)=={"schema","files","payload_bytes"} and doc["schema"]=="fresh-whole-prefix-inventory-v1"
                and type(doc["files"]) is dict and type(doc["payload_bytes"]) is int,"prefix evidence shape")
        return raw
    except (OSError,ValueError,UnicodeError):
        raise PrefixProbeRefused(73) from None


def main():
    import os
    if sys.argv[1:]==["prefix-container"]:
        try:sys.stdout.buffer.write(capture_prefix(Path("/observer.py"),Path("/evidence")))
        except PrefixProbeRefused as exc:raise SystemExit(exc.phase) from None
        return
    mode,path=sys.argv[1:]
    d=Path(path)
    read=lambda name:(d/name).read_bytes()
    qualification_intent(os.environ)
    lock=parse(read("base-image-candidate-lock.json"))
    if mode=="plan":
        require(set(lock)=={"schema","source","index","manifest","config"} and lock["schema"]=="windows-base-oci-candidate-v1"
                and lock["source"]==SOURCE and all(digest(lock[k]) for k in ("index","manifest","config")),"exact candidate lock")
        result=lock
    elif mode in ("verify","probe"):
        result=verify(lock,read("index.json"),read("manifest.json"),read("config.json"))
        if mode=="probe":
            result=probe_result(result,read("base-prefix.json"),read("probe.txt"))
    else:
        raise ValueError("unknown base qualification mode")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":main()
