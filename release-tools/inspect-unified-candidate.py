#!/usr/bin/env python3
"""Review one exact unified candidate slot. No release, ref, or lock writes."""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import struct
import tempfile
from zipfile import ZipFile

from promotion import api, digest, entry_digest, need, original_artifact, small, zipfiles

REPO = "blastmann/rillframe-media-runtime"
WORKFLOW = ".github/workflows/build-runtime-candidate.yml"
WORKFLOW_ID = 469151561
CURRENT_ANDROID_WORKFLOW = ".github/workflows/android.yml"
CURRENT_ANDROID_WORKFLOW_ID = 450733647
CURRENT_ANDROID_STEPS = {"Validate candidate request and reject direct publication", "Verify candidate and cache fixtures", "Build and inspect three Android ABIs"}
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
REV = re.compile(r"[0-9a-f]{40}\Z")
ID = re.compile(r"[1-9][0-9]{0,17}\Z")
UPLOAD = "Run actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
STEPS = {"windows": {"Compile and check Windows x64", "Verify synthetic link-evidence parser fixtures", "Retain separate link evidence for review", UPLOAD},
         "android": {"Build and inspect three Android ABIs", "Verify candidate and cache fixtures", UPLOAD}}
FLAGS = {"full_corresponding_source_verified", "notice_completeness_verified", "actual_link_closure_verified", "relink_verified", "release_authorized"}
IDENT = {"schema", "candidate_version", "recipe_revision", "run_id", "run_attempt", "runtime_artifact_name", "status"}
WIN_FLAGS = FLAGS | {"source_assembly_verified", "historical_binary_correspondence_verified"}
WIN_FIELDS = IDENT | WIN_FLAGS | {"link_evidence_artifact_name", "runtime_binary_sha256", "linked_binary_sha256", "producer_link_intake_sha256", "link_pointer_sha256", "same_run_link_evidence_bound"}
AND_FIELDS = IDENT | FLAGS | {"runtime_zip", "native_libraries_sha256", "source_lock", "sources", "observed_notices", "ndk_properties", "ndk_tool_bytes", "meson_version"}
ABIS = {"arm64-v8a":183, "armeabi-v7a":40, "x86_64":62}
LIBS = "mpv player c++_shared avcodec avdevice avfilter avformat avutil swresample swscale".split()
NATIVES = {f"lib/{a}/lib{n}.so" for a in ABIS for n in LIBS}
MANDATORY_LINK = {"libmpv-link-command.txt", "response-index.json", "libmpv-link.map", "link-input-intake.json", "libmpv-pe-headers.txt", "toolchain-intake.json", "meson-buildoptions.json", "meson-targets.json", "meson-dependencies.json", "mpv-config.h", "ffmpeg-config.h", "ffmpeg-config-components.h", "ffmpeg-config.mak", "cross.meson", "archive-member-intake.json"}


def exact(value, expected):
    need(type(value) is dict and set(value) == set(expected), "candidate evidence shape")


def is_sha(value):
    return type(value) is str and SHA.fullmatch(value) is not None


def raw_sha(raw):
    return hashlib.sha256(raw).hexdigest()


def strict_json(raw):
    def pairs(rows):
        result = {}
        for k, v in rows:
            need(k not in result, "duplicate candidate JSON key")
            result[k] = v
        return result
    def constant(_):
        raise ValueError("nonfinite candidate JSON")
    need(len(raw) <= 1024*1024, "candidate JSON bound")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def timestamp(value):
    need(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",value),"invalid official timestamp")
    return datetime.strptime(value,"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def run_identity(run, run_id, head, *, current_android=False):
    expected = {"id":run_id, "path":CURRENT_ANDROID_WORKFLOW if current_android else WORKFLOW, "workflow_id":CURRENT_ANDROID_WORKFLOW_ID if current_android else WORKFLOW_ID, "head_branch":"main", "head_sha":head,
                "event":"workflow_dispatch", "run_attempt":1, "status":"completed"}
    need(all(type(run.get(k)) is type(v) and run[k]==v for k,v in expected.items()) and
         run.get("conclusion") in (("success",) if current_android else ("success", "failure")) and run["head_repository"]["full_name"]==REPO and
         run["repository"]["full_name"]==REPO, "wrong unified run identity")
    created, started, updated=(timestamp(run.get(k)) for k in ("created_at","run_started_at","updated_at"))
    need(created<=started<=updated,"invalid official run time window")
    return {**expected,"conclusion":run["conclusion"],"created_at":run["created_at"],"run_started_at":run["run_started_at"],"updated_at":run["updated_at"]}


def require_latest(run_id,head,expected=None, *, current_android=False):
    # Attempt-scoped endpoints alone cannot establish that attempt 1 is still
    # the latest; the artifact listing below is run-wide. Fail before transfer.
    run=api(f"repos/{REPO}/actions/runs/{run_id}")
    identity=run_identity(run,run_id,head,current_android=current_android)
    if expected is not None:
        need(identity==expected,"latest run changed during candidate review")
    return run,identity


def require_attempt_one(run_id,head,latest_identity,expected=None, *, current_android=False):
    run=api(f"repos/{REPO}/actions/runs/{run_id}/attempts/1")
    identity=run_identity(run,run_id,head,current_android=current_android)
    if current_android:
        # Public run 53133513178: the latest endpoint reports terminal
        # updated_at 11:55:41Z, while attempt 1 reports 11:55:42Z. These
        # are independent metadata update times, not a grace period.
        # Every other identity field (including start/creation) is exact.
        immutable=lambda row:{k:v for k,v in row.items() if k!="updated_at"}
        need(immutable(identity)==immutable(latest_identity),"latest/attempt-1 identity mismatch")
    else:
        need(identity==latest_identity,"latest/attempt-1 identity mismatch")
    if expected is not None:
        need(identity==expected,"attempt-1 run changed during candidate review")
    return run,identity


def recheck_run(run,latest_identity,attempt_identity=None, *, current_android=False):
    require_latest(run["id"],run["head_sha"],latest_identity,current_android=current_android)
    if current_android:
        need(attempt_identity is not None,"current Android attempt identity required")
        require_attempt_one(run["id"],run["head_sha"],latest_identity,attempt_identity,current_android=True)


def selected_job_window(run,jobs_response,job_id,latest_identity=None):
    row=next(j for j in jobs_response["jobs"] if j["id"]==job_id)
    started,completed=(timestamp(row.get(k)) for k in ("started_at","completed_at"))
    end=timestamp(run["updated_at"])
    if latest_identity is not None:
        # Intersection only: a later endpoint can never widen the admitted
        # completion/artifact creation window.
        need(run["run_started_at"]==latest_identity["run_started_at"],"inconsistent run start")
        end=min(end,timestamp(latest_identity["updated_at"]))
    need(timestamp(run["run_started_at"])<=started<=completed<=end,"selected job outside official attempt window")
    return (started,completed)


def validate_run(run, jobs_response, run_id, head, platform, *, android_lgpl=False, current_android=False):
    run_identity(run,run_id,head,current_android=current_android)
    if current_android:
        need(platform=="android","current Android scope only")
        rows=jobs_response["jobs"]
        need(type(rows) is list and type(jobs_response["total_count"]) is int and jobs_response["total_count"]==len(rows)==1,"unexpected current Android job listing")
        job=rows[0]
        need(job["name"]=="build" and type(job["id"]) is int and job["id"]>0 and
             type(job["run_attempt"]) is int and job["run_attempt"]==1 and type(job["run_id"]) is int and job["run_id"]==run_id and job["head_sha"]==head and job["status"]=="completed" and job["conclusion"]=="success","wrong current Android job identity")
        steps=job["steps"]
        need(type(steps) is list and len(steps)<=64,"step listing bound")
        for name in CURRENT_ANDROID_STEPS | {UPLOAD}:
            match=[s for s in steps if s["name"]==name]
            need(len(match)==1 and match[0]["status"]=="completed" and match[0]["conclusion"]=="success","current candidate step not successful")
        return job["id"]
    other = "android" if platform == "windows" else "windows"
    selected = platform + " / build"
    names = {"validate", selected, other, other+" / build"}
    rows = jobs_response["jobs"]
    need(type(rows) is list and type(jobs_response["total_count"]) is int and jobs_response["total_count"]==len(rows)==3, "incomplete or unexpected unified job listing")
    jobs = {}
    ids = set()
    for j in rows:
        name = j["name"]
        need(name in names and name not in jobs and type(j["id"]) is int and j["id"]>0 and j["id"] not in ids
             and type(j["run_attempt"]) is int and j["run_attempt"]==1 and type(j["run_id"]) is int and j["run_id"]==run_id and j["head_sha"]==head
             and j["status"]=="completed", "wrong unified job identity")
        ids.add(j["id"]); jobs[name]=j
    need("validate" in jobs and selected in jobs and jobs["validate"]["conclusion"]==jobs[selected]["conclusion"]=="success", "selected candidate job did not succeed")
    other_jobs = [j for name,j in jobs.items() if name not in ("validate",selected)]
    need(len(other_jobs)==1,"exact sibling job required")
    sibling=other_jobs[0]
    if run["conclusion"] == "failure":
        need(sibling["name"]==other+" / build" and sibling["conclusion"]=="failure", "run failure not attributable to exact sibling slot")
    else:
        need((sibling["name"],sibling["conclusion"]) in ((other,"skipped"),(other+" / build","success")), "unexpected sibling status")
    if android_lgpl:
        need(platform=="android" and run["conclusion"]=="success" and sibling["name"]=="windows" and sibling["conclusion"]=="skipped","experimental Android-only job scope")
    steps = jobs[selected]["steps"]
    need(type(steps) is list and len(steps)<=64, "step listing bound")
    for name in STEPS[platform]:
        match = [s for s in steps if s["name"]==name]
        need(len(match)==1 and match[0]["status"]=="completed" and match[0]["conclusion"]=="success", "selected candidate build/upload step missing")
    return jobs[selected]["id"]


def verified_sums(z, names, raw):
    rows = {}
    for line in raw.decode("utf-8").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  (.+)",line)
        need(m is not None,"malformed candidate checksum")
        name=m[2].removeprefix("./")
        need(name not in rows,"duplicate checksum")
        rows[name]=m[1]
    need(set(rows)==set(names),"candidate checksum coverage")
    for name, value in rows.items(): need(entry_digest(z,name)==value,"candidate checksum mismatch")
    return rows


def match_bytes(z, files, path, row):
    exact(row,{"bytes","sha256"})
    need(path in files and type(row["bytes"]) is int and row["bytes"]==files[path].file_size and is_sha(row["sha256"])
         and entry_digest(z,path)==row["sha256"],"candidate material digest mismatch")


def candidate_identity(m, platform, version, head, run_id, runtime_name, *, android_lgpl=False):
    need(not android_lgpl or platform=="android","experimental Android only")
    exact(m, WIN_FIELDS if platform=="windows" else AND_FIELDS | ({"android_license_profile"} if android_lgpl else set()))
    schema="rillframe-android-media-lgpl-candidate-v1" if android_lgpl else f"rillframe-{platform}-media-fresh-candidate-v1"
    if android_lgpl:
        need(runtime_name==f"rillframe-media-android-candidate-lgpl-{version}-{head}","experimental artifact identity")
    expected={"schema":schema,"candidate_version":version,"recipe_revision":head,"run_id":run_id,"run_attempt":1,
              "runtime_artifact_name":runtime_name,"status":"BUILD_CANDIDATE_ONLY"}
    need(all(type(m[k]) is type(v) and m[k]==v for k,v in expected.items()) and
         all(m[k] is False for k in (WIN_FLAGS if platform=="windows" else FLAGS)),"candidate identity or release claim")


def inspect_android(z, files, m, sums):
    match_bytes(z,files,"android-runtime.zip",m["runtime_zip"])
    match_bytes(z,files,"build/sources.lock",m["source_lock"])
    match_bytes(z,files,"build/ndk.properties",m["ndk_properties"])
    need("Pkg.Revision = 30.0.16248370" in small(z,"build/ndk.properties").decode().splitlines() and
         m["meson_version"]==small(z,"build/meson.txt").decode().strip()=="1.12.1","candidate toolchain metadata")
    exact(m["ndk_tool_bytes"],{"clang","llvm-readelf","ld.lld"})
    for row in m["ndk_tool_bytes"].values():
        exact(row,{"bytes","sha256"});need(type(row["bytes"]) is int and 0<row["bytes"]<=512*1024*1024 and is_sha(row["sha256"]),"invalid observed tool digest")
    lock = {}
    for line in small(z,"build/sources.lock").decode("ascii").splitlines():
        name,pin,url=line.split(" "); git=url.endswith(".git")
        need(re.fullmatch(r"[a-z0-9-]+",name) and re.fullmatch(r"https://[^\s?#]+",url) and (REV if git else SHA).fullmatch(pin),"invalid source lock row")
        path=name+".tar.gz" if git else url.rsplit("/",1)[1]
        need(path not in lock,"duplicate source entry");lock[path]=(pin,git)
    need(len(lock)==16 and sum(git for _,git in lock.values())==8,"source lock cardinality")
    need(set(m["sources"])==set(lock)=={p.removeprefix("sources/") for p in files if p.startswith("sources/")},"candidate source coverage")
    for name,row in m["sources"].items():
        exact(row,{"bytes","sha256","declared_pin"});pin,git=lock[name]
        need(row["declared_pin"]==pin and (git or row["sha256"]==pin),"candidate source lock mismatch")
        match_bytes(z,files,"sources/"+name,{k:row[k] for k in ("bytes","sha256")})
    notices=m["observed_notices"]
    need(type(notices) is dict and notices and len(notices)<=256 and set(notices)=={p.removeprefix("licenses/") for p in files if p.startswith("licenses/")},"notice observation coverage")
    for name,row in notices.items(): match_bytes(z,files,"licenses/"+name,row)
    with z.open("android-runtime.zip") as packed, ZipFile(packed) as runtime:
        natives=zipfiles(runtime)
        need(set(natives)==NATIVES,"native entry set")
        native=verified_sums(runtime,natives,small(z,"libraries.sha256"))
        need(native==m["native_libraries_sha256"],"native manifest digest mismatch")
        for n in natives:
            abi=n.split("/")[1]
            with runtime.open(n) as f: h=f.read(20)
            need(h[:6]==b"\x7fELF"+bytes([1 if abi=="armeabi-v7a" else 2,1]) and h[16:20]==bytes([3,0,ABIS[abi],0]),"wrong native architecture")
    return m["runtime_zip"]["sha256"]


def inspect_windows(z,files,m,link_path,head,run_id):
    need(m["same_run_link_evidence_bound"] is True and all(is_sha(m[k]) for k in ("runtime_binary_sha256","linked_binary_sha256","producer_link_intake_sha256","link_pointer_sha256")),"Windows candidate evidence identity")
    need("runtime/LICENSE.LGPL" in files and entry_digest(z,"runtime/libmpv-2.dll")==m["runtime_binary_sha256"],"Windows DLL/notice mismatch")
    with z.open("runtime/libmpv-2.dll") as dll:
        h=dll.read(64);need(len(h)==64 and h[:2]==b"MZ","Windows PE header")
        offset=struct.unpack_from("<I",h,60)[0];need(64<=offset<65536,"Windows PE offset");dll.seek(offset);need(dll.read(6)==b"PE\0\0\x64\x86","Windows x64 PE identity")
    pointer_raw=small(z,"build/link-evidence-identity.json");p=strict_json(pointer_raw)
    exact(p,{"schema","recipe_revision","run_id","run_attempt","runtime_binary_sha256","linked_binary_sha256","producer_link_intake_sha256","review_artifact_name","release_authorized"})
    link_name=f"rillframe-media-windows-link-evidence-{head}"
    need(raw_sha(pointer_raw)==m["link_pointer_sha256"] and p["schema"]=="rillframe-windows-media-link-intake-pointer-v1"
         and p["review_artifact_name"]==m["link_evidence_artifact_name"]==link_name and p["release_authorized"] is False,"link pointer identity")
    for k in ("recipe_revision","run_id","run_attempt","runtime_binary_sha256","linked_binary_sha256","producer_link_intake_sha256"):
        need(type(p[k]) is type(m[k]) and p[k]==m[k],"link pointer candidate mismatch")
    with ZipFile(link_path) as link:
        members=zipfiles(link);intake_raw=small(link,"producer-link-intake.json");i=strict_json(intake_raw)
        exact(i,{"schema","recipe_revision","run_id","run_attempt","linked_binary_sha256","packaged_binary_sha256","strip_reproduction_matches","materials","producer_receipt_shape_complete","actual_link_closure_verified","release_authorized"})
        need(raw_sha(intake_raw)==p["producer_link_intake_sha256"] and i["schema"]=="rillframe-windows-media-link-evidence-intake-v1"
             and i["strip_reproduction_matches"] is True and all(i[k] is False for k in ("producer_receipt_shape_complete","actual_link_closure_verified","release_authorized"))
             and i["packaged_binary_sha256"]==m["runtime_binary_sha256"],"link intake identity")
        for k in ("recipe_revision","run_id","run_attempt","linked_binary_sha256"):
            need(type(i[k]) is type(p[k]) and i[k]==p[k],"link intake candidate mismatch")
        rows=i["materials"];need(type(rows) is list and len(rows)<=512,"link material cap")
        observed=set()
        for row in rows:
            exact(row,{"path","bytes","sha256"});name=row["path"]
            need(type(name) is str and re.fullmatch(r"[A-Za-z0-9_.+-]+",name) and name not in observed|{".","..","producer-link-intake.json"},"link material path")
            observed.add(name);match_bytes(link,members,name,{k:row[k] for k in ("bytes","sha256")})
        need(MANDATORY_LINK<=observed and observed==set(members)-{"producer-link-intake.json"},"link material coverage")
    return m["runtime_binary_sha256"]


def verify_current_recipe(path,head):
    # Bind the retained recipe bytes to the exact official source revision,
    # not the mutable promoter checkout or only the artifact's self-checksums.
    recipe={"android/"+name:name for name in ("build.sh","package.py","sources.lock","end-file-reason.patch","test_track_snapshot_wire.cpp","test_track_snapshot_wire.py","source_cache.py","candidate_manifest.py","source_evidence.py","licence_profile.py")}
    recipe.update({".github/workflows/android.yml":"android.yml","LICENSE":"LICENSE","docs/experiments/workflows/build-runtime-candidate.yml":"build-runtime-candidate.yml"})
    with ZipFile(path) as z:
        # Only newly introduced ordinary builds require the new component.
        # Retain old artifact verification and LGPL/legacy behavior unchanged.
        from inspect_android_current import ORDINARY_MATERIAL_PATHS, SELECTED_LINK_PATHS
        present = ORDINARY_MATERIAL_PATHS & set(z.namelist())
        build = small(z, "build/build.sh")
        component_call = b'        python3 -B release-tools/android_ordinary_materials.py "$root" "$ndk"' in build.splitlines()
        if component_call:
            candidate = strict_json(small(z, "build/fresh-candidate.json"))
            required = candidate.get("schema") == "rillframe-android-media-fresh-candidate-v1"
            need(present == (ORDINARY_MATERIAL_PATHS if required else set()), "ordinary recipe component coverage")
        else:
            need(not present, "unexpected ordinary component in historical recipe")
        if present:
            recipe["release-tools/android_ordinary_materials.py"] = "android_ordinary_materials.py"
        selected = SELECTED_LINK_PATHS & set(z.namelist())
        selected_call = b'            python3 -IB release-tools/android_ordinary_selected_link.py finish "$root" "$ndk" "$ordinary_private" "$ordinary_pin"' in build.splitlines()
        if selected_call:
            candidate = strict_json(small(z, "build/fresh-candidate.json"))
            required = candidate.get("schema") == "rillframe-android-media-fresh-candidate-v1"
            need(selected == (SELECTED_LINK_PATHS if required else set()), "ordinary selected recipe coverage")
        else:
            need(not selected, "unexpected selected observation in historical recipe")
        if selected:
            recipe["release-tools/android_ordinary_selected_link.py"] = "android_ordinary_selected_link.py"
        for source,name in recipe.items():
            row=api(f"repos/{REPO}/contents/{source}?ref={head}")
            need(row["type"]=="file" and row["path"]==source and row["encoding"]=="base64" and type(row["size"]) is int and 0<row["size"]<=256*1024,"official recipe material shape")
            raw=base64.b64decode("".join(row["content"].splitlines()),validate=True)
            need(len(raw)==row["size"] and raw==small(z,"build/"+name),"candidate official recipe material mismatch")


def inspect(path, link_path, platform, version, head, run_id, runtime_name, *, android_lgpl=False, current_android=False):
    need(not current_android or platform=="android","current Android scope only")
    with ZipFile(path) as z:
        files=zipfiles(z);checksums=small(z,"SHA256SUMS");sums=verified_sums(z,set(files)-{"SHA256SUMS"},checksums)
        need(small(z,"build/recipe.txt")==head.encode()+b"\n" and any(p.startswith("sources/") for p in files) and any(p.startswith("licenses/") for p in files),"candidate source/build observations missing")
        raw=small(z,"build/fresh-candidate.json");m=strict_json(raw)
        candidate_identity(m,platform,version,head,run_id,runtime_name,android_lgpl=android_lgpl)
        runtime=inspect_windows(z,files,m,link_path,head,run_id) if platform=="windows" else inspect_android(z,files,m,sums)
        profile={}
        if current_android:
            from inspect_android_current import inspect_observations
            profile=inspect_observations(z,files,m,strict_json,match_bytes)
        if android_lgpl:
            from inspect_android_lgpl import inspect_profile
            profile.update(inspect_profile(z,m,strict_json,current_android=current_android))
    return {"candidateManifestSha256":raw_sha(raw),"innerRuntimeSha256":runtime,"outerChecksumsSha256":raw_sha(checksums),**profile}


def artifact_identity(artifact,name,artifact_id,sha,window):
    need(type(artifact) is dict and type(artifact.get("id")) is int and artifact["id"]==artifact_id and artifact.get("name")==name
         and artifact.get("digest")=="sha256:"+sha and artifact.get("expired") is False
         and type(artifact.get("size_in_bytes")) is int and artifact["size_in_bytes"]>0,"unexpected candidate artifact identity")
    created,updated,expires=(timestamp(artifact.get(k)) for k in ("created_at","updated_at","expires_at"))
    need(window[0]<=created<=window[1] and created<=updated<=expires,"artifact outside selected attempt job window")
    return {k:artifact[k] for k in ("id","name","digest","expired","size_in_bytes","created_at","updated_at","expires_at")}


def direct_artifact_identity(run,name,artifact_id,sha,window):
    item=api(f"repos/{REPO}/actions/artifacts/{artifact_id}")
    ident=artifact_identity(item,name,artifact_id,sha,window)
    linked=item["workflow_run"]
    need(type(linked.get("id")) is int and linked["id"]==run["id"] and linked.get("head_sha")==run["head_sha"]
         and linked.get("head_branch")=="main","artifact direct run linkage")
    return ident


def listed_artifact_identity(run,name,artifact_id,sha,window):
    listed=api(f"repos/{REPO}/actions/runs/{run['id']}/artifacts?per_page=100")
    need(type(listed["total_count"]) is int and listed["total_count"]==len(listed["artifacts"])<=100,"artifact listing incomplete")
    matches=[a for a in listed["artifacts"] if a["name"]==name]
    need(len(matches)==1,"unexpected candidate artifact listing")
    return artifact_identity(matches[0],name,artifact_id,sha,window)


def require_artifact(run,name,artifact_id,sha,target,window,latest_identity, *, current_android=False, attempt_identity=None):
    expected=listed_artifact_identity(run,name,artifact_id,sha,window)
    need(direct_artifact_identity(run,name,artifact_id,sha,window)==expected,"artifact direct/list mismatch before download")
    recheck_run(run,latest_identity,attempt_identity,current_android=current_android)
    result=original_artifact(REPO,run,name,target)
    need(artifact_identity(result,name,artifact_id,sha,window)==expected and digest(target)==sha,"candidate artifact changed")
    need(listed_artifact_identity(run,name,artifact_id,sha,window)==expected and
         direct_artifact_identity(run,name,artifact_id,sha,window)==expected,"artifact direct/list mismatch after download")
    recheck_run(run,latest_identity,attempt_identity,current_android=current_android)
    return expected


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--platform",choices=("windows","android"),required=True);p.add_argument("--version",required=True)
    p.add_argument("--run-id",required=True);p.add_argument("--head",required=True);p.add_argument("--artifact-id",required=True);p.add_argument("--artifact-sha256",required=True)
    p.add_argument("--link-artifact-id",default="");p.add_argument("--link-artifact-sha256",default="")
    p.add_argument("--android-profile",choices=("gpl","lgpl"),default="gpl",help="Explicit read-only experimental Android LGPL review")
    p.add_argument("--current-android-candidate",action="store_true",help="Read-only current standalone main versioned Android candidate")
    a=p.parse_args();need(VERSION.fullmatch(a.version) and ID.fullmatch(a.run_id) and REV.fullmatch(a.head) and ID.fullmatch(a.artifact_id) and is_sha(a.artifact_sha256),"invalid exact candidate selection")
    windows=a.platform=="windows"
    android_lgpl=a.android_profile=="lgpl"
    current_android=a.current_android_candidate
    need(not current_android or not windows,"current Android scope only")
    need(not windows or not android_lgpl,"experimental Android only")
    need((ID.fullmatch(a.link_artifact_id) and is_sha(a.link_artifact_sha256) and a.link_artifact_id!=a.artifact_id) if windows else not a.link_artifact_id and not a.link_artifact_sha256,"exact distinct Windows link artifact required only for Windows")
    _,latest_identity=require_latest(int(a.run_id),a.head,current_android=current_android)
    run,attempt_identity=require_attempt_one(int(a.run_id),a.head,latest_identity,current_android=current_android)
    jobs=api(f"repos/{REPO}/actions/runs/{a.run_id}/attempts/1/jobs?per_page=100")
    job_id=validate_run(run,jobs,int(a.run_id),a.head,a.platform,android_lgpl=android_lgpl,current_android=current_android)
    window=selected_job_window(run,jobs,job_id,latest_identity if current_android else None)
    flavor="windows-x64" if windows else "android"
    flavor_suffix="-lgpl" if android_lgpl else ""
    name=f"rillframe-media-{flavor}-candidate{flavor_suffix}-{a.version}-{a.head}"
    with tempfile.TemporaryDirectory(prefix="media-candidate-review-") as tmp:
        root=Path(tmp);path=root/"candidate.zip";link=root/"link.zip" if windows else None
        artifact=require_artifact(run,name,int(a.artifact_id),a.artifact_sha256,path,window,latest_identity,current_android=current_android,attempt_identity=attempt_identity)
        link_artifact=require_artifact(run,f"rillframe-media-windows-link-evidence-{a.head}",int(a.link_artifact_id),a.link_artifact_sha256,link,window,latest_identity) if windows else None
        if current_android:verify_current_recipe(path,a.head)
        observed=inspect(path,link,a.platform,a.version,a.head,int(a.run_id),name,android_lgpl=android_lgpl,current_android=current_android)
        recheck_run(run,latest_identity,attempt_identity,current_android=current_android)
    print(json.dumps({"schema":("rillframe-current-media-android-lgpl-candidate-review-v1" if android_lgpl else "rillframe-current-media-android-candidate-review-v1") if current_android else ("rillframe-unified-media-android-lgpl-review-v1" if android_lgpl else "rillframe-unified-media-candidate-review-v1"),"platform":a.platform,"candidateVersion":a.version,"recipeRevision":a.head,"runId":int(a.run_id),"runAttempt":1,"workflowId":CURRENT_ANDROID_WORKFLOW_ID if current_android else WORKFLOW_ID,"selectedJobId":job_id,"runConclusion":run["conclusion"],"latestRunAttemptVerified":True,"selectedJobStartedAt":window[0].strftime("%Y-%m-%dT%H:%M:%SZ"),"selectedJobCompletedAt":window[1].strftime("%Y-%m-%dT%H:%M:%SZ"),"artifactCreatedAt":artifact["created_at"],"linkArtifactCreatedAt":link_artifact["created_at"] if link_artifact else None,"artifactId":int(a.artifact_id),"artifactSha256":a.artifact_sha256,"linkArtifactId":int(a.link_artifact_id) if windows else None,"linkArtifactSha256":a.link_artifact_sha256 if windows else None,**observed,"candidateBytesVerified":True,"validationOnly":True,"fullCorrespondingSourceVerified":False,"noticeCompletenessVerified":False,"distributionRightsReviewed":False,"actualLinkClosureVerified":False,"relinkVerified":False,"releaseAuthorized":False,"consumerLockUpdateAuthorized":False},sort_keys=True))


if __name__=="__main__": main()
