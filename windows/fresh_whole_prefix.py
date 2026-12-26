"""One fresh pinned FFBuild graph plus existing whole Windows runtime.

Metadata-only quarantine; no raw source, prefix, object or DLL upload, release,
source correspondence or legal clearance. Only this explicit hosted workflow.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile

REPO="blastmann/rillframe-media-runtime"
WORKFLOW=REPO+"/.github/workflows/windows-whole-fresh-prefix.yml@refs/heads/main"
UPSTREAM="https://github.com/FFmpeg-Builds/FFmpeg-Builds.git"
COMMIT="a205323295fe2ab7b3b7c459c73cd5b025fdce48"
BASE="ghcr.io/ffmpeg-builds/ffmpeg-builds/base-win64@sha256:6bf27c63ce35a2c044d7954ce9b7922f6d0fabcfceaccca544eb7623b5d3a418"
BASE_INDEX="sha256:3706e35a0fd33d6278246a9b5dd2307cc1dbdcdad355cdb8b89804f8d4e1dcf5"
BASE_CONFIG="sha256:bc07e9d5b889b92714a5b2c5de18b6afe68923aece8843017f68badc576b4e3d"
ACQUISITION_BASE="ghcr.io/ffmpeg-builds/ffmpeg-builds/base@sha256:8f47eef24882ca2f3ebcf2bd3d7cdb056a642ee99e21304cf0ae2e5add906d96"
ACQUISITION_CONFIG="sha256:a6d5b99b09f22994cf39bdc2190df982c5951df3edd927beae95f98c9378036d"
OLD_BASE="ghcr.io/ffmpeg-builds/ffmpeg-builds/base-win64:latest"
PINS={"generate.sh":"15ca1f3d2aa9a94657dc4716ca3e30878431e852",
      "download.sh":"ac6869995f683911450e656ab1835f5d49d6bbeb",
      "util/vars.sh":"a502fd196b10e334d011ed09aa77d251028ae9b8",
      "util/dl_functions.sh":"8346e1d8904242ea3f704cb16ffca496014e1e37",
      "util/run_stage.sh":"f1c42bb24252b0ed75576fefec49302c64258cd7"}
HEX=re.compile(r"[0-9a-f]{40}\Z")
SHA=re.compile(r"[0-9a-f]{64}\Z")
IMAGE=re.compile(r"sha256:[0-9a-f]{64}\Z")
VERSION=re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}\Z")
CACHE=re.compile(r"\.cache/downloads/([A-Za-z0-9_.+-]+)_([0-9a-f]{64})\.tar\.xz")
STAGE=re.compile(r"scripts\.d/(?:[A-Za-z0-9_.+-]+/)*[A-Za-z0-9_.+-]+\.sh")
GIB=1024**3
MAX_META=16*1024**2
MAX_ROWS=100000


def need(ok,msg):
    if not ok:raise ValueError(msg)


def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def canonical(obj):return (json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")


def write(path,obj):
    raw=canonical(obj);need(len(raw)<=MAX_META,"metadata bound")
    with path.open("xb") as f:f.write(raw)


def read(path,cap=MAX_META):
    need(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=cap,"metadata shape and cap")
    raw=path.read_bytes();need(len(raw)<=cap,"metadata grew");return raw


def file_identity(path,cap=2*GIB):
    a=path.lstat()
    need(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=cap,"material shape/cap")
    token=lambda v:(v.st_dev,v.st_ino,v.st_mode,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_BINARY",0))
    with os.fdopen(fd,"rb") as f:
        need(token(os.fstat(f.fileno()))==token(a),"material changed")
        h=hashlib.sha256();remaining=a.st_size
        while remaining:
            b=f.read(min(remaining,1024**2));need(bool(b),"truncated material");h.update(b);remaining-=len(b)
        need(f.read(1)==b"" and token(os.fstat(f.fileno()))==token(a),"material changed")
    need(token(path.lstat())==token(a),"material changed")
    return {"bytes":a.st_size,"sha256":h.hexdigest()}


def clean_env(parent):
    e={k:parent[k] for k in ("PATH","HOME","LANG","LC_ALL","TMPDIR","SystemRoot","PATHEXT") if k in parent}
    e.update(GIT_TERMINAL_PROMPT="0",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_NO_REPLACE_OBJECTS="1")
    return e


def cmd(args,*,cwd=None,env=None,timeout=60,capture=False):
    e=env if env is not None else clean_env(os.environ)
    if not capture:
        subprocess.run(args,cwd=cwd,env=e,check=True,timeout=timeout);return b""
    with tempfile.TemporaryFile() as f:
        subprocess.run(args,cwd=cwd,env=e,stdout=f,check=True,timeout=timeout)
        need(f.tell()<=MAX_META,"command output cap")
        f.seek(0);return f.read(MAX_META+1)


def graph(raw):
    need(type(raw) is str and 0<len(raw.encode())<=2*1024**2 and "\0" not in raw,"graph cap")
    aliases=set();base_count=0;instructions=[];pending=""
    # Dockerfile continuation semantics: admit only canonical instruction
    # spelling/placement from the pinned generator, never heredocs or parser
    # directives that could change the frontend. Inspect logical instructions.
    for line in raw.splitlines():
        stripped=line.lstrip()
        if stripped.startswith("#"):
            need(not pending and not re.match(r"#\s*(syntax|escape|check)\s*=",stripped,re.I),"unsupported Dockerfile directive")
            continue
        if not stripped:continue
        if pending:logical=pending+stripped
        else:
            need(line==stripped and re.match(r"[A-Z]+ ",line),"noncanonical Dockerfile instruction")
            logical=line
        if logical.endswith("\\"):
            pending=logical[:-1]+" ";continue
        pending=""
        need("<<" not in logical,"unsupported Dockerfile heredoc")
        op,payload=logical.split(" ",1);instructions.append((op,payload))
        need(op in {"FROM","ENV","RUN","COPY","WORKDIR","ARG","LABEL","USER","SHELL","ENTRYPOINT","CMD","VOLUME","EXPOSE","STOPSIGNAL","HEALTHCHECK"},"unsupported Dockerfile instruction")
        if op!="FROM":continue
        m=re.fullmatch(r"([A-Za-z0-9_./:+@-]+)(?: AS ([A-Za-z0-9_.+-]+))?",payload)
        need(m is not None,"unsupported FROM syntax")
        image,label=m.groups()
        if image==OLD_BASE:
            need(base_count==0 and not aliases and label is not None,"unexpected external base");base_count+=1
        else:need(image in aliases,"non-pinned external graph input")
        if label:
            need(label not in aliases,"duplicate stage alias");aliases.add(label)
    need(not pending and base_count==1 and len(aliases)>1,"full graph base/stage shape")
    # These are import/network syntax positions, not arbitrary shell text.
    for op,payload in instructions:
        if op=="COPY":
            need(not re.search(r"https?://",payload,re.I),"remote COPY")
            for ref in re.findall(r"--from(?:=|\s+)(\S+)",payload,re.I):
                need(ref in aliases,"external COPY import")
            need(not re.search(r"--from",re.sub(r"--from(?:=|\s+)\S+","",payload,flags=re.I),re.I),"unknown COPY import syntax")
        if op=="RUN":
            for mount in re.findall(r"--mount(?:=|\s+)(\S+)",payload,re.I):
                # BuildKit parses mount options as CSV. Admit only the exact
                # simple unquoted grammar used by the pinned recipes, never
                # quoted/escaped option aliases or duplicate semantic keys.
                opts={}
                key_alias={"src":"source","source":"source","dst":"target",
                           "target":"target","destination":"target","type":"type","from":"from"}
                for item in mount.split(","):
                    m=re.fullmatch(r"([a-z]+)=([A-Za-z0-9_./:+@-]+)",item)
                    need(m is not None and m[1] in key_alias,"noncanonical mount option")
                    key=key_alias[m[1]]
                    need(key not in opts,"duplicate mount option")
                    opts[key]=m[2]
                need("target" in opts and opts.get("type","bind") in ("bind","tmpfs"),"unsafe or cached mount")
                if "from" in opts:need(opts["from"] in aliases,"external mount import")
                if "source" in opts:
                    need(".." not in opts["source"].split("/") and
                         ("from" in opts or not opts["source"].startswith("/")),"mount source escaped context")
            need(not re.search(r"--mount",re.sub(r"--mount(?:=|\s+)\S+","",payload,flags=re.I),re.I),"unknown mount syntax")
            for network in re.findall(r"--network(?:=|\s+)(\S+)",payload,re.I):
                need(network=="none","network override")
            need(not re.search(r"--security|--device",payload,re.I),"unsafe build override")
    cache=sorted(set(CACHE.findall(raw)))
    mounts=re.findall(r"--mount=src=(\.cache/downloads/[^,\s]+),dst=/cache\.tar\.xz",raw)
    need(cache and len(cache)<=256 and set(mounts)=={f".cache/downloads/{n}_{h}.tar.xz" for n,h in cache}
         and raw.count(".cache/downloads/")==len(mounts),"unrecognized cache mount")
    need(len({n for n,h in cache})==len(cache),"duplicate download stage")
    recipes=sorted(set(re.findall(r"--mount=src=(scripts\.d/[^,\s]+),dst=/stage\.sh",raw)))
    need(recipes and all(STAGE.fullmatch(x) for x in recipes),"unrecognized stage recipe")
    return raw.replace("FROM "+OLD_BASE+" AS ","FROM "+BASE+" AS ",1),cache,recipes


def replace_once(s,old,new):
    need(s.count(old)==1,"unexpected pinned acquisition recipe shape")
    return s.replace(old,new,1)


def acquisition_script(raw):
    need(git_blob(raw)==PINS["download.sh"],"upstream download recipe bytes")
    s=raw.decode("utf-8")
    s=replace_once(s,'\tSTAGENAME="$(basename "$STAGE" | sed \'s/.sh$//\')"',
      '\tSTAGENAME="$(basename "$STAGE" | sed \'s/.sh$//\')"\n\tgrep -Fxq "$STAGENAME" "$RILLFRAME_STAGE_NAMES" || continue')
    s=replace_once(s,'\t\teval "set -e; \\$STG"', '\t\teval "set -e; \\$STG"\n\t\tpython3 -B /rillframe-fresh.py observe-download "\\$WORKDIR" "\\$DLNAME" "\\$DLHASH"')
    s=replace_once(s,'"${REGISTRY}/${REPO}/base:latest${DOCKER_TAG_SUFFIX:-}"','-v "${RILLFRAME_OBSERVER}":/rillframe-fresh.py:ro "'+ACQUISITION_BASE+'"')
    for old in (':/stages ',':/scripts.d ',':/dl_functions.sh '):
        s=replace_once(s,old,old[:-1]+':ro ')
    return s


def source_observation(root,name,dh):
    need(re.fullmatch(r"[A-Za-z0-9_.+-]+",name) and SHA.fullmatch(dh),"source stage identity")
    root=root.resolve(strict=True);repos=[];visited=0
    def walkerr(err):raise err
    for directory,dirs,files in os.walk(root,followlinks=False,onerror=walkerr):
        visited+=len(dirs)+len(files);need(visited<=MAX_ROWS,"source acquisition metadata bound")
        p=Path(directory)
        if ".git" in dirs or ".git" in files:
            dot=p/".git";need(not dot.is_symlink(),"source git alias")
            git=lambda *a:cmd(["git","-c","core.hooksPath="+os.devnull,"-C",str(p),*a],capture=True)
            gd=Path(git("rev-parse","--absolute-git-dir").decode().strip()).resolve(strict=True)
            need(gd.is_relative_to(root),"source Git directory escaped acquisition root")
            head=git("rev-parse","HEAD").decode().strip();tree=git("rev-parse","HEAD^{tree}").decode().strip()
            body=git("cat-file","commit",head);listing=git("ls-tree","-r","-z","--full-tree",head)
            need(HEX.fullmatch(head) and HEX.fullmatch(tree) and hashlib.sha1(b"commit "+str(len(body)).encode()+b"\0"+body).hexdigest()==head
                 and body.startswith(b"tree "+tree.encode()+b"\n"),"source Git identity")
            repos.append({"relative_repository":p.relative_to(root).as_posix(),"commit":head,"tree":tree,
                          "raw_commit_sha256":sha(body),"git_tree_listing_sha256":sha(listing),
                          "gitlink_count":sum(x.startswith(b"160000 commit ") for x in listing.split(b"\0"))})
            need(len(repos)<=128,"source Git repository count")
        dirs[:]=sorted(x for x in dirs if x!=".git" and not (p/x).is_symlink())
    write(Path("/dldir")/f"rillframe-meta-{name}_{dh}.json",
          {"stage":name,"download_command_sha256":dh,"git_repositories":repos,
           "observed_git_commit_tree_metadata_only":True,"complete_source_verified":False})


def prefix_inventory(root,out,allow_empty=False):
    if allow_empty and not root.exists() and not root.is_symlink():
        write(out,{"schema":"fresh-whole-prefix-inventory-v1","files":{},"payload_bytes":0});return
    need(root.resolve(strict=True)==root and root.is_dir() and not root.is_symlink(),"prefix root")
    records={};total=0
    def walkerr(err):raise err
    for directory,dirs,files in os.walk(root,followlinks=False,onerror=walkerr):
        p=Path(directory)
        for name in sorted(dirs+files):
            child=p/name;relative=child.relative_to(root).as_posix()
            need(relative not in records and len(records)<MAX_ROWS,"prefix path/count")
            a=child.lstat()
            if stat.S_ISLNK(a.st_mode):
                dest=child.resolve(strict=True)
                need(dest.is_relative_to(root) or dest.is_relative_to(Path("/opt/ct-ng")),"prefix outside link")
                records[relative]={"kind":"symlink","target":os.readlink(child),"resolved_domain":"prefix" if dest.is_relative_to(root) else "base_toolchain"}
                if name in dirs:dirs.remove(name)
            elif stat.S_ISDIR(a.st_mode):records[relative]={"kind":"directory"}
            elif stat.S_ISREG(a.st_mode):
                row=file_identity(child);total+=row["bytes"];need(total<=8*GIB,"prefix byte cap")
                records[relative]={"kind":"file","mode":stat.S_IMODE(a.st_mode),**row}
            else:raise ValueError("special prefix entry")
    need(records or allow_empty,"empty fresh prefix")
    write(out,{"schema":"fresh-whole-prefix-inventory-v1","files":records,"payload_bytes":total})


def bind_prefix(before,after,materials,base=None):
    need(materials["post_test_resolved_input_bytes_match_link_observation"] is True and materials["release_authorized"] is False,"unverified material observation")
    matched=changed=inherited=0
    base_files=(base or {"files":{}})["files"]
    for row in materials["materials"]:
        if row["domain"]!="opaque_ffbuild_prefix":continue
        path=PurePosixPath(row["path"])
        need(path.is_absolute() and path.is_relative_to("/opt/ffbuild") and ".." not in path.parts,"prefix material escaped")
        relative=path.relative_to("/opt/ffbuild").as_posix()
        post=after["files"].get(relative)
        need(post and post["kind"]=="file" and (post["bytes"],post["sha256"])==(row["bytes"],row["sha256"]),"unbound actual prefix input")
        prior=before["files"].get(relative)
        if prior and prior.get("kind")=="file" and (prior["bytes"],prior["sha256"])==(row["bytes"],row["sha256"]):
            inherited_row=base_files.get(relative)
            if inherited_row and inherited_row.get("kind")=="file" and (inherited_row["bytes"],inherited_row["sha256"])==(row["bytes"],row["sha256"]):inherited+=1
            else:matched+=1
        else:changed+=1
    need(matched>0,"no actual fresh prefix consumption observed")
    return {"fresh_prefix_matching_materials":matched,"base_inherited_matching_materials":inherited,"runtime_added_or_changed_materials":changed,
            "complete_source_verified":False,"actual_link_closure_verified":False}


def hosted(e):
    need(os.name=="posix" and e.get("GITHUB_ACTIONS")=="true" and e.get("GITHUB_REPOSITORY")==REPO
         and e.get("GITHUB_WORKFLOW_REF")==WORKFLOW and e.get("GITHUB_REF")=="refs/heads/main"
         and e.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and e.get("GITHUB_RUN_ATTEMPT")=="1"
         and e.get("RILLFRAME_FRESH_WHOLE_PREFIX")=="true" and HEX.fullmatch(e.get("GITHUB_SHA",""))
         and VERSION.fullmatch(e.get("RILLFRAME_CANDIDATE_VERSION","")) and re.fullmatch(r"[1-9][0-9]{0,17}",e.get("GITHUB_RUN_ID","")),
         "fresh whole candidate only")
    return Path(e["GITHUB_WORKSPACE"]).resolve(strict=True),Path(e["RUNNER_TEMP"]).resolve(strict=True)


def run():
    e=os.environ;work,temp=hosted(e);clean=clean_env(e)
    need(shutil.which("docker") and shutil.which("git"),"hosted producer tooling")
    need(shutil.disk_usage(temp).free>=30*GIB,"whole-prefix scratch capacity insufficient")
    here=work/"windows/fresh_whole_prefix.py"
    need(cmd(["git","-C",str(work),"rev-parse","HEAD"],capture=True).decode().strip()==e["GITHUB_SHA"],"producer checkout identity")
    with tempfile.TemporaryDirectory(prefix="rillframe-whole-prefix-",dir=temp) as scratch:
        top=Path(scratch);up=top/"ffbuild";up.mkdir()
        def git(*args):return cmd(["git","-C",str(up),*args],capture=True,timeout=180)
        git("init","-q");git("fetch","--depth=1",UPSTREAM,COMMIT);git("checkout","--detach","FETCH_HEAD")
        need(git("rev-parse","HEAD").decode().strip()==COMMIT,"upstream recipe identity")
        tree=git("rev-parse","HEAD^{tree}").decode().strip();need(HEX.fullmatch(tree),"upstream tree")
        for path,oid in PINS.items():need(git_blob(read(up/path))==oid,"upstream recipe bytes changed")
        gen_env={**clean,"GITHUB_REPOSITORY":"ffmpeg-builds/ffmpeg-builds"}
        cmd(["bash","generate.sh","win64","lgpl"],cwd=up,env=gen_env,timeout=120)
        original=read(up/"Dockerfile",2*1024**2).decode("utf-8")
        generated,caches,recipes=graph(original)
        recipe_records={}
        for path in recipes:
            body=read(up/path);need(git("show","HEAD:"+path)==body,"stage recipe differs from pinned tree")
            recipe_records[path]={"git_blob":git_blob(body),"sha256":sha(body)}
        (up/"Dockerfile").write_bytes(generated.encode())
        names=top/"selected-stages.txt";names.write_text("".join(n+"\n" for n,_ in caches),encoding="ascii")
        acquisition=acquisition_script(read(up/"download.sh"));(up/"download.sh").write_bytes(acquisition.encode())
        for base,config in ((ACQUISITION_BASE,ACQUISITION_CONFIG),(BASE,BASE_CONFIG)):
            cmd(["docker","pull","--platform","linux/amd64",base],timeout=1800)
            need(cmd(["docker","image","inspect","--format","{{.Id}}",base],capture=True).decode().strip()==config,"pinned base config ID")
        base_evidence=top/"base-prefix-evidence";base_evidence.mkdir()
        cmd(["docker","run","--rm","--network","none","--mount",f"type=bind,src={here},dst=/observer.py,readonly",
             "--mount",f"type=bind,src={base_evidence},dst=/evidence",BASE,"python3","-B","/observer.py",
             "observe-base-prefix","/opt/ffbuild","/evidence/base-prefix.json"],timeout=180)
        base_raw=read(base_evidence/"base-prefix.json");base_inventory=json.loads(base_raw)
        cmd(["bash","download.sh"],cwd=up,env={**gen_env,"RILLFRAME_STAGE_NAMES":str(names),"RILLFRAME_OBSERVER":str(here)},timeout=7200)
        cache_root=up/".cache/downloads";sources=[];total=0
        for name,dh in caches:
            archive=cache_root/f"{name}_{dh}.tar.xz";row=file_identity(archive);total+=row["bytes"]
            need(total<=6*GIB,"source cache aggregate cap")
            m=json.loads(read(cache_root/f"rillframe-meta-{name}_{dh}.json"))
            need(m["stage"]==name and m["download_command_sha256"]==dh and m["complete_source_verified"] is False,"source acquisition witness")
            sources.append({**m,"cache_archive":archive.name,**row})
        need(shutil.disk_usage(temp).free>=15*GIB,"insufficient scratch after source acquisition")
        iid=top/"image-id"
        cmd(["docker","buildx","build","--builder","default","--platform","linux/amd64","--no-cache","--network","none","--load",
             "--progress","plain","--iidfile",str(iid),"-f","Dockerfile","."],cwd=up,timeout=12600)
        for row in sources:
            actual=file_identity(cache_root/row["cache_archive"])
            need(actual["bytes"]==row["bytes"] and actual["sha256"]==row["sha256"],"fresh download archive changed during graph build")
        image=read(iid,80).decode().strip();need(IMAGE.fullmatch(image),"fresh local image ID")
        need(cmd(["docker","image","inspect","--format","{{.Id}}",image],capture=True).decode().strip()==image,"fresh image identity")
        need(shutil.disk_usage(temp).free>=5*GIB,"insufficient scratch before final runtime")
        renv={k:e[k] for k in ("GITHUB_ACTIONS","GITHUB_REPOSITORY","GITHUB_REF","GITHUB_EVENT_NAME","GITHUB_RUN_ID",
                               "GITHUB_RUN_ATTEMPT","GITHUB_SHA","RILLFRAME_CANDIDATE_VERSION","GITHUB_WORKFLOW_REF")}
        renv.update(RILLFRAME_FRESH_PREFIX_IMAGE_ID=image,WINEPREFIX="/tmp/wine")
        flags=[part for k,v in renv.items() for part in ("-e",f"{k}={v}")]
        script="python3 -B windows/fresh_whole_prefix.py observe-prefix /opt/ffbuild prefix-before.json && bash build.sh && python3 -B windows/fresh_whole_prefix.py observe-prefix /opt/ffbuild prefix-after.json"
        container=cmd(["docker","create","--name",f"rillframe-fresh-prefix-{e['GITHUB_RUN_ID']}","--mount",f"type=bind,src={work},dst=/workspace/producer",
                       "-w","/workspace/producer",*flags,image,"bash","-c",script],capture=True).decode().strip()
        need(re.fullmatch(r"[0-9a-f]{64}",container),"owned final container ID")
        try:
            info=json.loads(cmd(["docker","inspect",container],capture=True))[0]
            need(info["Image"]==image and len(info["Mounts"])==1 and info["Mounts"][0]["Destination"]=="/workspace/producer"
                 and info["Mounts"][0]["Source"]==str(work),"actual runtime image or mount mismatch")
            cmd(["docker","start","-a",container],timeout=9000)
            state=json.loads(cmd(["docker","inspect",container],capture=True))[0]["State"]
            need(not state["Running"] and state["ExitCode"]==0,"whole runtime build failed")
        finally:cmd(["docker","rm","-f",container])
        before_raw=read(work/"prefix-before.json");after_raw=read(work/"prefix-after.json")
        before=json.loads(before_raw);after=json.loads(after_raw)
        out=work/"out";link=work/"review-evidence"
        candidate=json.loads(read(out/"build/fresh-candidate.json"))
        material_raw=read(out/"build/link-material-preservation.json");material=json.loads(material_raw)
        binary=file_identity(out/"runtime/libmpv-2.dll")
        need(candidate["runtime_binary_sha256"]==binary["sha256"]==material["runtime_binary_sha256"]
             and candidate["recipe_revision"]==e["GITHUB_SHA"] and candidate["run_id"]==int(e["GITHUB_RUN_ID"])
             and candidate["run_attempt"]==1 and candidate["release_authorized"] is False
             and candidate["producer_link_intake_sha256"]==file_identity(link/"producer-link-intake.json")["sha256"]
             ==material["producer_link_intake_sha256"],"actual runtime candidate binding")
        consumption=bind_prefix(before,after,material,base_inventory)
        write(temp/"rillframe-whole-fresh-prefix-review.json",{
            "schema":"rillframe-windows-whole-fresh-prefix-review-v1","status":"ACTUAL_WHOLE_PREFIX_AND_RUNTIME_QUARANTINE_METADATA_ONLY",
            "recipe_revision":e["GITHUB_SHA"],"run_id":int(e["GITHUB_RUN_ID"]),"run_attempt":1,"candidate_version":e["RILLFRAME_CANDIDATE_VERSION"],
            "upstream_recipe_commit":COMMIT,"upstream_recipe_tree":tree,"upstream_recipe_git_blobs":PINS,
            "base_image":BASE,"base_index":BASE_INDEX,"base_config":BASE_CONFIG,"fresh_local_image_id":image,
            "acquisition_base_image":ACQUISITION_BASE,"acquisition_base_config":ACQUISITION_CONFIG,
            "original_generated_graph_sha256":sha(original.encode()),"pinned_generated_graph_sha256":sha(generated.encode()),
            "graph_stage_recipes":recipe_records,"selected_source_cache_archives":sources,"source_cache_bytes":total,
            "source_acquisition_recipe_sha256":sha(acquisition.encode()),"variant_build_no_cache":True,"variant_build_run_network_none":True,
            "runtime_direct_source_acquisition_network_isolated":False,"base_toolchain_full_source_verified":False,
            "base_prefix_observation":{"sha256":sha(base_raw),"payload_bytes":base_inventory["payload_bytes"],
                 "records":len(base_inventory["files"]),
                 "non_directory_records":sum(r["kind"]!="directory" for r in base_inventory["files"].values()),
                 "empty_or_directories_only":all(r["kind"]=="directory" for r in base_inventory["files"].values())},
            "fresh_prefix_before":{"sha256":sha(before_raw),"payload_bytes":before["payload_bytes"],"records":len(before["files"])},
            "prefix_after_runtime":{"sha256":sha(after_raw),"payload_bytes":after["payload_bytes"],"records":len(after["files"])},
            "actual_runtime_binary":binary,"producer_link_intake_sha256":candidate["producer_link_intake_sha256"],
            "link_material_receipt_sha256":sha(material_raw),"actual_prefix_consumption":consumption,
            "source_archive_bytes_uploaded":False,"prefix_bytes_uploaded":False,"runtime_bytes_uploaded":False,"relink_material_uploaded":False,
            "complete_corresponding_source_verified":False,"actual_link_closure_verified":False,"notice_completeness_verified":False,
            "distribution_rights_reviewed":False,"relink_verified":False,"release_authorized":False})
        print("whole prefix and actual runtime quarantine metadata completed")


if __name__=="__main__":
    args=sys.argv[1:]
    if args==["run"]:run()
    elif len(args)==4 and args[0]=="observe-download":source_observation(Path(args[1]),args[2],args[3])
    elif len(args)==3 and args[0]=="observe-prefix":prefix_inventory(Path(args[1]),Path(args[2]))
    elif len(args)==3 and args[0]=="observe-base-prefix":prefix_inventory(Path(args[1]),Path(args[2]),True)
    else:raise SystemExit("unsupported fresh whole producer operation")
