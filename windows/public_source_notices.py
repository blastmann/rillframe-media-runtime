"""Collect bounded exact notice bytes from already witnessed public source members."""
from pathlib import PurePosixPath
import re

MAX_NOTICE=256*1024
MAX_STAGE_NOTICES=512
MAX_TOTAL=24*1024**2
# Additional path slots for the two actual checksum-witnessed Rust vendor
# trees. The 512 ordinary slots are retained for upstream/component notices;
# two additional slots per exact locked crate cover MIT/Apache dual texts.
# This increases only a count bound, never the notice bytes/text budget.
VENDOR_NOTICE_PROFILES={
    "50-rav1e":("https://github.com/xiph/rav1e.git","31435de9d76fddd38f6dcc31d4014574cebb2092",
        "4e0abf11a2c7b70d2af1479712febe8dcea01e9c","b2d3a4caec12576416c156eb16b4f83433caf3dc3a8270ed0bfe4fb74098dd54",
        "e53a4531651956c5941fff23170e7f0668bbf78d6ecc7503c1b4e779996a36aa",275),
    "99-librsvg":("https://github.com/GNOME/librsvg.git","96cfcc3fd91df21ba982117dc8459f293837c908",
        "4c675cf482a7ef88ff105ee0fe7b7ae5277bce72","a8666ba0cbc80a6133be55d99c6b51ca7b13b4f83f42b1ec4df951f40fc19685",
        "2e3e2f2b8dfba00a39ed90e64d04cdf7c1c9581da25ee60f771c0753c156a114",350),
}
CAPTURE_LIMITS=frozenset({MAX_STAGE_NOTICES,*(MAX_STAGE_NOTICES+2*p[-1] for p in VENDOR_NOTICE_PROFILES.values())})
MAX_CAPTURE_PATHS=max(CAPTURE_LIMITS)
NOTICE_NAME=re.compile(r"(?:license|licence|copying|copyright|notice)(?:[._-][A-Za-z0-9._+-]+)?\Z",re.I)
SAFE_PART=re.compile(r"[A-Za-z0-9._+-]+\Z")

def need(ok, reason):
    if not ok:raise ValueError(reason)

def source_roots(witness):
    roots={}
    def add(path,url,revision,kind="git"):
        need(isinstance(path,str) and (path=="." or all(SAFE_PART.fullmatch(x) and x not in (".","..") for x in path.split("/")))
             and isinstance(url,str) and url.startswith("https://") and not any(x in url for x in ("@","?","#","\n","\r"))
             and isinstance(revision,str) and re.fullmatch(r"[A-Za-z0-9._+-]+",revision),"public notice source locator")
        base=witness.get("archive_root_relative",".")
        if base!="." and (path==base or path.startswith(base+"/")):path="." if path==base else path[len(base)+1:]
        need(path not in roots,"duplicate public notice root")
        roots[path]={"origin":url,"revision":revision,"kind":kind}
    if witness.get("explicit_source_roots"):
        for root,item in witness["explicit_source_roots"].items():add(root,item["public_origin"],item["actual_commit"])
    elif witness.get("special_origins"):
        for item in witness["special_origins"]:
            repo=item["repository"];add(repo["relative_repository"],item["public_origin"],repo["commit"])
    elif witness.get("svn_revision") is not None:
        add(".",witness["public_origin"],str(witness["svn_revision"]),"svn")
    elif witness.get("git_repository"):
        repo=witness["git_repository"];add(repo["relative_repository"],witness["public_origin"],repo["commit"])
    for item in witness.get("acquired_gitlinks",[]):
        if item["path"] not in roots:add(item["path"],item["public_origin"],item["commit"])
    if witness.get("wrap_origin"):
        add("subprojects/proxy-libintl-0.5",witness["wrap_origin"],witness["wrap_archive_sha256"],"archive-sha256")
    return roots

def stage_notice_limit(witness):
    profile=VENDOR_NOTICE_PROFILES.get(witness.get("stage"))
    if profile is None or witness.get("locked_vendor_members_verified") is not True:
        return MAX_STAGE_NOTICES
    origin,commit,tree,download,lock_sha,packages=profile
    repo=witness.get("git_repository",{})
    locks=[r for r in witness["selected"] if r.get("path")=="Cargo.lock"]
    need(witness.get("schema")=="windows-public-ordinary-git-source-witness-v1"
         and witness.get("status")=="PINNED_PUBLIC_GIT_TRACKED_SELECTION"
         and witness.get("public_origin")==origin and repo.get("relative_repository")=="."
         and repo.get("commit")==commit and repo.get("tree")==tree
         and witness.get("download_command_sha256")==download and len(locks)==1
         and locks[0].get("type")=="file" and locks[0].get("content_sha256")==lock_sha,
         "pinned vendor notice count identity differs")
    return MAX_STAGE_NOTICES+2*packages


def selected_notices(witness):
    roots=source_roots(witness);result={}
    for row in witness["selected"]:
        name=row["path"];parts=PurePosixPath(name).parts
        if row["type"]!="file" or not parts or not all(SAFE_PART.fullmatch(x) for x in parts):
            continue
        possible=[root for root in roots if root=="." or name.startswith(root+"/")]
        if not possible:continue
        root=max(possible,key=lambda x:len(x) if x!="." else 0)
        rel=parts if root=="." else PurePosixPath(name).relative_to(root).parts
        leaf=rel[-1]
        # Top-level notices plus ordinary text license files within a shallow
        # LICENSES directory, and shallow component notice files.
        if len(rel)>4 or not (NOTICE_NAME.fullmatch(leaf) or (len(rel)>=2 and rel[-2].lower()=="licenses" and leaf.endswith(".txt"))):
            continue
        if not 0<row["bytes"]<=MAX_NOTICE:continue
        result[name]={"source":roots[root],"root":root,"relative_path":"/".join(rel),"row":row}
    count_limit=stage_notice_limit(witness)
    total=sum(x["row"]["bytes"] for x in result.values())
    stage=witness.get("stage","")
    stage=stage if isinstance(stage,str) and len(stage)<=80 and SAFE_PART.fullmatch(stage) else "unknown"
    need(len(result)<=count_limit and total<=MAX_TOTAL,
         f"{stage}: public notice selection exceeds bounded policy (count={len(result)}/{count_limit}, bytes={total}/{MAX_TOTAL})")
    return result,roots

def notice_bytes(raw,record):
    import hashlib
    row=record["row"]
    need(type(raw) is bytes and len(raw)==row["bytes"] and hashlib.sha256(raw).hexdigest()==row["content_sha256"],
         "notice bytes differ from witnessed source")
    # Public license texts only; preserve exact encoding and upstream whitespace.
    need(not any(x<32 and x not in (9,10,12,13) for x in raw),"non-text public notice")
    return raw
