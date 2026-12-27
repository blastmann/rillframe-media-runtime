"""Collect bounded exact notice bytes from already witnessed public source members."""
from pathlib import PurePosixPath
import re

MAX_NOTICE=256*1024
MAX_STAGE_NOTICES=512
MAX_TOTAL=24*1024**2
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
    need(len(result)<=MAX_STAGE_NOTICES and sum(x["row"]["bytes"] for x in result.values())<=MAX_TOTAL,
         "public notice selection exceeds bounded policy")
    return result,roots

def notice_bytes(raw,record):
    import hashlib
    row=record["row"]
    need(type(raw) is bytes and len(raw)==row["bytes"] and hashlib.sha256(raw).hexdigest()==row["content_sha256"],
         "notice bytes differ from witnessed source")
    # Public license texts only; preserve exact encoding and upstream whitespace.
    need(not any(x<32 and x not in (9,10,12,13) for x in raw),"non-text public notice")
    return raw
