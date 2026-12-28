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
# Reviewed byte-exact embedded notices for four pinned roots without standalone
# license files. Each tuple binds complete upstream source bytes/SHA-256 and
# the first (verbatim, including comment delimiters) notice bytes/SHA-256.
# Keep every header-specific copyright, including differing NVIDIA years.
_NV2016=(1174,"110a2b9eee4fd6baf15be75cbd1ca4a27d043ed11d72d2cc76ba36d11dccaabc")
_NV2021=(1198,"a4d41d2ef31414d7a727c723aec83cc171ed80d0c12b4af8ccb6f29c09a2715f")
_NV2024=(1198,"350ab83cfae177dce1f5e7719dfc6e6264722edaede08d43d6f4342ad228bbab")
_NV2026=(1198,"51d2792aa9e35a59a6eee8f089ddbcfa5840e25d8329572c5852f6eac3e92d45")
_NVML2026=(1174,"a669e6589c4e88ad242b84e0b116b910789f160fe49bce67896ef5dcdc3b1c44")
_NV_ORIGIN="https://github.com/FFmpeg/nv-codec-headers.git"
_NV_CUDA=(24212,"c970d5817120ea481ba29b9c603bdc9a386985d9fc98a47f6588030dcdba87c1",*_NV2016)
_NV_LOADER=(24460,"dfbee3396c3fa92bff8a47ca600a698dea9f7bbad84a77343762fea362c35dd0",*_NV2016)
def _nv_headers(rows):
    return {"include/ffnvcodec/"+name:row for name,row in rows.items()}
EMBEDDED_NOTICE_PROFILES={
    "50-ffnvcodec":("cb0ed43b23374c3bfc7beedfb32a54f07d7c9e226849ff5b3fe68525c052dbb1",{
        "ffnvcodec":(_NV_ORIGIN,"f2053071ea93137255b6dcf42e9b4c9e0965a44e",_nv_headers({
            "dynlink_cuda.h":(24578,"a544398c3dfd90f583c74a466406b4562290cda0765ec876f9463f41ac3234df",*_NV2016),
            "dynlink_cuviddec.h":(80014,"0d9f490e8699a2e000904275d9e380e7ee9945e5717b95f920358013153c6377",*_NV2026),
            "dynlink_loader.h":(28821,"6dcf1ede1f38e91467fb8c06fa39894b8447f199446d6a4f008b083d7d0db9bf",*_NV2016),
            "dynlink_nvcuvid.h":(30929,"c1290075d5d881e98c8f14dc5a23953a792f56971b172cf84ee0bc7aab6d1aab",*_NV2026),
            "dynlink_nvml.h":(4472,"ac7baf43dadd49f37795e20f677ef9ffd949434938d16c677df43a64527cb54f",*_NVML2026),
            "nvEncodeAPI.h":(313554,"8776fddcb8febc6aec4d73989b1f21831eb30306bc583da55b4bf0c14a1dc228",*_NV2026)})),
        "ffnvcodec2":(_NV_ORIGIN,"ced4f8eba3ba5dd431932cba17928f0dffdaeb2b",_nv_headers({
            "dynlink_cuda.h":_NV_CUDA,"dynlink_loader.h":_NV_LOADER,
            "dynlink_cuviddec.h":(67435,"1244165ea5521d4be865995eb1c49b8910f755d0ca35004e1c4010ef7f612143",*_NV2024),
            "dynlink_nvcuvid.h":(30949,"2141dade75f3178520092dce2c02df9b47c4b19036b56bb9316bd83a07bf16f1",*_NV2024),
            "nvEncodeAPI.h":(311883,"4fe4094541ef0f8a13249d97a8692dc5f835a6e9dd42eeadb3e2f7321d54dc7e",*_NV2024)})),
        "ffnvcodec3":(_NV_ORIGIN,"833faee5f7b8d3f56444347c587f4aed11ee213f",_nv_headers({
            "dynlink_cuda.h":_NV_CUDA,"dynlink_loader.h":_NV_LOADER,
            "dynlink_cuviddec.h":(66471,"242aac704cb3c3f63506c82ec1445f432eb8032307f5a0a9a420d087ae131876",*_NV2021),
            "dynlink_nvcuvid.h":(25833,"5df13ba2328c5fde63fb41464a358af094360527199cc916666e4bfd7fa60b21",*_NV2021),
            "nvEncodeAPI.h":(241580,"be0c29a41ae3260fd016a9001fd959e747bac93ad21411759736abba4ffdea86",*_NV2021)}))}),
    "50-kvazaar":("dcd1d439a70f698b6bf8e8489f21c917c750147c4b5815dd45383ea36a2accaf",{
        "greatest":("https://github.com/ultravideo/greatest.git","60e25ce7658ced49f03b52ac14c553cf6ea33de4",{
            "greatest.h":(42375,"ff7cb575671f6b1766b3d85ef43585fc6a8de627cb379c7bad49b1a3ce8ec3a0",797,"eb33602697d4406f22f273393e8138ceae665da2261c8f9698448e9feaf3be7f")})}),
}
MAX_EMBEDDED_PATHS=16
MAX_EMBEDDED_SOURCE=313554
MAX_EMBEDDED_NOTICE=1198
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


def embedded_members(stage,roots):
    profile=EMBEDDED_NOTICE_PROFILES.get(stage)
    if profile is None:return {}
    _,expected=profile
    result={}
    for root,(origin,revision,paths) in expected.items():
        locator={"origin":origin,"revision":revision,"kind":"git"}
        need(roots.get(root)==locator,"pinned embedded notice source root differs")
        for rel,(size,sha,notice_size,notice_sha) in paths.items():
            path=root+"/"+rel
            need(0<notice_size<=MAX_EMBEDDED_NOTICE<=MAX_NOTICE and notice_size<=size<=MAX_EMBEDDED_SOURCE and path not in result,
                 "embedded notice fixed bounds")
            result[path]={"source":locator,"root":root,"relative_path":rel,"embedded":{"source_bytes":size,"source_sha256":sha,
                          "offset":0,"bytes":notice_size,"sha256":notice_sha}}
    need(0<len(result)<=MAX_EMBEDDED_PATHS,"embedded notice count bound")
    return result


def notice_size(record):
    return record["embedded"]["bytes"] if "embedded" in record else record["row"]["bytes"]


def embedded_capture_prefixes(records):
    return {path:record["embedded"] for path,record in records.items() if "embedded" in record}


def embedded_capture_allowed(path,record):
    # Second guard at the archive reader: even a caller-provided capture map
    # cannot request prefixes from arbitrary selected source files.
    return any(path==root+"/"+rel and record=={"source_bytes":size,"source_sha256":sha,"offset":0,"bytes":n,"sha256":digest}
               for _,roots in EMBEDDED_NOTICE_PROFILES.values() for root,(_,_,paths) in roots.items()
               for rel,(size,sha,n,digest) in paths.items())


def verify_embedded_notice_index(stage,record):
    expected=embedded_members(stage,record["source_roots"])
    actual={}
    for notice in record["notices"]:
        path=notice["source_path"]
        if path in expected or "embedded" in notice:
            need(path in expected and path not in actual,"unknown or duplicate embedded public notice")
            pin=expected[path];e=pin["embedded"]
            need(notice.get("embedded")==e and notice["source"]==pin["source"] and notice["source_root"]==pin["root"]
                 and notice["relative_path"]==pin["relative_path"] and notice["bytes"]==e["bytes"] and notice["sha256"]==e["sha256"],
                 "pinned embedded public notice index differs")
            actual[path]=notice
    need(set(actual)==set(expected),"missing pinned embedded public notice")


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
    embedded=embedded_members(witness.get("stage"),roots)
    if embedded:
        need(witness.get("schema")=="windows-public-ordinary-git-source-witness-v1" and witness.get("status")=="PINNED_PUBLIC_GIT_TRACKED_SELECTION"
             and witness.get("download_command_sha256")==EMBEDDED_NOTICE_PROFILES[witness["stage"]][0],"pinned embedded notice acquisition differs")
        rows={r["path"]:r for r in witness["selected"]}
        need(len(rows)==len(witness["selected"]),"duplicate pinned embedded notice source selection")
        for path,record in embedded.items():
            row=rows.get(path,{});e=record["embedded"]
            need(path not in result and row.get("type")=="file" and row.get("bytes")==e["source_bytes"] and row.get("content_sha256")==e["source_sha256"],
                 "pinned embedded notice source member differs")
            result[path]={**record,"row":row}
    count_limit=stage_notice_limit(witness)
    total=sum(notice_size(x) for x in result.values())
    stage=witness.get("stage","")
    stage=stage if isinstance(stage,str) and len(stage)<=80 and SAFE_PART.fullmatch(stage) else "unknown"
    need(len(result)<=count_limit and total<=MAX_TOTAL,
         f"{stage}: public notice selection exceeds bounded policy (count={len(result)}/{count_limit}, bytes={total}/{MAX_TOTAL})")
    return result,roots

def notice_bytes(raw,record):
    import hashlib
    row=record["row"]
    expected=record.get("embedded")
    if expected is None:expected={"bytes":row["bytes"],"sha256":row["content_sha256"]}
    need(type(raw) is bytes and len(raw)==expected["bytes"] and hashlib.sha256(raw).hexdigest()==expected["sha256"],
         "notice bytes differ from witnessed source")
    # Public license texts only; preserve exact encoding and upstream whitespace.
    need(not any(x<32 and x not in (9,10,12,13) for x in raw),"non-text public notice")
    return raw
