"""LAME SVN7175 pristine source and explicit acquisition regeneration.

The original verified public FFBuild acquisition checks out SVN then runs
autoreconf -i in the lame directory. A pre-autoreconf witness checks actual
pristine bytes against the independently retained exact prior SVN export.
After acquisition, only unchanged tracked source and actual, narrowly named
Autotools generated outputs are selected. The original SVN cache stays local;
its administrative paths are never selected.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

import public_source_policy as policy

STAGE="50-libmp3lame"
SCHEMA="windows-public-svn-source-witness-v1"
STATUS="PINNED_PUBLIC_SVN_TRACKED_SELECTION"
ORIGIN="https://svn.code.sf.net/p/lame/svn/trunk/lame"
SVN_ROOT="https://svn.code.sf.net/p/lame/svn"
UUID="981c7233-bbb0-e711-95a9-001517a2e1a4"
REVISION=7175
DOWNLOAD_SHA="0ad97d235b528b4ac125c3f8fbcc02e60b570111734e762687b4b5480e24a7fd"
RECIPE="scripts.d/50-libmp3lame.sh"
RECIPE_BLOB="5b6cf7c9c5d618c19b9001a384e35de677cc5d45"
MANIFEST_SHA="575395a6df9e581483e94ba16e156df9472e2314998151aaa7a3f5d2f2de2a18"
MANIFEST_PATH=Path("/lame-svn-source-pins.json")
PRE_DIR=Path("/dldir")
MAX_ROWS=1500
MAX_XML=4*1024**2
MAX_GENERATED=2*1024**2
# Exact names attributable to configure.ac / Makefile.am and pinned
# autoreconf -i invocation. Never exempt arbitrary generated files.
MAKEFILE_DIRS=("", "ACM","ACM/ADbg","ACM/ddk","ACM/tinyxml","Dll","debian",
               "doc","doc/html","doc/man","dshow","frontend","include","libmp3lame",
               "libmp3lame/vector","mac","misc","mpglib","test","test/unit","vc_solution")
GENERATED={
    "aclocal.m4","configure","config.h.in","compile","config.guess",
    "config.sub","depcomp","INSTALL","install-sh","ltmain.sh","missing","test-driver",
    "frontend/depcomp","libmp3lame/depcomp","misc/depcomp","mpglib/depcomp",
    "m4/libtool.m4","m4/ltoptions.m4","m4/ltsugar.m4","m4/ltversion.m4","m4/lt~obsolete.m4",
}|{(folder+"/" if folder else "")+"Makefile.in" for folder in MAKEFILE_DIRS}
BACKUPS={"config.h.in~","configure~","aclocal.m4~"}


def need(ok,msg):
    if not ok:raise ValueError(msg)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_json(path,cap):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size<=cap,"LAME source witness file invalid")
    raw=path.read_bytes()
    def unique(pairs):
        found={}
        for key,value in pairs:
            need(key not in found,"duplicate LAME witness key");found[key]=value
        return found
    obj=json.loads(raw,object_pairs_hook=unique)
    need(raw==policy.canonical(obj),"noncanonical LAME source witness")
    return raw,obj


def pristine_manifest(path=MANIFEST_PATH):
    raw,obj=read_json(path,256*1024)
    need(sha(raw)==MANIFEST_SHA and obj.get("schema")=="windows-lame-svn-pristine-origin-v1"
         and obj.get("public_origin")==ORIGIN and obj.get("revision")==REVISION
         and obj.get("repository_uuid")==UUID and obj.get("proof_run_id")==51901662027
         and obj.get("proof_artifact_id")==17893454459
         and obj.get("proof_artifact_sha256")=="8c111062c06fcfb6ed5909d06744e6346d6c9e2739012b26f7590d3a084b8a98"
         and obj.get("svn_export_archive_sha256")=="20b17c9c546fe69c03f7c33dc5c4f2e07caf871542f452204c231c874455128a",
         "LAME historical pristine source manifest identity")
    rows=obj["selected_pristine_files"];names=set()
    need(len(rows)==493 and sum(r["bytes"] for r in rows)==12576805,"LAME historical pristine inventory")
    for row in rows:
        policy.path_parts(row["path"])
        need(row["path"] not in names and policy.SHA.fullmatch(row["sha256"])
             and type(row["executable"]) is bool and type(row["bytes"]) is int and 0<=row["bytes"]<=policy.MAX_MEMBER,
             "LAME historical source manifest row")
        names.add(row["path"])
    return obj


def instrument_command(stage,dh,command,pins):
    pin=pins["explicit_origin_candidates"][STAGE]
    need(stage==STAGE and pin["origin"]==ORIGIN and pin["svn_revision"]==REVISION
         and dh==pin["download_command_sha256"]==DOWNLOAD_SHA==sha((command+"\n").encode("utf-8")),
         "LAME exact acquisition recipe drift")
    needle="\nautoreconf -i"
    need(command.count(needle)==1,"LAME autotools acquisition boundary drift")
    return command.replace(needle,"\npython3 -B /lame_svn_policy.py snapshot "+dh+needle,1)


def parse_xml(raw):
    need(type(raw) is bytes and len(raw)<=MAX_XML,"invalid LAME SVN XML")
    try:
        text=raw.decode("utf-8",errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid LAME SVN XML UTF-8") from exc
    upper=text.upper()
    need("\0" not in text and "<!DOCTYPE" not in upper and "<!ENTITY" not in upper,
         "invalid LAME SVN XML declaration or entity")
    declaration=re.match(r"^\ufeff?<\?xml\s+([^?]+)\?>",text)
    if declaration:
        encoding=re.search(r"\bencoding\s*=\s*(['\"])([^'\"]+)\1",declaration.group(1),re.IGNORECASE)
        need(encoding is None or encoding.group(2).casefold()=="utf-8","unexpected LAME SVN XML encoding declaration")
    # SVN's local machine XML uses unqualified tags. Reject qualified variants,
    # which could otherwise disguise duplicate identity fields or status entries.
    try:
        doc=ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError("malformed LAME SVN XML") from exc
    need(all(type(node.tag) is str and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*",node.tag)
             for node in doc.iter()),"unexpected LAME SVN XML namespace or tag")
    return doc


def singleton(parent,tag):
    entries=parent.findall(tag)
    need(len(entries)==1,"LAME SVN identity field not singleton")
    return entries[0]


def singleton_text(parent,tag):
    node=singleton(parent,tag)
    need(not list(node) and not node.attrib,"LAME SVN identity field is not plain text")
    return node.text


def check_info(raw):
    doc=parse_xml(raw)
    need(doc.tag=="info" and len(doc)==1,"LAME SVN info entry count")
    entry=singleton(doc,"entry")
    repository=singleton(entry,"repository")
    need(entry.get("kind")=="dir" and entry.get("path")=="." and entry.get("revision")==str(REVISION)
         and singleton_text(entry,"url")==ORIGIN and singleton_text(entry,"relative-url")=="^/trunk/lame"
         and singleton_text(repository,"root")==SVN_ROOT and singleton_text(repository,"uuid")==UUID,
         "LAME SVN repository UUID URL or operative revision drift")


def check_status(raw):
    doc=parse_xml(raw)
    need(doc.tag=="status" and not doc.attrib and len(doc)==1 and not (doc.text or "").strip(),
         "LAME SVN working copy not pristine before autoreconf")
    target=singleton(doc,"target")
    need(target.attrib=={"path":"."} and not list(target)
         and not (target.text or "").strip() and not (target.tail or "").strip(),
         "LAME SVN working copy not pristine before autoreconf")


def local_svn(root,*args):
    # Only local working-copy info/status; no remote operation, credentials or
    # auth cache read. SVN is already required by the original acquisition.
    with tempfile.TemporaryDirectory(prefix="rillframe-lame-svn-info-") as config:
        raw=subprocess.check_output(["svn","--non-interactive","--no-auth-cache","--config-dir",config,*args],
                                    cwd=root,timeout=60)
    need(len(raw)<=MAX_XML,"LAME SVN XML output cap")
    return raw


def observe_file(root,name):
    path=root.joinpath(*policy.path_parts(name))
    for parent in [path.parent,*path.parent.parents]:
        if parent==root:break
        need(stat.S_ISDIR(parent.lstat().st_mode) and not parent.is_symlink(),"LAME source path aliases")
    before=path.lstat()
    need(stat.S_ISREG(before.st_mode) and 0<=before.st_size<=policy.MAX_MEMBER and stat.S_IMODE(before.st_mode)<=0o777,
         "LAME selected source kind/mode/size differs")
    digest=hashlib.sha256();total=0;head=b""
    with path.open("rb") as file:
        while block:=file.read(policy.CHUNK):
            total+=len(block);need(total<=before.st_size,"LAME source grew")
            digest.update(block)
            if not head:head=block[:512]
    need(total==before.st_size and policy.stable_stat(path.lstat())==policy.stable_stat(before),
         "LAME source changed during hash")
    reason="sensitive_name_unreviewed" if policy.secret_name(name) else "nested_archive_unreviewed" if policy.archive_name(name,head) else None
    return {"path":name,"bytes":total,"type":"file","mode":stat.S_IMODE(before.st_mode),"content_sha256":digest.hexdigest(),"link_target":None},reason,head


def pristine_files(root,manifest):
    need((root/".svn").is_dir() and not (root/".svn").is_symlink(),"LAME SVN root missing")
    actual=set();visited=0
    def walkerr(err):raise err
    for directory,dirs,files in os.walk(root,followlinks=False,onerror=walkerr):
        p=Path(directory)
        visited+=len(dirs)+len(files);need(visited<=MAX_ROWS,"LAME pristine inventory cap")
        if p==root:dirs[:]=[name for name in dirs if name!=".svn"]
        for name in dirs:
            child=p/name
            need(child.is_dir() and not child.is_symlink(),"LAME pristine directory alias")
            policy.path_parts(child.relative_to(root).as_posix())
        for name in files:
            child=p/name
            need(child.is_file() and not child.is_symlink(),"LAME pristine non-regular member")
            actual.add(child.relative_to(root).as_posix())
    expected={row["path"]:row for row in manifest["selected_pristine_files"]}
    need(actual==set(expected),"LAME pristine file membership differs from exact historical export")
    for name,old in expected.items():
        row,_,_=observe_file(root,name)
        need(row["content_sha256"]==old["sha256"] and row["bytes"]==old["bytes"]
             and bool(row["mode"]&0o111)==old["executable"],"LAME pristine SVN file differs from verified source projection")
    return len(actual)


def snapshot(root,dh,manifest,*,svn=local_svn):
    root=root.resolve(strict=True)
    need(dh==DOWNLOAD_SHA,"LAME snapshot download command drift")
    check_info(svn(root,"info","--xml","."))
    check_status(svn(root,"status","--xml","--no-ignore","."))
    count=pristine_files(root,manifest)
    return {"schema":"windows-lame-svn-pre-autoreconf-v1","stage":STAGE,
            "download_command_sha256":dh,"public_origin":ORIGIN,"svn_repository_uuid":UUID,
            "svn_revision":REVISION,"pristine_manifest_sha256":MANIFEST_SHA,
            "pristine_files_verified":count}


def snapshot_name(dh):
    need(dh==DOWNLOAD_SHA,"LAME snapshot name")
    return "rillframe-lame-svn-"+dh+".json"


def valid_svn_witness(witness):
    return (witness.get("schema")==SCHEMA and witness.get("status")==STATUS
            and witness.get("stage")==STAGE and witness.get("download_command_sha256")==DOWNLOAD_SHA
            and witness.get("public_origin")==ORIGIN
            and witness.get("svn_repository_uuid")==UUID and witness.get("svn_revision")==REVISION
            and witness.get("pristine_manifest_sha256")==MANIFEST_SHA
            and witness.get("archive_root_relative")=="lame"
            and witness.get("source_rights_reviewed") is False
            and witness.get("complete_corresponding_source_verified") is False
            and witness.get("public_origin_scope_reviewed") is False
            and witness.get("generated_autotools_output_terms_reviewed") is False
            and witness.get("tracked_selection_complete") is False)


def generated_text(root,name,row,reason,head):
    need(reason is None and row["bytes"]<=MAX_GENERATED and b"\0" not in head,"unsafe LAME regenerated source")
    path=root.joinpath(*policy.path_parts(name))
    before=path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_size==row["bytes"],"LAME regenerated output changed kind")
    with path.open("rb") as f:raw=f.read(MAX_GENERATED+1)
    need(policy.stable_stat(path.lstat())==policy.stable_stat(before) and len(raw)==row["bytes"] and sha(raw)==row["content_sha256"] and b"\0" not in raw,
         "LAME regenerated output is not stable text")


def witness(workdir,name,dh,repos,pins,pre,manifest,*,archive_cwd,svn=local_svn):
    workdir=workdir.resolve(strict=True)
    root=workdir/"lame";pin=pins["explicit_origin_candidates"][STAGE]
    need(name==STAGE and dh==pin["download_command_sha256"]==DOWNLOAD_SHA
         and pin["origin"]==ORIGIN and pin["svn_revision"]==REVISION and repos==[]
         and archive_cwd==root and root.resolve(strict=True)==root,"LAME actual TAR cwd or source identity differs")
    expected={row["path"]:row for row in manifest["selected_pristine_files"]}
    need(pre=={"schema":"windows-lame-svn-pre-autoreconf-v1","stage":STAGE,
               "download_command_sha256":dh,"public_origin":ORIGIN,"svn_repository_uuid":UUID,
               "svn_revision":REVISION,"pristine_manifest_sha256":MANIFEST_SHA,
               "pristine_files_verified":len(expected)},"LAME pre-autoreconf source snapshot differs")
    check_info(svn(root,"info","--xml","."))
    selected=[];excluded=[];regenerated=[]
    def add_generated(path,old=None):
        node=root/path
        if not os.path.lexists(node):
            if old is not None:excluded.append({"path":path,"reason":"known_autoreconf_output_missing_after_acquisition"})
            return
        for parent in [node.parent,*node.parent.parents]:
            if parent==root:break
            need(stat.S_ISDIR(parent.lstat().st_mode) and not parent.is_symlink(),"LAME generated path aliases source")
        if node.is_symlink():
            excluded.append({"path":path,"reason":"known_autoreconf_generated_link"});return
        row,reason,head=observe_file(root,path)
        generated_text(root,path,row,reason,head)
        selected.append(row)
        regenerated.append({"path":path,"pristine_sha256":old["sha256"] if old else None,
                            "actual_sha256":row["content_sha256"],"actual_bytes":row["bytes"]})
    for path,old in expected.items():
        node=root/path
        if not os.path.lexists(node) or node.is_symlink():
            need(path in GENERATED,"unexpected LAME tracked source removed or changed to link")
            add_generated(path,old);continue
        row,reason,head=observe_file(root,path)
        if row["content_sha256"]!=old["sha256"] or row["bytes"]!=old["bytes"] or bool(row["mode"]&0o111)!=old["executable"]:
            need(path in GENERATED,"LAME tracked non-generated source changed after autoreconf")
            add_generated(path,old);continue
        if reason:excluded.append({"path":path,"reason":reason})
        else:selected.append(row)
    for path in sorted(GENERATED-set(expected)):add_generated(path)
    for path in sorted(BACKUPS-set(expected)):
        node=root/path
        if os.path.lexists(node):
            need(node.is_file() and not node.is_symlink(),"LAME generated backup kind")
            excluded.append({"path":path,"reason":"known_autoreconf_temporary_backup"})
    cache=root/"autom4te.cache"
    if os.path.lexists(cache):
        need(cache.is_dir() and not cache.is_symlink(),"LAME autom4te cache alias")
        children=list(cache.iterdir());need(len(children)<=64,"LAME generated cache cap")
        for node in children:
            if re.fullmatch(r"requests|(?:output|traces)\.[0-9]{1,2}",node.name):
                need(node.is_file() and not node.is_symlink(),"LAME generated cache member kind")
                excluded.append({"path":"autom4te.cache/"+node.name,"reason":"known_autoreconf_temporary_cache"})
    paths=[row["path"] for row in selected+excluded]
    need(len(paths)==len(set(paths)) and len(paths)<=MAX_ROWS and sum(row["bytes"] for row in selected)<=policy.MAX_BYTES,
         "LAME source selection overlap or cap")
    return {"schema":SCHEMA,"stage":STAGE,"download_command_sha256":dh,
            "status":STATUS,"source_rights_reviewed":False,
            "complete_corresponding_source_verified":False,"public_origin_scope_reviewed":False,
            "public_origin":ORIGIN,"svn_repository_uuid":UUID,"svn_revision":REVISION,
            "pristine_manifest_sha256":MANIFEST_SHA,"archive_root_relative":"lame",
            "selected":sorted(selected,key=lambda r:r["path"]),"excluded":sorted(excluded,key=lambda r:r["path"]),
            "generated_autotools_members":sorted(regenerated,key=lambda r:r["path"]),
            "generated_autotools_output_terms_reviewed":False,"tracked_selection_complete":False,
            "locked_vendor_members_verified":False}


def main(argv):
    if len(argv)==2 and argv[0]=="snapshot":
        dh=argv[1]
        result=snapshot(Path.cwd(),dh,pristine_manifest())
        with (PRE_DIR/snapshot_name(dh)).open("xb") as f:f.write(policy.canonical(result))
    else:raise SystemExit("unsupported LAME SVN source operation")


if __name__=="__main__":
    main(sys.argv[1:])
