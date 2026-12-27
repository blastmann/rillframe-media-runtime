"""Public ordinary-Git source selection, not corresponding-source or rights approval.

Bound only the historical exact public recipe/commit/tree cohort. The other
acquisition strategies require explicit source-policy implementations. No
untracked file or unknown nested archive becomes selectable merely by being
present in a source-cache TAR. No Git admin content or remote credentials read.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tomllib

SCHEMA="windows-public-ordinary-git-source-witness-v1"
MAX_FILES=100_000
MAX_BYTES=2*1024**3
MAX_MEMBER=256*1024**2
CHUNK=1024**2
SHA=re.compile(r"[0-9a-f]{64}\Z")
ARCHIVE_SUFFIX=(".zip",".tar",".tgz",".tar.gz",".tar.xz",".tar.bz2",".7z",".rar",".jar",".crate",".xz",".gz",".bz2",".zst")
SECRET_NAMES={".netrc",".npmrc","id_rsa","id_ed25519","credentials","credentials.json","secrets.json",".gitconfig"}


def need(ok,msg):
    if not ok:raise ValueError(msg)


def canonical(value):
    return (json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")


def public_pins(path):
    data=json.loads(path.read_bytes())
    need(data.get("schema")=="windows-public-ordinary-git-origin-pins-v1" and data.get("historical_run_id")==52050678436
         and data.get("metadata_artifact_sha256")=="4bd4776fbb5cf2e3d8379742d70907b9a5433fed0f4342acb525eb1276d857ba"
         and data.get("upstream_recipe_commit")=="a205323295fe2ab7b3b7c459c73cd5b025fdce48"
         and len(data.get("ordinary_git",{}))==58 and len(data.get("unresolved_stages",{}))==32
         and data.get("public_origin_scope_reviewed") is False and data.get("distribution_rights_reviewed") is False,
         "unexpected ordinary public origin pin set")
    return data


def path_parts(name):
    need(type(name) is str and bool(name) and not name.startswith("/") and "\\" not in name and not re.match(r"^[A-Za-z]:",name)
         and not any(ord(c)<32 or ord(c)==127 for c in name),"unsafe public Git path")
    parts=name.split("/")
    need(all(x not in ("",".","..") and x.casefold() not in (".git",".hg",".svn") for x in parts),"public Git administrative or aliased path")
    return parts


def secret_name(name):
    parts=path_parts(name)
    return any(x.casefold() in SECRET_NAMES or x.casefold()==".env" or x.casefold().startswith(".env.") for x in parts)


def archive_name(name,head):
    return name.casefold().endswith(ARCHIVE_SUFFIX) or head.startswith((b"PK\x03\x04",b"PK\x05\x06",b"PK\x07\x08",b"\x1f\x8b",b"\xfd7zXZ\x00",b"7z\xbc\xaf\x27\x1c",b"Rar!",b"BZh",b"\x28\xb5\x2f\xfd")) or head[257:262]==b"ustar"


def stable_stat(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def tracked_record(root,name,mode,oid):
    parts=path_parts(name);path=root.joinpath(*parts)
    for parent in [path.parent,*path.parent.parents]:
        if parent==root:break
        need(stat.S_ISDIR(parent.lstat().st_mode) and not parent.is_symlink(),"tracked source path traverses link")
    st=path.lstat();actual_mode=stat.S_IMODE(st.st_mode)
    need(actual_mode<=0o777,"tracked source special mode")
    if mode=="120000":
        need(stat.S_ISLNK(st.st_mode),"tracked symlink changed type")
        target=os.readlink(path);raw=target.encode("utf-8",errors="strict")
        actual=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
        need(actual==oid,"tracked symlink blob changed")
        return {"path":name,"type":"symlink","mode":actual_mode,"bytes":0,"content_sha256":None,"link_target":target},None
    need(mode in ("100644","100755") and stat.S_ISREG(st.st_mode) and bool(st.st_mode&0o111)==(mode=="100755"),"tracked regular source mode changed")
    size=st.st_size;need(0<=size<=MAX_MEMBER,"tracked source member cap")
    raw_sha=hashlib.sha256();git_sha=hashlib.sha1(b"blob "+str(size).encode()+b"\0");total=0;head=b""
    with path.open("rb") as stream:
        while block:=stream.read(CHUNK):
            total+=len(block);need(total<=size,"tracked source grew")
            raw_sha.update(block);git_sha.update(block)
            if not head:head=block[:512]
    need(total==size and git_sha.hexdigest()==oid and stable_stat(path.lstat())==stable_stat(st),"tracked Git blob differs from checkout")
    reason="sensitive_name_unreviewed" if secret_name(name) else "nested_archive_unreviewed" if archive_name(name,head) else None
    return {"path":name,"type":"file","mode":actual_mode,"bytes":size,"content_sha256":raw_sha.hexdigest(),"link_target":None},reason


def generated_record(root,name,expected_sha):
    parts=path_parts(name);path=root.joinpath(*parts)
    for parent in [path.parent,*path.parent.parents]:
        if parent==root:break
        need(stat.S_ISDIR(parent.lstat().st_mode) and not parent.is_symlink(),"generated source path traverses link")
    st=path.lstat();need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)<=0o777 and st.st_size<=MAX_MEMBER,"unapproved generated source file kind or cap")
    total=0;digest=hashlib.sha256();head=b""
    with path.open("rb") as f:
        while block:=f.read(CHUNK):
            total+=len(block);need(total<=st.st_size,"generated source grew");digest.update(block)
            if not head:head=block[:512]
    need(total==st.st_size and digest.hexdigest()==expected_sha and stable_stat(path.lstat())==stable_stat(st),"generated source checksum changed")
    reason="sensitive_name_unreviewed" if secret_name(name) else "nested_archive_unreviewed" if archive_name(name,head) else None
    return {"path":name,"type":"file","mode":stat.S_IMODE(st.st_mode),"bytes":total,"content_sha256":expected_sha,"link_target":None},reason


def vendor_rows(root,rust,pin):
    expected=pin["vendor_receipt"]
    for key in ("source_commit","effective_lock_sha256","tracked_lock_git_blob","tracked_lock_sha256"):
        need(rust.get(key)==expected[key],"vendor source/lock identity drift")
    for key in ("registry_inventory_sha256","registry_packages","vendor_config_sha256","vendor_members","vendor_payload_bytes"):
        need(rust["vendor"].get(key)==expected["vendor"][key],"vendor observed registry/file inventory drift")
    lock_raw=(root/"Cargo.lock").read_bytes();need(hashlib.sha256(lock_raw).hexdigest()==rust["effective_lock_sha256"],"vendor effective lock digest")
    packages=tomllib.loads(lock_raw.decode("utf-8"))["package"]
    names={f"{p['name']}-{p['version']}":p["checksum"] for p in packages if p.get("source")=="registry+https://github.com/rust-lang/crates.io-index"}
    need(len(names)==rust["vendor"]["registry_packages"] and set(names)=={x.name for x in (root/"vendor").iterdir()},"fixed vendor registry package set")
    yield generated_record(root,".cargo/config.toml",rust["vendor"]["vendor_config_sha256"])
    for dirname,pin_digest in sorted(names.items()):
        need(re.fullmatch(r"[A-Za-z0-9_.+\-]+",dirname) and SHA.fullmatch(pin_digest),"vendor package identity")
        prefix="vendor/"+dirname+"/";checksum_name=prefix+".cargo-checksum.json"
        checksum_raw=(root/checksum_name).read_bytes();checksum=json.loads(checksum_raw)
        need(checksum.get("package")==pin_digest and isinstance(checksum.get("files"),dict),"vendor source registry checksum")
        yield generated_record(root,checksum_name,hashlib.sha256(checksum_raw).hexdigest())
        for name,digest in sorted(checksum["files"].items()):
            path_parts(name);need(SHA.fullmatch(digest),"vendor source member digest")
            yield generated_record(root,prefix+name,digest)


def witness(root,name,dh,repos,pins,rust=None):
    base={"schema":SCHEMA,"stage":name,"download_command_sha256":dh,"source_rights_reviewed":False,
          "complete_corresponding_source_verified":False,"public_origin_scope_reviewed":False}
    pin=pins["ordinary_git"].get(name);vendor=False
    if pin is None and name=="50-rav1e":
        pin=pins["explicit_origin_candidates"][name];vendor=True
    if pin is None:
        need(name in pins["unresolved_stages"],"unexpected source stage outside reviewed cohort")
        return {**base,"status":"UNRESOLVED_SOURCE_ACQUISITION","selected":[],"excluded":[],"tracked_selection_complete":False}
    need(dh==pin["download_command_sha256"] and repos==[pin["git_repository"]] and pin["git_repository"].get("gitlink_count",0)==0,"public origin pinned Git source drift or unresolved Gitlinks")
    need(pin["public_origin"].startswith("https://") and "@" not in pin["public_origin"] and "?" not in pin["public_origin"],"public origin URL scope")
    listing=subprocess.check_output(["git","-c","core.hooksPath="+os.devnull,"-C",str(root),"ls-tree","-r","-z","--full-tree",pin["git_repository"]["commit"]],timeout=60)
    need(len(listing)<=16*1024**2 and hashlib.sha256(listing).hexdigest()==pin["git_repository"]["git_tree_listing_sha256"],"pinned public Git tree listing drift")
    selected=[];excluded=[];total=0;seen=set()
    def add(row,reason):
        nonlocal total
        path=row["path"];need(path not in seen and len(seen)<MAX_FILES,"duplicate or excessive source witness membership")
        seen.add(path);total+=row["bytes"];need(total<=MAX_BYTES,"tracked Git source byte cap")
        if secret_name(path):reason="sensitive_name_unreviewed"
        if reason:excluded.append({"path":path,"reason":reason})
        else:selected.append(row)
    for line in listing.split(b"\0"):
        if not line:continue
        meta,sep,path=line.partition(b"\t");need(bool(sep),"Git tree row")
        mode,kind,oid=meta.decode("ascii").split(" ");name_text=path.decode("utf-8",errors="strict")
        need(kind=="blob" and re.fullmatch(r"[0-9a-f]{40}",oid),"ordinary Git source membership drift")
        if vendor and name_text=="Cargo.lock":
            need(rust is not None and oid==rust["tracked_lock_git_blob"],"vendor source tracked lock blob")
            add(*generated_record(root,name_text,rust["effective_lock_sha256"]))
        else:add(*tracked_record(root,name_text,mode,oid))
    if vendor:
        need(rust is not None,"missing reviewed vendor observation")
        for row,reason in vendor_rows(root,rust,pin):add(row,reason)
    else:need(rust is None,"unexpected vendor input in ordinary Git cohort")
    need(bool(selected) and len(seen)==len(selected)+len(excluded),"empty ordinary Git source selection")
    return {**base,"status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION","public_origin":pin["public_origin"],"git_repository":pin["git_repository"],
            "selected":sorted(selected,key=lambda r:r["path"]),"excluded":sorted(excluded,key=lambda r:r["path"]),"tracked_selection_complete":not excluded,
            "locked_vendor_members_verified":vendor}
