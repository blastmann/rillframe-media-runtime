"""Exact public glib proxy-libintl wrap archive -> retained extracted members."""

from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import stat
import tarfile

import public_source_policy as policy

STAGE = "10-glib"
WRAP = "subprojects/proxy-libintl.wrap"
CACHE = "subprojects/packagecache/proxy-libintl-0.5.tar.gz"
PREFIX = "subprojects/proxy-libintl-0.5"
ARCHIVE_ROOT = "proxy-libintl-0.5"
MESON_MARKER = ".meson-subproject-wrap-hash.txt"
MESON_LOCK = "subprojects/.wraplock"
FILES = {"COPYING", "README.md", "libintl.c", "libintl.h", "meson.build"}
MAX_ARCHIVE = 1024 * 1024
MAX_MEMBER = 256 * 1024
MAX_PAYLOAD = 512 * 1024


def need(ok,msg):
    if not ok:
        raise ValueError(msg)


def ordinary_path(root, relative):
    p=root
    parts=policy.path_parts(relative)
    for part in parts[:-1]:
        p=p/part
        need(stat.S_ISDIR(p.lstat().st_mode) and not p.is_symlink(), "glib wrap path traverses link")
    p=p/parts[-1]
    st=p.lstat()
    need(stat.S_ISREG(st.st_mode) and not p.is_symlink(), "glib wrap path is not an ordinary file")
    return p,st


def read_ordinary(root, relative, max_bytes):
    p, before=ordinary_path(root,relative)
    need(before.st_size<=max_bytes,"glib wrap input exceeds cap")
    with p.open("rb") as f:
        raw=f.read(max_bytes+1)
    need(len(raw)==before.st_size and policy.stable_stat(p.lstat())==policy.stable_stat(before),
         "glib wrap input changed")
    return raw


def verify(root, pin):
    """Verify actual same-acquisition cache archive and installed wrap files.

    The downloaded archive itself is excluded once its independently pinned
    contents are verified against extracted source. The actual source set has
    exactly five regular files, with no archive, symlink or hidden payload.
    """
    root=root.resolve(strict=True)
    wrap=read_ordinary(root,WRAP,MAX_MEMBER)
    need(hashlib.sha1(b"blob "+str(len(wrap)).encode()+b"\0"+wrap).hexdigest()==pin["wrap_git_blob"],
         "glib wrap Git blob drift")
    compressed=read_ordinary(root,CACHE,MAX_ARCHIVE)
    digest=hashlib.sha256(compressed).hexdigest()
    need(digest==pin["wrap_source_sha256"],"glib wrap archive checksum drift")
    members={}
    seen_dirs=0
    total=0
    with tarfile.open(fileobj=io.BytesIO(compressed),mode="r:gz") as archive:
        for item in archive:
            if item.name==ARCHIVE_ROOT:
                need(item.isdir() and not item.linkname and seen_dirs==0,"glib wrap root drift")
                seen_dirs+=1
                continue
            lead=ARCHIVE_ROOT+"/"
            need(item.name.startswith(lead) and item.name[len(lead):] in FILES
                 and item.isfile() and not item.linkname and not item.issparse()
                 and 0<=item.size<=MAX_MEMBER and 0<=item.mode<=0o777,
                 "unknown or unsafe glib wrap archive member")
            name=item.name[len(lead):]
            need(name not in members,"duplicate glib wrap source member")
            total+=item.size
            need(total<=MAX_PAYLOAD,"glib wrap source payload cap")
            with archive.extractfile(item) as src:
                raw=src.read(MAX_MEMBER+1)
            need(len(raw)==item.size and not policy.archive_name(name,raw[:512]),"nested or changed glib wrap source member")
            members[name]=(hashlib.sha256(raw).hexdigest(),item.mode)
    need(seen_dirs==1 and set(members)==FILES,"glib wrap source membership differs")
    extracted_root=root/PREFIX
    for node in (root/"subprojects",extracted_root):
        need(stat.S_ISDIR(node.lstat().st_mode) and not node.is_symlink(),"glib wrap extracted root aliases")
    # Meson writes an exact SHA-256 of the UTF-8 wrap text plus LF after
    # resolving this subproject, independently of the pinned upstream TAR.
    # This is acquisition metadata, not proxy-libintl source. Never export it.
    names={item.name for item in extracted_root.iterdir()}
    need(names in (FILES, FILES|{MESON_MARKER}),"unexpected extracted glib wrap payload")
    omitted=[{"path":CACHE,"reason":"verified_wrap_archive_members_selected"}]
    regenerated=[]
    if MESON_MARKER in names:
        marker_path=PREFIX+"/"+MESON_MARKER
        marker=read_ordinary(root,marker_path,65)
        wrap_text=wrap.decode("utf-8").replace("\r\n","\n").replace("\r","\n")
        expected=(hashlib.sha256(wrap_text.encode("utf-8")).hexdigest()+"\n").encode("ascii")
        need(marker==expected,"glib Meson wrap marker checksum drift")
        marker_digest=hashlib.sha256(marker).hexdigest()
        record,reason=policy.generated_record(root,marker_path,marker_digest)
        need(reason is None and record["mode"]&0o111==0,"glib Meson wrap marker mode/disposition drift")
        regenerated.append(record)
        omitted.append({"path":marker_path,"reason":"verified_meson_wrap_hash_marker",
                        "content_sha256":marker_digest})
    locks=[]
    if os.path.lexists(root/MESON_LOCK):
        # Meson 1.12.1 DirectoryLock opens .wraplock with w+ then closes it
        # without removal. Accept only an actual empty ordinary lock file.
        need(read_ordinary(root,MESON_LOCK,0)==b"","nonempty Meson directory lock")
        lock_digest=hashlib.sha256(b"").hexdigest()
        record,reason=policy.generated_record(root,MESON_LOCK,lock_digest)
        need(reason is None and record["mode"]&0o111==0,"Meson directory lock mode/disposition drift")
        locks.append(record)
        omitted.append({"path":MESON_LOCK,"reason":"verified_meson_directory_lock","content_sha256":lock_digest})
    selected=[]
    for name,(checksum,mode) in sorted(members.items()):
        path=PREFIX+"/"+name
        row,reason=policy.generated_record(root,path,checksum)
        need(reason is None and bool(row["mode"]&0o111)==bool(mode&0o111),
             "glib extracted member mode or disposition drift")
        selected.append(row)
    return {"selected":selected,
            "excluded":omitted,"verified_meson_wrap_markers":regenerated,"verified_meson_wrap_lock":locks,
            "wrap_origin":pin["wrap_source_url"],"wrap_git_blob":pin["wrap_git_blob"],
            "wrap_archive_sha256":digest,"wrap_archive_bytes":len(compressed)}


def combine(base, evidence):
    """Combine independently verified recursive Git selection with wrap files."""
    need(base["stage"]==STAGE and base["status"]=="PINNED_PUBLIC_GIT_TRACKED_SELECTION"
         and base["complete_corresponding_source_verified"] is False
         and base["source_rights_reviewed"] is False,"glib recursive Git witness identity")
    selected=base["selected"]+evidence["selected"]
    excluded=base["excluded"]+evidence["excluded"]
    paths=[row["path"] for row in selected+excluded]
    need(len(paths)==len(set(paths)) and len(paths)<=policy.MAX_FILES
         and sum(row["bytes"] for row in selected)<=policy.MAX_BYTES,"glib wrap selection conflicts")
    return {**base,
            "selected":sorted(selected,key=lambda x:x["path"]),
            "excluded":sorted(excluded,key=lambda x:x["path"]),
            "verified_meson_wrap_markers":evidence["verified_meson_wrap_markers"],
            "verified_meson_wrap_lock":evidence["verified_meson_wrap_lock"],
            "wrap_origin":evidence["wrap_origin"],"wrap_git_blob":evidence["wrap_git_blob"],
            "wrap_archive_sha256":evidence["wrap_archive_sha256"],
            "wrap_archive_bytes":evidence["wrap_archive_bytes"]}
