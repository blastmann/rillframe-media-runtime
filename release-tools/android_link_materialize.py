"""Exact prior GPL candidate source-archive materialization (private only).

This is not a Git checkout, current candidate producer, or release admission.
No network operation occurs here; the future outer owner supplies a separately
verified exact original official ZIP in an isolated ordinary private directory.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import sys
import tarfile
import zipfile
import gzip,lzma,bz2
import android_link_capture_v2 as C
import android_link_owner as O
import android_link_seed as Seed

# Fixed committed sibling source-inventory implementation, never ambient path.
_ANDROID=Path(__file__).resolve().parents[1]/"android"
sys.path.insert(0,str(_ANDROID))
import source_evidence as S
import source_cache as SC
sys.path.pop(0)

ARTIFACT_BYTES=126884792
MANIFEST_SHA="ffcd007e9b18285c14115183ae37c05934104512be39db345662edaaf5e79444"
# Exact reviewed source-observation digest (not the original artifact hash).
SOURCE_SHA="00d65a8f9030ad366278cf83a62aa01f045b08d64997f790417189b9d8447133"
REVIEW_SHA="88f36a43d0431bc9ebc597a8ff3309e0d39a0583614d319e3db519e1f5d71053"
LOCK_SHA="a092e58f9e5584e0dbd0da5489d494e8d906125d03c5f7e7e15a335bfa5798d2"
MAX_ARCHIVE=128*1024*1024
MAX_SOURCE_TOTAL=2*1024**3
FALSE=C.AUTHORITY

def require(ok,reason):
    if not ok:raise ValueError(reason)

def copy_exact(stream,dest,meta,cap):
    """Exclusive ordinary write and exact bounded streaming byte/hash check."""
    require(type(meta["bytes"]) is int and 0<=meta["bytes"]<=cap,"MATERIAL_SIZE")
    h=hashlib.sha256();total=0
    with dest.open("xb") as f:
        while True:
            b=stream.read(min(1024*1024,meta["bytes"]-total+1))
            if not b:break
            total+=len(b);require(total<=meta["bytes"],"MATERIAL_GROWTH")
            h.update(b);f.write(b)
    require(total==meta["bytes"] and h.hexdigest()==meta["sha256"],"MATERIAL_DIGEST")

def member(z,name,cap):
    i=z.getinfo(name)
    mode=(i.external_attr>>16)&0xffff
    require(not i.is_dir() and (not mode or stat.S_IFMT(mode) in (0,stat.S_IFREG)) and
            0<i.file_size<=cap and 0<i.compress_size<=cap,"MATERIAL_ZIP_MEMBER")
    return i

def read_member(z,name,cap):
    i=member(z,name,cap)
    with z.open(i) as f:b=f.read(i.file_size+1)
    require(len(b)==i.file_size,"MATERIAL_ZIP_LENGTH")
    return b

def source_map(lock,projection):
    require(C.digest(lock)["sha256"]==LOCK_SHA,"MATERIAL_LOCK")
    rows=SC.source_lock(lock)
    by_group={v["group"]:(k,v) for k,v in projection["archives"].items()}
    require(len(rows)==len(by_group)==16 and {n for n,p,u in rows}==set(by_group),"MATERIAL_GROUPS")
    result=[]
    for n,p,u in rows:
        a,m=by_group[n]
        require(m["declaredPin"]==p and a==(n+".tar.gz" if u.endswith(".git") else u.rsplit("/",1)[1]),
                "MATERIAL_LOCK_GROUP")
        result.append((n,p,u,a,m))
    return result

def normalized_name(name,strip_root,root):
    require(not name.startswith("/"),"MATERIAL_TAR_PATH")
    if name.startswith("./"):name=name[2:]
    name=name.rstrip("/")
    if name in ("","."):return None,root
    name=S.path_name(name)
    if strip_root:
        top,sep,rest=name.partition("/")
        if root is None:root=top
        require(top==root,"MATERIAL_TAR_ROOT")
        return S.path_name(rest) if sep else None,root
    return name,root

def extract_verified(archive,dest,expected_tree,strip_root,deferred):
    """Re-use actual producer's bounded TAR inventory/graph, then reconstruct
    only its exact files/directories/safe symlinks. Hardlinks become exact
    independent ordinary copies; no TAR special node or Git state restored."""
    require(not dest.exists() and not dest.is_symlink(),"MATERIAL_DEST_EXISTS")
    pin=C.digest(archive,MAX_ARCHIVE)
    rows=S.tar_inventory(archive,strip_root,deferred)
    require(S.inventory_summary(rows)==expected_tree,"MATERIAL_TREE_PIN")
    dest.mkdir(mode=0o700)
    for path,row in sorted(rows.items(),key=lambda x:(x[0].count("/"),x[0])):
        if row["kind"]=="directory":(dest/path).mkdir(mode=0o700)
    opener=next((f for suffix,f in ((".tar.gz",gzip.open),(".tar.xz",lzma.open),(".tar.bz2",bz2.open)) if archive.name.endswith(suffix)),None)
    require(opener is not None,"MATERIAL_COMPRESSION")
    root=None;seen=set();hard={};symlinks=set();entries=0
    with opener(archive,"rb") as raw,tarfile.open(fileobj=S.LimitedRead(raw),mode="r|") as t:
        for item in t:
            entries+=1;require(entries<=S.MAX_ENTRIES,"MATERIAL_TAR_COUNT")
            n,root=normalized_name(item.name,strip_root,root)
            if n is None:
                require(item.isdir(),"MATERIAL_TAR_ROOT");continue
            require(n in rows and n not in seen,"MATERIAL_TAR_MEMBER")
            seen.add(n);row=rows[n];path=dest/n
            if item.isdir():require(row["kind"]=="directory","MATERIAL_TAR_TYPE")
            elif item.issym():
                require(row=={"kind":"symlink","target":item.linkname},"MATERIAL_TAR_LINK");symlinks.add(n)
            elif item.islnk():
                target,root=normalized_name(item.linkname,strip_root,root)
                require(row["kind"]=="file" and target in rows and rows[target]==row,"MATERIAL_HARDLINK")
                hard[n]=target
            else:
                require(item.isfile() and not item.issparse() and row["kind"]=="file" and
                        item.size==row["bytes"] and bool(item.mode&0o111)==row["executable"],"MATERIAL_TAR_TYPE")
                with t.extractfile(item) as f:copy_exact(f,path,row,S.MAX_FILE)
                path.chmod(0o700 if row["executable"] else 0o600)
    require(set(n for n,r in rows.items() if r["kind"]!="directory")<=seen,"MATERIAL_TAR_MISSING")
    for n,target in hard.items():
        require(target not in hard and target not in symlinks,"MATERIAL_HARDLINK")
        source=dest/target;row=rows[n]
        with source.open("rb") as f:copy_exact(f,dest/n,row,S.MAX_FILE)
        (dest/n).chmod(0o700 if row["executable"] else 0o600)
    for n in symlinks:os.symlink(rows[n]["target"],dest/n)
    require(S.directory_inventory(dest,deferred)==rows,"MATERIAL_EXTRACTED_TREE")
    require(C.digest(archive,MAX_ARCHIVE)==pin,"MATERIAL_ARCHIVE_CHANGED")
    return S.inventory_summary(rows)

def materialize(zip_path,review_path,lock,private,work):
    """Actual exact seed only. No source download or executable work."""
    require(sys.platform=="linux","MATERIAL_LINUX_ONLY")
    private=O.private_dir(private);work=O.private_dir(work);O.disjoint(private,work)
    require(not any(private.iterdir()) and not any(work.iterdir()),"MATERIAL_NOT_FRESH")
    pin=C.digest(zip_path)
    require(pin=={"bytes":ARTIFACT_BYTES,"sha256":O.GPL_SEED["seedArtifactSha256"]},"MATERIAL_ARTIFACT_PIN")
    review=C.canonical(review_path);rmeta=C.digest(review,1024*1024)
    require(rmeta["sha256"]==REVIEW_SHA,"MATERIAL_REVIEW_PIN")
    with review.open("rb") as f:review_raw=f.read(rmeta["bytes"]+1)
    archives=private/"archives";archives.mkdir(mode=0o700)
    stage=private/"stage";stage.mkdir(mode=0o700)
    results=[];total=0
    with zipfile.ZipFile(zip_path) as z:
        names=z.namelist();require(len(names)==len(set(names))<=256,"MATERIAL_ZIP_CENSUS")
        projection=Seed.bind(read_member(z,"build/fresh-candidate.json",1024*1024),
            read_member(z,"build/source-evidence.json",1024*1024),review_raw,
            manifest_sha=MANIFEST_SHA,source_sha=SOURCE_SHA,receipt_sha=REVIEW_SHA,
            run_id=O.GPL_SEED["seedRunId"],head=O.GPL_SEED["seedRecipeRevision"],
            artifact_id=O.GPL_SEED["seedArtifactId"],artifact_sha=O.GPL_SEED["seedArtifactSha256"],profile="gpl")
        raw=(json.dumps(projection,sort_keys=True,separators=(",",":"))+"\n").encode()
        require(hashlib.sha256(raw).hexdigest()==O.GPL_SEED["seedMetadataSha256"],"MATERIAL_SEED_METADATA")
        with (private/"seed-metadata.json").open("xb") as f:f.write(raw)
        groups=source_map(lock,projection)
        require({n for n in names if n.startswith("sources/") and not n.endswith("/")}==
                {"sources/"+a for _,_,_,a,_ in groups},"MATERIAL_SOURCE_CENSUS")
        for name,pin_id,url,a,m in groups:
            info=member(z,"sources/"+a,MAX_ARCHIVE)
            require(info.file_size==m["bytes"],"MATERIAL_ARCHIVE_SIZE")
            archive=archives/a
            with z.open(info) as f:copy_exact(f,archive,m,MAX_ARCHIVE)
            deferred=S.deferred_jni_policy(name,pin_id,url) is not None
            tree=extract_verified(archive,stage/name,m["tree"],not url.endswith(".git"),deferred)
            total+=tree["payloadBytes"];require(total<=MAX_SOURCE_TOTAL,"MATERIAL_TOTAL")
            results.append({"group":name,"archive":a,"archiveBytes":m["bytes"],
                            "archiveSha256":m["sha256"],"tree":tree})
    require(C.digest(zip_path)==pin and C.digest(review,1024*1024)==rmeta,"MATERIAL_SUBJECT_CHANGED")
    # Assemble exact existing upstream build roots only after each isolated
    # extracted original tree has matched. Never invent Git state or merge.
    for name in ("mpv-android","gas-preprocessor"):
        (stage/name).rename(work/name)
    deps=work/"mpv-android/buildscripts/deps"
    require(C.canonical(deps.parent)==deps.parent,"MATERIAL_BUILD_ROOT")
    deps.mkdir(mode=0o700,exist_ok=False)
    for name,_,_,_,_ in groups:
        if name not in ("mpv-android","gas-preprocessor"):
            (stage/name).rename(deps/name)
    require(not any(stage.iterdir()),"MATERIAL_STAGE_REMAINDER")
    result={"schema":"android-private-gpl-source-materialization-v1",
            "artifactId":O.GPL_SEED["seedArtifactId"],"artifactSha256":pin["sha256"],
            "seedMetadataSha256":O.GPL_SEED["seedMetadataSha256"],"groups":results,
            "totalOriginalPayloadBytes":total,"archiveBytesReverified":True,
            "extractionVerified":True,"originalGitReceiptHistoricalOnly":True,
            "newGitCheckoutVerified":False,"noticeCompletenessVerified":False,**FALSE}
    C.write_json(private/"materialization.json",result)
    return result
