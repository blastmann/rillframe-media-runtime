"""Materialize the full pinned zlib Git blob tree, never an export projection."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from staged_source_manifest import path_parts, canonical_json

COMMIT = "3a4e51569cbdf19726935cd308e69d395d051935"
TREE = "ae63bca03b80a7bcaad0afb79200836811328fc6"
REPO = "https://github.com/madler/zlib.git"
MAX_BLOBS = 1024
MAX_BYTES = 16 * 1024 * 1024
MAX_TREE = 1024 * 1024
HEX = re.compile(rb"[0-9a-f]{40}")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def parse_tree(data):
    need(type(data) is bytes and 0 < len(data) <= MAX_TREE and data.endswith(b"\0"), "Git tree bound")
    rows = data[:-1].split(b"\0")
    need(0 < len(rows) <= MAX_BLOBS, "Git blob count")
    result = []
    names = set()
    for row in rows:
        head, sep, path = row.partition(b"\t")
        fields = head.split(b" ")
        need(sep and len(fields)==3 and fields[0] in (b"100644",b"100755")
             and fields[1]==b"blob" and HEX.fullmatch(fields[2]), "Git special mode/non-blob refused")
        name = path.decode("utf-8", errors="strict")
        path_parts("sources/zlib/"+name)
        need(name not in names, "Duplicate Git path")
        names.add(name)
        result.append((name,fields[0].decode(),fields[2].decode()))
    need(all(not any("/".join(n.split("/")[:i]) in names for i in range(1,len(n.split("/")))) for n in names), "Conflicting Git path")
    return result


def git(repo, *args, limit=MAX_TREE):
    # Only an explicitly owned, already fetched proof scratch repo is used.
    output = subprocess.check_output(["git","-C",str(repo),*args], timeout=90)
    need(len(output)<=limit, "Git metadata output bound")
    return output


def materialize(repo, destination):
    need(git(repo,"rev-parse",COMMIT).strip().decode()==COMMIT
         and git(repo,"rev-parse",COMMIT+"^{tree}").strip().decode()==TREE,
         "Pinned zlib commit/tree mismatch")
    rows = parse_tree(git(repo,"ls-tree","-rz","--full-tree",TREE))
    total = 0
    receipt = []
    # Prevalidate all declared file sizes before opening payload objects.
    sizes = {}
    for _,_,oid in rows:
        if oid not in sizes:
            size = int(git(repo,"cat-file","-s",oid,limit=64).strip())
            need(0<=size<=MAX_BYTES, "Git blob size")
            sizes[oid] = size
    for _,_,oid in rows:
        total += sizes[oid]
        need(total<=MAX_BYTES,"Full Git payload bound")
    destination.mkdir(exist_ok=False)
    for name,mode,oid in rows:
        raw = git(repo,"cat-file","blob",oid,limit=sizes[oid])
        need(len(raw)==sizes[oid] and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==oid,
             "Git blob content identity mismatch")
        path = destination/name
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
        path.chmod(0o755 if mode=="100755" else 0o644)
        receipt.append({"path":name,"git_mode":mode,"git_blob":oid,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()})
    return {"schema":"zlib-full-git-blob-tree-v1","repository":REPO,"commit":COMMIT,"tree":TREE,
            "tracked_blob_count":len(rows),"tracked_file_bytes":total,"files":receipt,
            "all_required_inputs_verified":False,"historical_binary_correspondence_verified":False,
            "relink_verified":False,"release_authorized":False}


def main():
    if len(sys.argv)!=3:
        return 2
    try:
        result=materialize(Path(sys.argv[1]),Path(sys.argv[2]))
        sys.stdout.buffer.write(canonical_json(result))
    except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):
        print("zlib_full_git_tree_refused",file=sys.stderr)
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
