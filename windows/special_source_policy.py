"""Acquire exact pinned source before reviewed Git metadata removal.

This deliberately covers only the AMF and libiconv/gnulib acquisition recipes.
The acquisition command is hash-checked *before* adding a witness call; the
original pruning command and actual build cache stay unchanged. No Git admin
files are selected. The witness contains only hashes and public paths and is
bound to the retained files again after acquisition.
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

import public_source_policy as policy

AMF = "50-amf"
ICONV = "20-libiconv"
PIN_FILE = Path("/public-source-origin-pins.json")
PRE_DIR = Path("/dldir")
HEX = re.compile(r"[0-9a-f]{40}\Z")
ICONV_COMMIT = "71d2eed23e94264abb1fff81a2caedff0a6ce170"
SPECIAL = {
    AMF: ("rm -rf .git Thirdparty", ".", ".git"),
    ICONV: ("rm -rf gnulib/.git", "gnulib", "gnulib/.git"),
}


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def command_hash(command):
    # Upstream download.sh hashes a bash here-string of the original STG.
    return sha((command + "\n").encode("utf-8"))


def instrument_command(stage, dh, command, helper_path="/special_source_policy.py", pins=None):
    """Called only after original download-command hash/cache name is derived."""
    if stage=="50-libmp3lame":
        import lame_svn_policy as lame
        pins = policy.public_pins(PIN_FILE) if pins is None else pins
        return lame.instrument_command(stage,dh,command,pins)
    if stage not in SPECIAL:
        return command
    pins = policy.public_pins(PIN_FILE) if pins is None else pins
    pin = pins["explicit_origin_candidates"][stage]
    needle, relative, _ = SPECIAL[stage]
    need(dh == pin["download_command_sha256"] == command_hash(command),
         "special acquisition command differs from reviewed pin")
    need(command.count(needle) == 1 and helper_path == "/special_source_policy.py",
         "special acquisition deletion boundary differs")
    prefix = f"python3 -B {helper_path} snapshot {stage} {dh} {relative}"
    return command.replace(needle, prefix + " && " + needle, 1)


def snapshot_name(stage, dh):
    need(stage in SPECIAL and policy.SHA.fullmatch(dh), "special snapshot identity")
    return f"rillframe-special-source-{stage}_{dh}.json"


def git_bytes(root, *args):
    return subprocess.check_output(
        ["git", "-c", "core.hooksPath=" + os.devnull, "-C", str(root), *args],
        timeout=120,
    )


def identity(root, commit, *, tree=None, relative="."):
    root = root.resolve(strict=True)
    dot = root / ".git"
    need(dot.exists() and not dot.is_symlink(), "special checkout lacks ordinary Git administration")
    gitdir = Path(git_bytes(root, "rev-parse", "--absolute-git-dir").decode().strip()).resolve(strict=True)
    need(gitdir.is_relative_to(root), "special Git directory escaped checkout")
    actual = git_bytes(root, "rev-parse", "HEAD").decode().strip()
    found_tree = git_bytes(root, "rev-parse", "HEAD^{tree}").decode().strip()
    body = git_bytes(root, "cat-file", "commit", actual)
    need(HEX.fullmatch(commit) and actual == commit and HEX.fullmatch(found_tree)
         and (tree is None or tree == found_tree)
         and body.startswith(b"tree " + found_tree.encode("ascii") + b"\n")
         and hashlib.sha1(b"commit " + str(len(body)).encode() + b"\0" + body).hexdigest() == commit,
         "special public Git commit/tree drift")
    listing = git_bytes(root, "ls-tree", "-r", "-z", "--full-tree", commit)
    need(len(listing) <= 16 * 1024**2, "special Git tree row cap")
    repo = {"relative_repository": relative, "commit": commit, "tree": found_tree,
            "raw_commit_sha256": sha(body), "git_tree_listing_sha256": sha(listing),
            "gitlink_count": sum(row.startswith(b"160000 commit ") for row in listing.split(b"\0"))}
    return repo, listing


def selection(root, commit, *, tree=None, prefix="", removed=None, checkout_stage=None, checkout_origin=None):
    """Derive only exact tracked retained members; prefix applies to archive paths."""
    repo, listing = identity(root, commit, tree=tree, relative=prefix or ".")
    need((checkout_stage is None)==(checkout_origin is None),"incomplete special pinned checkout transform identity")
    checkout_files=None
    if checkout_stage is not None:
        checkout_files=policy.pinned_checkout_scope(root,checkout_stage,prefix or ".",checkout_origin,commit,
                                                   policy.pinned_checkout_entries(listing))
        need(checkout_files is not None,"unreviewed special checkout transform stage/root")
    selected, excluded, seen = [], [], set()
    total = 0
    for line in listing.split(b"\0"):
        if not line:
            continue
        meta, sep, raw_name = line.partition(b"\t")
        need(bool(sep), "malformed special Git row")
        mode, kind, oid = meta.decode("ascii").split(" ")
        name = raw_name.decode("utf-8", errors="strict")
        policy.path_parts(name)
        path = prefix + "/" + name if prefix else name
        need(path not in seen and len(seen) < policy.MAX_FILES and HEX.fullmatch(oid),
             "duplicate or excessive special Git membership")
        seen.add(path)
        if removed is not None and (name == removed or name.startswith(removed + "/")):
            excluded.append({"path": path, "reason": "recipe_removed"})
            continue
        if kind == "commit" and mode == "160000":
            # An unreviewed Gitlink is explicit and never opens a nested checkout.
            excluded.append({"path": path, "reason": "unresolved_gitlink"})
            continue
        need(kind == "blob", "unexpected special Git object")
        if checkout_files is not None and name in checkout_files:
            record, reason = policy.pinned_checkout_record(root,checkout_files,name,mode,oid)
        else:record, reason = policy.tracked_record(root, name, mode, oid)
        record["path"] = path
        total += record["bytes"]
        need(total <= policy.MAX_BYTES, "special source byte cap")
        if policy.secret_name(path):
            reason = "sensitive_name_unreviewed"
        if reason:
            excluded.append({"path": path, "reason": reason})
        else:
            selected.append(record)
    need(bool(selected), "empty retained special source selection")
    return repo, selected, excluded


def capture(root, stage, dh, pins):
    pin = pins["explicit_origin_candidates"][stage]
    need(dh == pin["download_command_sha256"], "special source recipe drift")
    if stage == AMF:
        repo, rows, excluded = selection(root, pin["commit"], tree=pin["tree"], removed=pin["excluded_path"])
    else:
        need(stage == ICONV, "unknown special source")
        repo, rows, excluded = selection(root, pin["gnulib_commit"], tree=pin["gnulib_tree"], prefix="iconv/gnulib")
    return {"schema": "windows-special-pre-prune-v1", "stage": stage,
            "download_command_sha256": dh, "repository": repo,
            "selected": sorted(rows, key=lambda r:r["path"]),
            "excluded": sorted(excluded, key=lambda r:r["path"])}


def read_snapshot(path):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= 64*1024**2, "special snapshot missing or excessive")
    raw = path.read_bytes()
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            need(key not in obj, "duplicate special witness key")
            obj[key] = value
        return obj
    doc = json.loads(raw, object_pairs_hook=unique)
    need(raw == policy.canonical(doc), "noncanonical special witness")
    return doc


def verify_retained(root, rows):
    seen = set()
    total = 0
    for row in rows:
        path = row["path"]
        parts = policy.path_parts(path)
        need(path not in seen and len(seen) < policy.MAX_FILES and not policy.secret_name(path),
             "unsafe or duplicate retained special source")
        seen.add(path)
        if row["type"] == "file":
            actual, reason = policy.generated_record(root, path, row["content_sha256"])
            need(reason is None and actual == row, "special acquired file changed")
        elif row["type"] == "symlink":
            node = root.joinpath(*parts)
            for parent in [node.parent, *node.parent.parents]:
                if parent == root:
                    break
                need(stat.S_ISDIR(parent.lstat().st_mode) and not parent.is_symlink(), "special source alias")
            st = node.lstat()
            need(stat.S_ISLNK(st.st_mode) and row == {"path":path,"type":"symlink","mode":stat.S_IMODE(st.st_mode),
                 "bytes":0,"content_sha256":None,"link_target":os.readlink(node)}, "special acquired link changed")
        else:
            raise ValueError("invalid retained special source type")
        total += row["bytes"]
        need(total <= policy.MAX_BYTES, "retained special source byte cap")


def final_witness(root, stage, dh, repos, pins, snapshot, *, archive_cwd):
    """Merge before-prune witness with retained post-download bytes."""
    root = root.resolve(strict=True)
    pin = pins["explicit_origin_candidates"][stage]
    need(stage in SPECIAL and dh == pin["download_command_sha256"]
         and snapshot.get("schema") == "windows-special-pre-prune-v1"
         and snapshot.get("stage") == stage and snapshot.get("download_command_sha256") == dh,
         "special source snapshot identity")
    pre_repo = snapshot["repository"]
    selected = list(snapshot["selected"])
    excluded = list(snapshot["excluded"])
    if stage == AMF:
        need(pre_repo["commit"] == pin["commit"] and pre_repo["tree"] == pin["tree"]
             and pre_repo["relative_repository"] == "." and repos == []
             and not (root/".git").exists() and not (root/".git").is_symlink() and not (root/pin["excluded_path"]).exists()
             and not (root/pin["excluded_path"]).is_symlink(), "AMF source pruning drift")
        origins = [{"repository":pre_repo, "public_origin":pin["origin"]}]
    else:
        need(pre_repo["commit"] == pin["gnulib_commit"] and pre_repo["tree"] == pin["gnulib_tree"]
             and pre_repo["relative_repository"] == "iconv/gnulib"
             and not (root/"iconv/gnulib/.git").exists() and not (root/"iconv/gnulib/.git").is_symlink(), "gnulib source pruning drift")
        outer, outer_rows, outer_excluded = selection(root/"iconv", ICONV_COMMIT, prefix="iconv")
        need(repos == [outer], "libiconv retained Git identity differs from acquisition observation")
        selected.extend(outer_rows)
        excluded.extend(outer_excluded)
        origins = [{"repository":outer,"public_origin":pin["origin"]},
                   {"repository":pre_repo,"public_origin":pin["gnulib_origin"]}]
    for row in selected+excluded:policy.path_parts(row["path"])
    verify_retained(root, selected)
    archive_relative="." if stage==AMF else "iconv"
    expected_cwd=root if archive_relative=="." else root/archive_relative
    need(archive_cwd==expected_cwd and expected_cwd.resolve(strict=True)==expected_cwd,
         "special acquisition archive root differs from exact recipe")
    if archive_relative!=".":
        prefix=archive_relative+"/"
        need(all(row["path"].startswith(prefix) for row in selected+excluded),
             "special source selection outside actual archive root")
        selected=[{**row,"path":row["path"][len(prefix):]} for row in selected]
        excluded=[{**row,"path":row["path"][len(prefix):]} for row in excluded]
    paths = [r["path"] for r in selected+excluded]
    for path in paths:policy.path_parts(path)
    need(len(paths) == len(set(paths)), "overlapping special source membership")
    return {"schema":policy.SCHEMA, "stage":stage, "download_command_sha256":dh,
            "source_rights_reviewed":False, "complete_corresponding_source_verified":False,
            "public_origin_scope_reviewed":False, "status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION",
            "public_origin":pin["origin"],"special_origins":origins, "locked_vendor_members_verified":False,
            "archive_root_relative":archive_relative,
            "selected":sorted(selected,key=lambda r:r["path"]), "excluded":sorted(excluded,key=lambda r:r["path"]),
            "tracked_selection_complete":all(r["reason"]=="recipe_removed" for r in excluded)}


def main(argv):
    if len(argv) == 4 and argv[0] == "snapshot":
        stage, dh, root_text = argv[1:]
        need(stage in SPECIAL and root_text == SPECIAL[stage][1], "special acquisition argument drift")
        result = capture(Path(root_text), stage, dh, policy.public_pins(PIN_FILE))
        with (PRE_DIR/snapshot_name(stage,dh)).open("xb") as f:
            f.write(policy.canonical(result))
    elif len(argv) == 4 and argv[0] == "instrument":
        stage, dh, command = argv[1:]
        print(instrument_command(stage, dh, command), end="")
    else:
        raise SystemExit("unsupported special public source policy operation")


if __name__ == "__main__":
    main(sys.argv[1:])
