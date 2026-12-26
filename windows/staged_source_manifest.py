"""Explicit, bounded Linux staged-tree identity; no source fetch or build.

This is a content observation/verification primitive, not an assembly,
corresponding-source, tool execution, link, or release certificate.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import stat
import sys
import time

SCHEMA = "rillframe-windows-staged-source-manifest-v1"
SCOPE = "explicit_staged_source_recipe_tools_tree_only"
ROLES = ("sources", "recipes", "tools")
NEGATIVE = ("all_required_inputs_verified", "historical_binary_correspondence_verified",
            "source_assembly_verified", "relink_verified", "release_authorized")
SHA = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
MAX_FILE = 2 * 1024**3
MAX_TOTAL_BYTES = 16 * 1024**3
MAX_NODES = 200_000
MAX_MANIFEST = 64 * 1024**2
MAX_DEPTH = 64
MAX_PATH_BYTES = 4096
MAX_LINK_BYTES = 4096
MAX_LINK_HOPS = 64
MAX_LINK_RESOLUTION_STEPS = 2_000_000
MAX_MOUNT_INFO = 4 * 1024**2
LOCAL_FILESYSTEMS = {"ext4", "ext3", "ext2", "xfs", "btrfs", "overlay", "tmpfs", "f2fs", "zfs"}
MAX_SECONDS = 900


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def canonical_json(obj):
    return (json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("ascii")


def distinct_pairs(rows):
    result = {}
    for key, value in rows:
        require(key not in result, "Duplicate manifest key")
        result[key] = value
    return result


def bad_constant(value):
    raise ValueError("Invalid nonfinite manifest number")


def text_bytes(value):
    require(isinstance(value, str), "Expected UTF-8 text")
    return value.encode("utf-8", errors="strict")


def safe_component(name):
    raw = text_bytes(name)
    require(0 < len(raw) <= 255 and name not in (".", "..")
            and all(ord(c) >= 32 and ord(c) != 127 for c in name)
            and not any(c in name for c in ("/", "\\", ":"))
            and not name.endswith((" ", ".")) and name.casefold() not in (".git", ".svn", ".hg"),
            "Unsafe relative path component or VCS metadata")
    return name


def path_parts(value):
    raw = text_bytes(value)
    require(0 < len(raw) <= MAX_PATH_BYTES and not value.startswith("/"),
            "Unsafe relative staged path")
    parts = tuple(safe_component(name) for name in value.split("/"))
    require(len(parts) <= MAX_DEPTH and parts[0] in ROLES, "Unknown role or path depth")
    return parts


def target_parts(value):
    raw = text_bytes(value)
    require(0 < len(raw) <= MAX_LINK_BYTES and not value.startswith("/"),
            "Unsafe staged symlink target")
    parts = value.split("/")
    require(all(part for part in parts) and len(parts) <= MAX_DEPTH,
            "Unsafe staged symlink target components")
    for part in parts:
        if part not in (".", ".."):
            safe_component(part)
    return parts


def absolute_parts(value):
    # Do not normalize caller-supplied dot components or follow aliases.
    require(isinstance(value, str) and value.startswith("/") and len(text_bytes(value)) <= MAX_PATH_BYTES,
            "Exact absolute Linux path required")
    parts = tuple(safe_component(name) for name in value[1:].split("/"))
    require(0 < len(parts) <= MAX_DEPTH, "Invalid absolute path depth")
    return parts


def resolve_link(entry, by_path, budget, deadline=None):
    """Resolve declared link graph without ever opening a symlink as a file."""
    role = entry["role"]
    path = path_parts(entry["path"])
    current = list(path[:-1])
    pending = list(target_parts(entry["target"]))
    hops = 1
    seen = {entry["path"]}
    while pending:
        budget[0] += 1
        require(budget[0] <= MAX_LINK_RESOLUTION_STEPS, "Staged symlink resolution budget exceeded")
        if deadline is not None:
            check_time(deadline)
        part = pending.pop(0)
        if part == ".":
            continue
        if part == "..":
            require(len(current) > 1, "Staged symlink escapes role")
            current.pop()
            continue
        current.append(part)
        require(len(current) <= MAX_DEPTH and current[0] == role, "Staged symlink escapes role")
        name = "/".join(current)
        require(name in by_path, "Dangling staged symlink")
        target = by_path[name]
        if target["kind"] == "symlink":
            hops += 1
            require(hops <= MAX_LINK_HOPS and name not in seen, "Cyclic staged symlink")
            seen.add(name)
            current.pop()
            pending = list(target_parts(target["target"])) + pending
        elif pending:
            require(target["kind"] == "directory", "Staged symlink traverses non-directory")
    require("/".join(current) in by_path and by_path["/".join(current)]["kind"] != "symlink",
            "Unresolved staged symlink")


def counts(entries):
    return {"files": sum(e["kind"] == "file" for e in entries),
            "directories": sum(e["kind"] == "directory" for e in entries),
            "symlinks": sum(e["kind"] == "symlink" for e in entries),
            "file_bytes": sum(e.get("bytes", 0) for e in entries if e["kind"] == "file")}


def manifest_from_entries(recipe_revision, entries):
    entries = sorted(entries, key=lambda e: e["path"])
    return {"schema": SCHEMA, "scope": SCOPE, "recipe_revision": recipe_revision,
            "roles": list(ROLES), "entries": entries, "counts": counts(entries),
            **{key: False for key in NEGATIVE}}


def validate_manifest(obj, deadline=None):
    fields = {"schema", "scope", "recipe_revision", "roles", "entries", "counts", *NEGATIVE}
    require(isinstance(obj, dict) and set(obj) == fields and obj["schema"] == SCHEMA
            and obj["scope"] == SCOPE and obj["roles"] == list(ROLES)
            and isinstance(obj["recipe_revision"], str) and COMMIT.fullmatch(obj["recipe_revision"])
            and all(obj[k] is False for k in NEGATIVE), "Invalid staged manifest schema")
    entries = obj["entries"]
    require(isinstance(entries, list) and 0 < len(entries) <= MAX_NODES, "Invalid staged entry count")
    by_path = {}
    regular_per_role = {role: 0 for role in ROLES}
    previous = None
    total = 0
    for entry in entries:
        if deadline is not None:
            check_time(deadline)
        require(isinstance(entry, dict), "Invalid staged entry")
        parts = path_parts(entry.get("path"))
        name, role = entry["path"], parts[0]
        require(previous is None or previous < name, "Duplicate or unordered staged path")
        previous = name
        require(entry.get("role") == role and type(entry.get("mode")) is int
                and 0 <= entry["mode"] <= 0o777, "Invalid staged role or mode")
        kind = entry.get("kind")
        common = {"role", "path", "kind", "mode"}
        if kind == "directory":
            require(set(entry) == common, "Invalid staged directory fields")
        elif kind in ("file", "symlink"):
            require(set(entry) == common | {"bytes", "sha256"} | ({"target"} if kind == "symlink" else set())
                    and type(entry["bytes"]) is int and 0 <= entry["bytes"] <= MAX_FILE
                    and isinstance(entry["sha256"], str) and SHA.fullmatch(entry["sha256"]),
                    "Invalid staged file/link fields")
            if kind == "file":
                total += entry["bytes"]
                require(total <= MAX_TOTAL_BYTES, "Staged tree bytes exceed bound")
                regular_per_role[role] += 1
            else:
                target_parts(entry["target"])
                raw = text_bytes(entry["target"])
                require(len(raw) == entry["bytes"] and hashlib.sha256(raw).hexdigest() == entry["sha256"],
                        "Staged symlink text digest mismatch")
        else:
            raise ValueError("Unknown staged entry kind")
        by_path[name] = entry
    for role in ROLES:
        require(role in by_path and by_path[role]["kind"] == "directory" and regular_per_role[role] > 0,
                "Missing nonempty exact stage role")
    link_budget = [0]
    for name, entry in by_path.items():
        if deadline is not None:
            check_time(deadline)
        parent = str(PurePosixPath(name).parent)
        if parent != ".":
            require(parent in by_path and by_path[parent]["kind"] == "directory",
                    "Missing or non-directory staged parent")
        if entry["kind"] == "symlink":
            resolve_link(entry, by_path, link_budget, deadline)
    summary = obj["counts"]
    expected = counts(entries)
    require(isinstance(summary, dict) and set(summary) == set(expected)
            and all(type(summary[k]) is int and summary[k] == expected[k] for k in expected),
            "Staged manifest count mismatch")
    return obj


def parse_manifest(raw, expected_sha256, deadline=None):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_MANIFEST
            and isinstance(expected_sha256, str) and SHA.fullmatch(expected_sha256)
            and hashlib.sha256(raw).hexdigest() == expected_sha256,
            "Expected independent staged manifest digest required")
    obj = json.loads(raw, object_pairs_hook=distinct_pairs, parse_constant=bad_constant)
    validate_manifest(obj, deadline)
    require(canonical_json(obj) == raw, "Manifest bytes are not canonical")
    return obj


def compare_manifest(expected, observed, deadline=None):
    """Exact file/path/role/mode/link set equality, not a subset match."""
    validate_manifest(expected, deadline)
    validate_manifest(observed, deadline)
    require(expected == observed, "Staged tree differs from pinned manifest")
    return True


def linux_only():
    require(sys.platform == "linux" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and hasattr(os, "O_PATH")
            and all(fn in os.supports_dir_fd for fn in (os.open, os.stat, os.readlink))
            and os.stat in os.supports_follow_symlinks and os.scandir in os.supports_fd,
            "Linux descriptor-relative no-follow staging required")


def identity(info):
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode))


def metadata(info):
    # Reading can update atime. Every other observed identity/change field
    # must remain stable between named and opened handles and both passes.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid,
            info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def mount_id(fd):
    # Detect nested bind mounts too (same st_dev is insufficient). This is
    # fixed kernel-owned information for our own already-open descriptor.
    with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
        raw = stream.read(4097)
    require(len(raw) <= 4096, "Oversized descriptor mount metadata")
    found = re.findall(rb"^mnt_id:\s*([0-9]+)$", raw, flags=re.M)
    require(len(found) == 1, "Cannot prove staged mount identity")
    return int(found[0])


def mount_records():
    with open("/proc/self/mountinfo", "rb") as stream:
        raw = stream.read(MAX_MOUNT_INFO + 1)
    require(len(raw) <= MAX_MOUNT_INFO, "Mount metadata exceeds bound")
    for line in raw.splitlines():
        left, sep, right = line.partition(b" - ")
        fields = left.split()
        require(sep and len(fields) >= 6 and right.split(), "Invalid staged mount record")
        mountpoint = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m.group(1), 8)]), fields[4])
        yield int(fields[0]), mountpoint, right.split()[0].decode("ascii", errors="strict")


def require_known_local_ancestors(parts, deadline):
    # Refuse any currently advertised nonlocal mount on this exact absolute
    # path before the first component open. This is preflight, not atomic
    # namespace locking; every subsequently held handle is checked too.
    prefixes = {b"/", *(("/"+"/".join(parts[:i])).encode("utf-8") for i in range(1,len(parts)+1))}
    for _, mountpoint, fs in mount_records():
        check_time(deadline)
        require(mountpoint not in prefixes or fs in LOCAL_FILESYSTEMS,
                "Nonlocal absolute ancestor mount refused")


def require_local_mount(mount):
    # Deny unknown/network/FUSE roots rather than promise a local wall-time
    # bound for their I/O. No arbitrary mount paths are read.
    matched = [fs for number, _, fs in mount_records() if number == mount]
    require(len(matched) == 1 and matched[0] in LOCAL_FILESYSTEMS, "Ordinary local staged mount required")


def path_handle(parent, name):
    # O_PATH cannot open a device driver, FIFO or other payload for I/O.
    return os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)


def reopen_path_handle(pathfd, *, directory, mount, named):
    held = os.fstat(pathfd)
    require(metadata(held) == metadata(named) and mount_id(pathfd) == mount
            and (stat.S_ISDIR(held.st_mode) if directory
                 else stat.S_ISREG(held.st_mode) and held.st_nlink == 1),
            "Untrusted staged path handle")
    # This is the kernel's exact held inode, not a second caller path lookup.
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
    if directory:
        flags |= os.O_DIRECTORY
    fd = os.open(f"/proc/self/fd/{pathfd}", flags)
    try:
        require(metadata(os.fstat(fd)) == metadata(held) and mount_id(fd) == mount,
                "Staged held object changed before read reopen")
        return fd
    except BaseException:
        os.close(fd)
        raise


def opened_dir(parent, name, named, mount):
    pathfd = path_handle(parent, name)
    try:
        return reopen_path_handle(pathfd, directory=True, mount=mount, named=named)
    finally:
        os.close(pathfd)


@contextmanager
def absolute_directory(parts, deadline):
    linux_only()
    check_time(deadline)
    require_known_local_ancestors(parts, deadline)
    with ExitStack() as stack:
        fd = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, fd)
        check_time(deadline)
        require_local_mount(mount_id(fd))
        chain = []
        for name in parts:
            check_time(deadline)
            # Inspect each held ancestor's mount before traversing its child
            # or reopening it for read. An O_PATH handle never reads payload.
            child = path_handle(fd, name)
            stack.callback(os.close, child)
            held = os.fstat(child)
            require(stat.S_ISDIR(held.st_mode), "Absolute path has non-directory ancestor")
            require_local_mount(mount_id(child))
            check_time(deadline)
            named = os.stat(name, dir_fd=fd, follow_symlinks=False)
            require(identity(held) == identity(named), "Absolute ancestor changed")
            chain.append((fd, name, child))
            fd = child
        def validate_chain():
            for parent, name, child in chain:
                check_time(deadline)
                before = os.fstat(child)
                require_local_mount(mount_id(child))
                after = os.stat(name, dir_fd=parent, follow_symlinks=False)
                require(identity(before) == identity(after), "Absolute ancestor identity changed")
        validate_chain()
        check_time(deadline)
        readfd = reopen_path_handle(fd, directory=True, mount=mount_id(fd), named=os.fstat(fd))
        stack.callback(os.close, readfd)
        yield readfd, validate_chain
        validate_chain()


def check_time(deadline):
    require(time.monotonic() < deadline, "Staged hashing time limit")


def file_bytes(fd, size, deadline, *, digest_only):
    require(0 <= size <= (MAX_FILE if digest_only else MAX_MANIFEST), "Staged file size outside bound")
    remaining = size
    hasher = hashlib.sha256()
    output = bytearray()
    while remaining:
        check_time(deadline)
        chunk = os.read(fd, min(remaining, 1024 * 1024))
        require(bool(chunk), "Staged file shrank during read")
        remaining -= len(chunk)
        hasher.update(chunk)
        if not digest_only:
            output.extend(chunk)
    require(not os.read(fd, 1), "Staged file grew during read")
    return hasher.hexdigest() if digest_only else bytes(output)


def named_open_file(parent, name, named, mount):
    require(stat.S_ISREG(named.st_mode) and named.st_nlink == 1,
            "Expected ordinary single-link staged file")
    pathfd = path_handle(parent, name)
    try:
        return reopen_path_handle(pathfd, directory=False, mount=mount, named=named)
    finally:
        os.close(pathfd)


def scan_pass(root, mount, deadline, *, hash_content):
    entries, seen, states = [], set(), {}
    budget = total = discovered = 0
    root_before = os.fstat(root)
    states[""] = metadata(root_before)

    def visit(parent, prefix):
        nonlocal budget, total, discovered
        check_time(deadline)
        before = os.fstat(parent)
        require(mount_id(parent) == mount, "Nested staged mount refused")
        # Do not allocate an unbounded directory listing first.
        names = []
        with os.scandir(parent) as children:
            for child in children:
                check_time(deadline)
                discovered += 1
                require(discovered <= MAX_NODES, "Staged entry count exceeds bound")
                names.append(safe_component(child.name))
        require(len(names) == len(set(names)), "Duplicate staged directory entry")
        if not prefix:
            require(set(names) == set(ROLES), "Unknown/missing exact root role")
        for name in sorted(names):
            check_time(deadline)
            path = "/".join((*prefix, name))
            parts = path_parts(path)
            require(len(states) <= MAX_NODES, "Staged entry count exceeds bound")
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            mode = stat.S_IMODE(named.st_mode)
            require(mode <= 0o777 and named.st_dev == root_before.st_dev, "Invalid staged mode or device")
            key = identity(named)
            require(key not in seen, "Duplicate staged physical identity")
            seen.add(key)
            row = {"role": parts[0], "path": path, "mode": mode}
            if stat.S_ISDIR(named.st_mode):
                row["kind"] = "directory"
                fd = opened_dir(parent, name, named, mount)
                try:
                    require(metadata(os.fstat(fd)) == metadata(named), "Staged directory replaced")
                    states[path] = metadata(named)
                    visit(fd, parts)
                    require(metadata(os.fstat(fd)) == metadata(named), "Staged directory changed")
                finally:
                    os.close(fd)
            elif stat.S_ISREG(named.st_mode):
                row.update(kind="file", bytes=named.st_size)
                total += named.st_size
                require(0 <= named.st_size <= MAX_FILE and total <= MAX_TOTAL_BYTES, "Staged bytes exceed bound")
                fd = named_open_file(parent, name, named, mount)
                try:
                    require(mount_id(fd) == mount, "Nested staged file mount refused")
                    if hash_content:
                        row["sha256"] = file_bytes(fd, named.st_size, deadline, digest_only=True)
                    require(metadata(os.fstat(fd)) == metadata(named), "Staged file changed during read")
                finally:
                    os.close(fd)
                states[path] = metadata(named)
            elif stat.S_ISLNK(named.st_mode):
                require(named.st_nlink == 1, "Hardlinked staged symlink refused")
                target = os.readlink(name, dir_fd=parent)
                target_parts(target)
                raw = text_bytes(target)
                row.update(kind="symlink", target=target, bytes=len(raw),
                           sha256=hashlib.sha256(raw).hexdigest())
                states[path] = metadata(named) + (target,)
            else:
                raise ValueError("Special staged file refused")
            require(metadata(os.stat(name, dir_fd=parent, follow_symlinks=False)) == metadata(named),
                    "Staged named entry changed")
            if row["kind"] == "symlink":
                require(os.readlink(name, dir_fd=parent) == row["target"], "Staged symlink target changed")
            if hash_content:
                budget += len(canonical_json(row)) + 1
                require(budget <= MAX_MANIFEST, "Staged manifest metadata exceeds bound")
                entries.append(row)
        require(metadata(os.fstat(parent)) == metadata(before), "Staged directory changed during traversal")

    visit(root, ())
    require(len(states) - 1 == discovered <= MAX_NODES, "Staged node bound exceeded")
    return entries, states


def capture(stage_root, recipe_revision, *, deadline=None):
    linux_only()
    require(isinstance(recipe_revision, str) and COMMIT.fullmatch(recipe_revision), "Exact recipe revision label required")
    deadline = time.monotonic() + MAX_SECONDS if deadline is None else deadline
    with absolute_directory(absolute_parts(stage_root), deadline) as (root, validate_chain):
        mount = mount_id(root)
        require_local_mount(mount)
        entries, before = scan_pass(root, mount, deadline, hash_content=True)
        _, after = scan_pass(root, mount, deadline, hash_content=False)
        require(before == after, "Staged tree changed between content and metadata passes")
        validate_chain()
        check_time(deadline)
    manifest = validate_manifest(manifest_from_entries(recipe_revision, entries), deadline)
    raw = canonical_json(manifest)
    require(len(raw) <= MAX_MANIFEST, "Staged manifest exceeds bound")
    check_time(deadline)
    return raw


def read_manifest(manifest_path, *, deadline=None):
    linux_only()
    parts = absolute_parts(manifest_path)
    deadline = time.monotonic() + MAX_SECONDS if deadline is None else deadline
    with absolute_directory(parts[:-1], deadline) as (parent, validate_chain):
        mount = mount_id(parent)
        require_local_mount(mount)
        name = parts[-1]
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        require(0 < named.st_size <= MAX_MANIFEST, "Manifest size outside bound")
        fd = named_open_file(parent, name, named, mount)
        try:
            require(mount_id(fd) == mount, "Nested manifest mount refused")
            raw = file_bytes(fd, named.st_size, deadline, digest_only=False)
            require(metadata(os.fstat(fd)) == metadata(named)
                    and metadata(os.stat(name, dir_fd=parent, follow_symlinks=False)) == metadata(named),
                    "Manifest identity changed")
        finally:
            os.close(fd)
        validate_chain()
    return raw


def verify(stage_root, manifest_path, expected_sha256):
    root_parts = absolute_parts(stage_root)
    manifest_parts = absolute_parts(manifest_path)
    require(manifest_parts[:len(root_parts)] != root_parts, "External manifest must be outside staged root")
    deadline = time.monotonic() + MAX_SECONDS
    expected = parse_manifest(read_manifest(manifest_path, deadline=deadline), expected_sha256, deadline)
    observed_raw = capture(stage_root, expected["recipe_revision"], deadline=deadline)
    observed = parse_manifest(observed_raw, hashlib.sha256(observed_raw).hexdigest(), deadline)
    compare_manifest(expected, observed, deadline)
    check_time(deadline)
    require(hashlib.sha256(observed_raw).hexdigest() == expected_sha256, "Staged canonical bytes mismatch")
    return {"schema": "rillframe-windows-staged-source-verification-v1",
            "scope": SCOPE, "manifest_sha256": expected_sha256,
            "recipe_revision": expected["recipe_revision"], "counts": expected["counts"],
            "staged_tree_content_verified": True, "recipe_revision_label_verified_against_git": False,
            "immutable_through_build_verified": False, "actual_tool_invocations_verified": False,
            **{key: False for key in NEGATIVE}}


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="command", required=True)
    record = sub.add_parser("capture", help="Emit canonical manifest to stdout; never write staged tree")
    record.add_argument("stage_root")
    record.add_argument("--recipe-revision", required=True)
    check = sub.add_parser("verify", help="Compare explicit staged root to independently pinned external manifest")
    check.add_argument("stage_root")
    check.add_argument("--manifest", required=True)
    check.add_argument("--sha256", required=True)
    args = cli.parse_args(argv)
    try:
        if args.command == "capture":
            raw = capture(args.stage_root, args.recipe_revision)
        else:
            raw = canonical_json(verify(args.stage_root, args.manifest, args.sha256))
    except (OSError, RuntimeError, ValueError, UnicodeError):
        # No raw path, source text or OS exception in a failed receipt.
        print("staged_source_manifest_refused", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(raw)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
