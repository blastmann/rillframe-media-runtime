"""Local-only assembly of observed Windows whole-graph candidate bytes.

This is NOT a publisher or complete-source/relink proof. The explicit offline
review mode can reverify local staging before owned runner scratch is discarded;
only bounded metadata is returned, never raw staged bytes.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

import archive_evidence
import candidate_manifest
import direct_media_profile as profile
import link_evidence
import link_material_preservation as material
import fresh_whole_prefix as whole

MAX_FILE = archive_evidence.MAX_ARCHIVE
MAX_TOTAL = 24 * whole.GIB
MAX_ROWS = whole.MAX_ROWS
SCHEMA = "windows-whole-local-candidate-stage-v1"
RUNTIME_RECEIPT = "runtime-stage.json"
FINAL_RECEIPT = "whole-stage.json"
NEGATIVE = {
    "complete_corresponding_source_verified": False,
    "actual_link_closure_verified": False,
    "notice_completeness_verified": False,
    "distribution_rights_reviewed": False,
    "relink_verified": False,
    "release_authorized": False,
    "consumer_lock_authorized": False,
    "source_assembly_verified": False,
    "exact_selected_occurrences_verified": False,
}
# The ordinary producer still obtains winmd through its upstream CMake
# ExternalProject and does not emit its source archive. Only the new offline
# adapter explicitly stages and archives this source/notice.
DIRECT_ROLES = tuple(pin.role for pin in profile.GIT if pin.role not in ("windows-rs", "winmd"))
OFFLINE_DIRECT_ROLES = DIRECT_ROLES + (profile.WINMD.role,)
ARCHIVES = {"sources/" + profile.CPP_ARCHIVE[0]: profile.CPP_ARCHIVE[3],
            **{"sources/" + name: digest for name, _, _, digest in profile.WRAP_ASSETS if name != "mujs.wrap"}}
REQUIRED_OUT = {
    "runtime/libmpv-2.dll", "runtime/LICENSE.LGPL", "runtime/build-details.md",
    "build/recipe.txt", "build/link-evidence-identity.json",
    "build/link-material-preservation.json", "build/fresh-candidate.json",
    "build/build.sh", "build/windows.yml", "build/config.h", "build/intro-dependencies.json",
    "build/mpv-build.patch", "build/ffmpeg-vulkan-portability-subset.patch",
    "build/link_evidence.py", "build/archive_evidence.py", "build/candidate_manifest.py",
    "build/link_material_preservation.py",
} | {f"sources/{name}.tar.gz" for name in DIRECT_ROLES}


# The offline adapter adds only these known original producer outputs. The
# ordinary network-build allowlist remains unchanged and rejects them.
OFFLINE_ADAPTER_FILES={"build/build-offline.sh":"producer/build-offline.sh",
                       "build/forward-offline.patch":"forward-offline.patch",
                       "build/adapter-receipt.json":"adapter-receipt.json"}
OFFLINE_ADAPTER_ROLES=set(OFFLINE_ADAPTER_FILES.values())|{"mpv/ci/build-mingw64-full.sh","mpv/ci/build-common.sh",
                    "subrandr/xtask/src/build.rs","cargo-home/config.toml"}
OFFLINE_EXTRA=set(OFFLINE_ADAPTER_FILES)|{"build/subrandr-offline.patch","sources/mujs.wrap","sources/winmd.tar.gz"}
DIRECT_INPUT_RECEIPT="direct-input-stage.json"


def adapter_rows(adapter):
    need(type(adapter) is dict and set(adapter)==OFFLINE_ADAPTER_ROLES,"offline adapter member set")
    for row in adapter.values():
        need(type(row) is dict and set(row)=={"bytes","sha256"} and type(row["bytes"]) is int and 0<row["bytes"]<=512*1024
             and type(row["sha256"]) is str and whole.SHA.fullmatch(row["sha256"]),"offline adapter member identity")
    return adapter


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def ordinary(path, directory=False):
    """Reject aliases on the *entire* path, not just the requested leaf."""
    need(path.is_absolute() and path.resolve(strict=True) == path, "aliased or relative local stage path")
    for p in [path, *path.parents]:
        s = p.lstat()
        need(not stat.S_ISLNK(s.st_mode)
             and not getattr(s, "st_file_attributes", 0) & 0x400,
             "local stage encountered link/reparse point")
        need(stat.S_ISDIR(s.st_mode) if p != path or directory else stat.S_ISREG(s.st_mode),
             "unexpected local stage path kind")
    return path


def relative(value):
    need(type(value) is str and len(value) <= 1024 and
         re.fullmatch(r"[A-Za-z0-9_.+ /-]+", value), "invalid stage member path")
    p = PurePosixPath(value)
    need(not p.is_absolute() and p.parts and p.as_posix() == value and
         all(part not in ("", ".", "..") and not part.endswith((".", " ")) for part in p.parts),
         "noncanonical stage member path")
    return p


def members(root):
    ordinary(root, True)
    result = set()
    directories = set()
    visited = 0
    def fail(err):
        raise err
    for here, dirs, files in os.walk(root, followlinks=False, onerror=fail):
        p = Path(here)
        visited += len(dirs) + len(files)
        need(visited <= MAX_ROWS, "local stage path cap")
        for name in dirs:
            child = ordinary(p / name, True)
            key = child.relative_to(root).as_posix()
            relative(key)
            directories.add(key)
        for name in files:
            child = p / name
            ordinary(child)
            key = child.relative_to(root).as_posix()
            relative(key)
            result.add(key)
            need(len(result) <= MAX_ROWS, "local stage member cap")
    expected_dirs = {parent.as_posix() for key in result
                     for parent in PurePosixPath(key).parents if parent.as_posix() != "."}
    need(directories == expected_dirs, "unexpected empty stage directory")
    return result


def read_json(path, cap=whole.MAX_META):
    ordinary(path)
    return link_evidence.read_json(path, cap)


def checksum_set(out, *, offline_adapter=None):
    """Reuse the producer's exact sha256sum list; never parse an arbitrary archive."""
    path = ordinary(out / "SHA256SUMS")
    raw = whole.read(path)
    need(raw.endswith(b"\n") and b"\r" not in raw, "noncanonical original checksum list")
    rows = {}
    for line in raw.decode("ascii").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  \./(.+)", line)
        need(m is not None, "invalid original producer checksum row")
        digest, name = m.groups()
        relative(name)
        need(name not in rows and name != "SHA256SUMS", "duplicate producer checksum row")
        rows[name] = digest
    mandatory = REQUIRED_OUT | set(ARCHIVES)
    if offline_adapter is not None:
        adapter=adapter_rows(offline_adapter);mandatory|=OFFLINE_EXTRA
        need(all(rows.get(name)==adapter[role]["sha256"] for name,role in OFFLINE_ADAPTER_FILES.items()),"offline producer adapter checksum differs")
        wrap=next(h for n,_,_,h in profile.WRAP_ASSETS if n=="mujs.wrap")
        need(rows.get("sources/mujs.wrap")==wrap,"offline producer MuJS wrap differs")
    need(mandatory <= set(rows) and len(rows) <= MAX_ROWS, "missing mandatory producer output")
    need(all(rows[name] == digest for name, digest in ARCHIVES.items()), "pinned direct archive checksum differs")
    direct_roles=OFFLINE_DIRECT_ROLES if offline_adapter is not None else DIRECT_ROLES
    roles = set()
    for name in set(rows) - mandatory:
        parts = PurePosixPath(name).parts
        need(len(parts) == 3 and parts[0] == "licenses" and parts[1] in direct_roles
             and parts[2].lower().startswith(("license", "copying", "copyright")),
             "unexpected producer output member")
        roles.add(parts[1])
    need(roles == set(direct_roles), "missing observed direct license role")
    return rows, hashlib.sha256(raw).hexdigest()


def identity(s):
    # The actual hosted stage runs only on POSIX (ctime). On Windows, use
    # the explicit creation-time field rather than st_ctime, whose semantics
    # differ between pathname stat and handle fstat; local fixtures still
    # verify inode, device, mode, exact size, modification time, and full SHA.
    created = s.st_birthtime_ns if os.name == "nt" else s.st_ctime_ns
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, created)


def state(path):
    return identity(path.lstat())


def file_identity(path, cap=MAX_FILE):
    ordinary(path)
    before = state(path)
    size = before[3]
    need(0 <= size <= cap, "local file byte bound")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    h = hashlib.sha256()
    with os.fdopen(fd, "rb") as f:
        need(identity(os.fstat(f.fileno())) == before, "local file identity changed")
        left = size
        while left:
            b = f.read(min(left, 1024 * 1024))
            need(bool(b), "truncated local file")
            h.update(b)
            left -= len(b)
        need(not f.read(1) and identity(os.fstat(f.fileno())) == before, "local file identity changed")
    need(state(path) == before, "local file identity changed")
    return {"bytes": size, "sha256": h.hexdigest()}


class Stage:
    """Copy only exact selected ordinary files, streaming hash and identity checks."""

    def __init__(self, root, budget=MAX_TOTAL):
        need(type(budget) is int and 0 < budget <= MAX_TOTAL, "local stage budget")
        self.budget = budget
        ordinary(root.parent, True)
        root.mkdir(mode=0o755)  # parent is the runner-owned private scratch
        ordinary(root, True)
        self.root = root
        self.rows = {}
        self.total = 0

    def add(self, name, source, expected_sha, expected_size=None):
        p = relative(name)
        need(name not in self.rows and len(self.rows) < MAX_ROWS, "duplicate or excessive stage member")
        need(type(expected_sha) is str and whole.SHA.fullmatch(expected_sha), "stage expected digest")
        ordinary(source)
        before = state(source)
        size = before[3]
        need(type(size) is int and 0 <= size <= MAX_FILE and
             (expected_size is None or (type(expected_size) is int and size == expected_size)) and
             self.total + size <= self.budget, "local stage byte bound or size mismatch")
        dest = self.root.joinpath(*p.parts)
        dest.parent.mkdir(parents=True, exist_ok=True)
        ordinary(dest.parent, True)
        need(not source.is_relative_to(self.root) and not dest.exists(), "source/destination overlap or existing member")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(source, flags)
        h = hashlib.sha256()
        with os.fdopen(fd, "rb") as src, dest.open("xb") as dst:
            need(identity(os.fstat(src.fileno())) == before, "stage source changed before copy")
            left = size
            while left:
                block = src.read(min(left, 1024 * 1024))
                need(bool(block), "truncated stage source")
                h.update(block)
                dst.write(block)
                left -= len(block)
            need(src.read(1) == b"" and identity(os.fstat(src.fileno())) == before,
                 "stage source changed during copy")
        need(state(source) == before and h.hexdigest() == expected_sha, "stage source changed or hash differs")
        # Read back actual copied bytes, not merely the input stream.
        actual = file_identity(ordinary(dest), MAX_FILE)
        need(actual == {"bytes": size, "sha256": expected_sha}, "staged bytes differ")
        self.rows[name] = actual
        self.total += size

    def receipt(self, name, facts):
        receipt = {**facts, "members": self.rows, "member_bytes": self.total}
        need(members(self.root) == set(self.rows), "unexpected or missing staged member")
        whole.write(self.root / name, receipt)
        return receipt


def same_run(env, image):
    need(env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_REPOSITORY") == whole.REPO
         and env.get("GITHUB_WORKFLOW_REF") == whole.WORKFLOW
         and env.get("GITHUB_REF") == "refs/heads/main"
         and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
         and env.get("GITHUB_RUN_ATTEMPT") == "1"
         and whole.HEX.fullmatch(env.get("GITHUB_SHA", ""))
         and whole.VERSION.fullmatch(env.get("RILLFRAME_CANDIDATE_VERSION", ""))
         and re.fullmatch(r"[1-9][0-9]{0,17}", env.get("GITHUB_RUN_ID", ""))
         and whole.IMAGE.fullmatch(image), "wrong local-stage run identity")
    return {"recipe_revision": env["GITHUB_SHA"], "run_id": int(env["GITHUB_RUN_ID"]),
            "run_attempt": 1, "candidate_version": env["RILLFRAME_CANDIDATE_VERSION"],
            "fresh_local_image_id": image}


def runtime_stage(work, roots, dest, env, image, *, offline_adapter=None):
    """Run inside the final build container, after producer tests, before removal.

    roots must be the exact build/prefix/toolchain roots. No guessed unresolved
    inputs are copied and no partial failed stage has a completed receipt.
    """
    run = same_run(env, image)
    out, evidence = work / "out", work / "review-evidence"
    for directory in (work, out, evidence, *roots.values()):
        ordinary(directory, True)
    need(set(roots) == {"direct_build", "opaque_ffbuild_prefix", "cross_toolchain"}
         and len(set(roots.values())) == 3, "wrong local material roots")
    for a in roots.values():
        need(not any(a != b and a.is_relative_to(b) for b in roots.values()), "overlapping local material roots")
    linked = ordinary(roots["direct_build"] / "libmpv-2.dll")
    packaged = ordinary(out / "runtime/libmpv-2.dll")
    pointer = ordinary(out / "build/link-evidence-identity.json")
    intake_path = ordinary(evidence / "producer-link-intake.json")
    candidate_path = ordinary(out / "build/fresh-candidate.json")
    preservation_path = ordinary(out / "build/link-material-preservation.json")
    candidate = candidate_manifest.manifest(out, evidence, env)
    need(whole.canonical(read_json(candidate_path)) == whole.canonical(candidate), "same-run producer candidate differs")
    link_evidence.verify_pointer(linked, packaged, evidence, pointer)
    intake = read_json(intake_path, 1024 * 1024)
    preserved = read_json(preservation_path, 8 * 1024**2)
    mapped = read_json(evidence / "link-input-intake.json", link_evidence.MAX_TEXT)
    supplement = read_json(evidence / "archive-member-intake.json", link_evidence.MAX_TEXT)
    checksums, checksum_sha = checksum_set(out,offline_adapter=offline_adapter)
    need(members(out) == set(checksums) | {"SHA256SUMS"}, "producer output/checksum membership mismatch")
    need(checksums["runtime/libmpv-2.dll"] == candidate["runtime_binary_sha256"]
         and checksums["build/link-evidence-identity.json"] == candidate["link_pointer_sha256"],
         "producer output checksum/identity mismatch")
    stage = Stage(dest)
    for name, digest in sorted(checksums.items()):
        expected_size=None
        if offline_adapter is not None and name in OFFLINE_ADAPTER_FILES:
            expected_size=offline_adapter[OFFLINE_ADAPTER_FILES[name]]["bytes"]
        stage.add("out/" + name, out.joinpath(*relative(name).parts), digest,expected_size)
    stage.add("out/SHA256SUMS", out / "SHA256SUMS", checksum_sha)
    # Existing pointer verifier enforces exact evidence names, sizes and hashes.
    for row in intake["materials"]:
        stage.add("review-evidence/" + row["path"], evidence / row["path"], row["sha256"], row["bytes"])
    stage.add("review-evidence/producer-link-intake.json", intake_path, candidate["producer_link_intake_sha256"])
    stage.add("linked/libmpv-2.dll", linked, candidate["linked_binary_sha256"])

    def retain(path, size, digest):
        domain = [key for key, root in roots.items() if path != root and path.is_relative_to(root)]
        need(len(domain) == 1, "material outside exact local roots")
        name = path.relative_to(roots[domain[0]]).as_posix()
        stage.add(f"relink-inputs/{domain[0]}/{name}", path, digest, size)

    # Re-derive the entire map-based resolved-material inventory and capture
    # through its existing verifier, not just a subset from a claimed receipt.
    observed = material.inventory(mapped, supplement, roots, reader=retain)
    metadata = {"schema": "windows-media-link-material-preservation-v1",
                "recipe_revision": run["recipe_revision"], "run_id": run["run_id"], "run_attempt": 1,
                "producer_link_intake_sha256": candidate["producer_link_intake_sha256"],
                "runtime_binary_sha256": candidate["runtime_binary_sha256"],
                "linked_binary_sha256": candidate["linked_binary_sha256"],
                "candidate_archive_intake_sha256": stage.rows["review-evidence/archive-member-intake.json"]["sha256"],
                "link_input_intake_sha256": stage.rows["review-evidence/link-input-intake.json"]["sha256"],
                "release_blockers": ["retain_required_exact_materials_under_reviewed_policy",
                                     "prove_source_notice_mapping_including_opaque_oci_inputs",
                                     "record_toolchain_and_relink_materials", "review_distribution_rights"]}
    need(whole.canonical(preserved) == whole.canonical({**observed, **metadata}), "recomputed resolved link inventory differs")
    # The offline hosted producer retains its own Ninja graph and verbose log
    # until copyout. Observe the fixed generated resource while those actual
    # inputs are still live, never infer a source role from a map basename.
    resource_proof=resource_diagnostic=None
    if offline_adapter is not None and str(roots["direct_build"])=="/work/producer/work/mpv/build":
        import candidate_source_scope_report as resource
        resource_proof,resource_diagnostic=resource.capture_resource(work,roots["direct_build"],observed,stage.rows,run)
    return stage.receipt(RUNTIME_RECEIPT, {
        "schema": SCHEMA, "part": "runtime", **run, **NEGATIVE,
        "runtime_binary_sha256": candidate["runtime_binary_sha256"],
        "linked_binary_sha256": candidate["linked_binary_sha256"],
        "producer_link_intake_sha256": candidate["producer_link_intake_sha256"],
        "producer_output_checksums_sha256": checksum_sha,
        "candidate_manifest_sha256": stage.rows["out/build/fresh-candidate.json"]["sha256"],
        "link_material_receipt_sha256": stage.rows["out/build/link-material-preservation.json"]["sha256"],
        "resolved_link_material_count": observed["material_count"],
        "unresolved_link_records": len(observed["unresolved_paths"]),
        "ambiguous_or_absent_members": len(observed["ambiguous_or_absent_members"]),
        "all_observed_resolved_input_bytes_staged": True,
        "mpv_resource_proof":resource_proof,"mpv_resource_diagnostic":resource_diagnostic,
        "offline_adapter_sha256": None if offline_adapter is None else whole.sha(whole.canonical(offline_adapter)),
    })


def verify_stage(root, receipt_name, part, run):
    saved = read_json(root / receipt_name)
    need(type(saved) is dict and saved.get("schema") == SCHEMA and saved.get("part") == part
         and all(type(saved.get(k)) is type(v) and saved[k] == v for k, v in run.items())
         and all(saved.get(k) is False for k in NEGATIVE), "invalid same-run local stage receipt")
    rows = saved.get("members")
    need(type(rows) is dict and 0 < len(rows) <= MAX_ROWS
         and members(root) == set(rows) | {receipt_name}, "stage receipt membership mismatch")
    total = 0
    for name, row in rows.items():
        p = relative(name)
        need(type(row) is dict and set(row) == {"bytes", "sha256"}
             and type(row["bytes"]) is int and 0 <= row["bytes"] <= MAX_FILE
             and type(row["sha256"]) is str and whole.SHA.fullmatch(row["sha256"]), "invalid staged member")
        total += row["bytes"]
        need(total <= MAX_TOTAL, "staged payload bound")
        need(file_identity(ordinary(root.joinpath(*p.parts)), MAX_FILE) == row, "staged member digest mismatch")
    need(type(saved.get("member_bytes")) is int and saved["member_bytes"] == total, "stage receipt byte count")
    return saved


def bind_runtime_members(runtime, work, roots, run, expected, *, offline_adapter=None, linked_path=None):
    """Re-derive exact member coverage from host-visible producer receipts.

    Container-only paths are matched lexically to fixed domain roots.  The
    host rehashes the staged copy; it never opens a recorded container path.
    """
    out, evidence = work / "out", work / "review-evidence"
    checksums, checksum_sha = checksum_set(out,offline_adapter=offline_adapter)
    candidate = read_json(out / "build/fresh-candidate.json")
    intake = read_json(evidence / "producer-link-intake.json", 1024 * 1024)
    preserved = read_json(out / "build/link-material-preservation.json", 8 * 1024**2)
    need(checksum_sha == expected["producer_output_checksums_sha256"]
         and checksums["build/fresh-candidate.json"] == expected["candidate_manifest_sha256"]
         and checksums["build/link-material-preservation.json"] == expected["link_material_receipt_sha256"]
         and file_identity(out / "build/fresh-candidate.json")["sha256"] == expected["candidate_manifest_sha256"]
         and file_identity(out / "build/link-material-preservation.json")["sha256"] == expected["link_material_receipt_sha256"]
         and file_identity(evidence / "producer-link-intake.json")["sha256"] == expected["producer_link_intake_sha256"]
         and candidate["runtime_binary_sha256"] == expected["runtime_binary_sha256"],
         "host original producer evidence changed")
    for key in ("recipe_revision", "run_id", "run_attempt"):
        need(all(type(obj[key]) is type(run[key]) and obj[key] == run[key]
                 for obj in (candidate, intake, preserved)), "host producer run identity")
    need(candidate["release_authorized"] is False and intake["release_authorized"] is False
         and preserved["release_authorized"] is False and
         preserved["post_test_resolved_input_bytes_match_link_observation"] is True
         and preserved["actual_link_closure_verified"] is False, "host producer review boundary")
    rows = {}
    for name, digest in checksums.items():
        rows["out/" + name] = {"bytes": ordinary(out.joinpath(*relative(name).parts)).stat().st_size, "sha256": digest}
    rows["out/SHA256SUMS"] = {"bytes": ordinary(out / "SHA256SUMS").stat().st_size, "sha256": checksum_sha}
    for row in intake["materials"]:
        rows["review-evidence/" + row["path"]] = {k: row[k] for k in ("bytes", "sha256")}
    rows["review-evidence/producer-link-intake.json"] = {
        "bytes": ordinary(evidence / "producer-link-intake.json").stat().st_size,
        "sha256": expected["producer_link_intake_sha256"]}
    linked = ordinary(work / "work/mpv/build/libmpv-2.dll" if linked_path is None else linked_path)
    rows["linked/libmpv-2.dll"] = {"bytes": linked.stat().st_size, "sha256": candidate["linked_binary_sha256"]}
    for row in preserved["materials"]:
        domain = row["domain"]
        need(domain in roots, "unknown observed link material domain")
        path = Path(row["path"])
        root = roots[domain]
        need(path.is_absolute() and path != root and path.is_relative_to(root), "observed material escaped declared domain")
        name = f"relink-inputs/{domain}/{path.relative_to(root).as_posix()}"
        relative(name)
        need(name not in rows, "duplicate observed material member")
        rows[name] = {k: row[k] for k in ("bytes", "sha256")}
    need(preserved["material_count"] == len(preserved["materials"])
         and runtime["resolved_link_material_count"] == preserved["material_count"]
         and runtime["unresolved_link_records"] == len(preserved["unresolved_paths"])
         and runtime["ambiguous_or_absent_members"] == len(preserved["ambiguous_or_absent_members"])
         and runtime["all_observed_resolved_input_bytes_staged"] is True
         and runtime.get("offline_adapter_sha256")== (None if offline_adapter is None else whole.sha(whole.canonical(offline_adapter)))
         and runtime["linked_binary_sha256"] == candidate["linked_binary_sha256"]
         and all(runtime[k] == v for k, v in expected.items())
         and runtime["members"] == rows, "runtime stage omitted or changed observed producer members")
    if runtime.get("mpv_resource_proof") is not None:
        import candidate_source_scope_report as resource
        need(resource.RESOURCE_MEMBER in rows and "out/sources/mpv.tar.gz" in rows,"host retained resource inputs absent")
        resource.validate_resource_proof(runtime["mpv_resource_proof"],run,
            object_identity=rows[resource.RESOURCE_MEMBER],archive_identity=rows["out/sources/mpv.tar.gz"])
        need(runtime.get("mpv_resource_diagnostic")=="verified" and
             resource.resource_object(whole.read(work/resource.RESOURCE_MEMBER,resource.RESOURCE_CAP))==runtime["mpv_resource_proof"]["sections"],
             "host retained resource object differs")


def bytes_member(stage, name, raw):
    """Add bounded generated metadata, recording its actual written bytes."""
    path=stage.root.joinpath(*relative(name).parts)
    need(name not in stage.rows and len(stage.rows)<MAX_ROWS and type(raw) is bytes
         and 0<len(raw)<=MAX_FILE and stage.total+len(raw)<=stage.budget,"local metadata member cap")
    path.parent.mkdir(parents=True,exist_ok=True);ordinary(path.parent,True)
    with path.open("xb") as f:f.write(raw)
    row=file_identity(path);need(row=={"bytes":len(raw),"sha256":whole.sha(raw)},"local metadata bytes differ")
    stage.rows[name]=row;stage.total+=row["bytes"]


def add_direct_tree(stage, role, root, value):
    """Preserve each exact path/mode in its manifest and every byte in CAS.

    The retained tree's original filenames can contain legal Unicode/special
    characters; only canonical SHA names are used for raw content storage.
    No path is lost: the independent original manifest also preserves empty
    directories and executable modes (the retained source boundary has no links).
    """
    import staged_source_manifest as manifest
    manifest.validate_manifest(value);need(value["counts"]["symlinks"]==0,"direct retained links refused")
    raw=manifest.canonical_json(value)
    bytes_member(stage,"manifests/"+role+".json",raw)
    for entry in value["entries"]:
        if entry["kind"]!="file":continue
        expected={k:entry[k] for k in ("bytes","sha256")};name="blobs/"+entry["sha256"]
        if name in stage.rows:need(stage.rows[name]==expected,"direct CAS size conflict")
        else:stage.add(name,root.joinpath(*manifest.path_parts(entry["path"])),entry["sha256"],entry["bytes"])


def direct_input_stage(dest, retained, producer_root, adapter_root, input_raw, doc, env, image, runtime, runtime_sha):
    """Host-only local staging while ALL original retained roots remain live."""
    import direct_media_retained_handoff as direct
    import direct_media_retained_driver as driver
    import staged_source_manifest as manifest
    run=same_run(env,image);ident=direct.expected_identity(env,whole=True)
    need(doc.get("retain_local_bytes") is True and doc["identity"]==ident and doc["image"]==image and doc["plan_sha256"]==retained.plan_sha256
         and doc["partitions"]==list(retained.partitions) and whole.canonical(doc)==input_raw,"direct retained input document differs")
    adapter=adapter_rows(doc["adapter"]);need(runtime["offline_adapter_sha256"]==whole.sha(whole.canonical(adapter))
         and whole.SHA.fullmatch(runtime_sha),"direct input/runtime adapter bind")
    verified,_=direct.verify_retained(retained,ident,whole=True)
    stage=Stage(dest,MAX_TOTAL-runtime["member_bytes"])
    bytes_member(stage,"input.json",input_raw)
    for role in profile.PARTITIONS:
        root,receipt,value=verified[role]
        need(whole.sha(manifest.canonical_json(value))==receipt["manifest_sha256"],"direct input manifest changed")
        add_direct_tree(stage,role,root,value)
    producer_raw=manifest.capture(str(producer_root),ident["revision"])
    need(whole.sha(producer_raw)==doc["producer"]["manifest_sha256"],"direct producer snapshot changed")
    producer_value=manifest.parse_manifest(producer_raw,doc["producer"]["manifest_sha256"])
    marker=driver.read(producer_root/driver.PRODUCER_MARKER,4096)
    driver.producer_manifest_rows(producer_value,doc["producer"],ident,marker)
    add_direct_tree(stage,"producer",producer_root,producer_value)
    driver.exact_small_tree(adapter_root,adapter)
    for name,row in sorted(adapter.items()):stage.add("adapter/"+name,adapter_root/name,row["sha256"],row["bytes"])
    direct.verify_retained(retained,ident,whole=True)
    driver.exact_small_tree(adapter_root,adapter)
    return stage.receipt(DIRECT_INPUT_RECEIPT,{"schema":SCHEMA,"part":"direct-input",**run,**NEGATIVE,
        "input_sha256":whole.sha(input_raw),"source_plan_sha256":retained.plan_sha256,"runtime_stage_sha256":runtime_sha,
        "offline_adapter_sha256":whole.sha(whole.canonical(adapter)),"retained_partition_count":len(profile.PARTITIONS),
        "all_observed_retained_input_bytes_staged":True})


def bind_direct_input(root, direct_receipt, runtime, run, expected):
    """Re-derive every content-addressed member from the original manifests."""
    import direct_media_retained_handoff as direct
    import direct_media_retained_driver as driver
    import direct_media_profile as profile
    import staged_source_manifest as manifest
    need(direct_receipt["all_observed_retained_input_bytes_staged"] is True
         and direct_receipt["retained_partition_count"]==len(profile.PARTITIONS)
         and direct_receipt["runtime_stage_sha256"]==expected["runtime_stage_sha256"]
         and direct_receipt["input_sha256"]==expected["input_sha256"]
         and direct_receipt["source_plan_sha256"]==expected["plan_sha256"]
         and direct_receipt["offline_adapter_sha256"]==runtime["offline_adapter_sha256"],"direct input receipt/run binding")
    doc_raw=whole.read(ordinary(root/"input.json"),driver.EVIDENCE_CAP)
    need(whole.sha(doc_raw)==expected["input_sha256"],"direct input document digest")
    doc=driver.strict(doc_raw,driver.EVIDENCE_CAP)
    need(doc.get("retain_local_bytes") is True and doc["identity"]==expected["identity"] and doc["image"]==run["fresh_local_image_id"]
         and doc["plan_sha256"]==expected["plan_sha256"] and doc["partitions"]==expected["partitions"]
         and doc["producer"]==expected["producer"] and doc["adapter"]==expected["adapter"],"direct original input identity")
    adapter=adapter_rows(doc["adapter"]);need(whole.sha(whole.canonical(adapter))==runtime["offline_adapter_sha256"],"direct original adapter binding")
    rows={"input.json":file_identity(root/"input.json")}
    values={}
    for role,receipt in [(p["partition"],p) for p in doc["partitions"]]+[("producer",doc["producer"])]:
        need(role in (*profile.PARTITIONS,"producer") and role not in values,"direct input original manifest roles")
        name="manifests/"+role+".json";path=ordinary(root/name);raw=whole.read(path,manifest.MAX_MANIFEST)
        value=manifest.parse_manifest(raw,receipt["manifest_sha256"]);need(value["recipe_revision"]==run["recipe_revision"] and value["counts"]["symlinks"]==0,"direct input original manifest scope")
        if role!="producer":need(len(value["entries"])==receipt["entry_count"],"direct input manifest count")
        values[role]=value;rows[name]={"bytes":len(raw),"sha256":receipt["manifest_sha256"]}
        for entry in value["entries"]:
            if entry["kind"]!="file":continue
            key="blobs/"+entry["sha256"];row={k:entry[k] for k in ("bytes","sha256")}
            need(key not in rows or rows[key]==row,"direct input blob conflict");rows[key]=row
    need(tuple(values)==(*profile.PARTITIONS,"producer"),"direct input partition coverage")
    direct.validate_vendor_receipt(doc["partitions"][-1])
    lock=[e for e in values["direct-libs"]["entries"] if e["path"]=="sources/subrandr/Cargo.lock" and e["kind"]=="file"]
    need(len(lock)==1,"direct input lock entry")
    raw=whole.read(ordinary(root/"blobs"/lock[0]["sha256"]),62600)
    need(whole.sha(profile.canonical_plan(raw))==expected["plan_sha256"],"direct staged lock plan differs")
    marker=[e for e in values["producer"]["entries"] if e["path"]==driver.PRODUCER_MARKER and e["kind"]=="file"]
    need(len(marker)==1,"direct producer marker entry")
    driver.producer_manifest_rows(values["producer"],doc["producer"],doc["identity"],whole.read(ordinary(root/"blobs"/marker[0]["sha256"]),4096))
    for name,row in adapter.items():rows["adapter/"+name]=row
    need(direct_receipt["members"]==rows,"direct input stage omitted or changed original bytes")
    return adapter


def graph_stage(root, up, sources, recipes, base_path, work, original,
                generated_sha, acquisition_sha, prefix_shas, env, image, expected, runtime_roots,
                upstream_recipe_archive, upstream_tree, producer_recipe_archive, producer_tree, *, direct_runtime_receipt=None, stage_observation=None, public_source_witnesses=None, opus_profile_proof=None, toolchain_probe=None, gme_profile=None, sdk_export_root=None):
    """Run on the host before source-cache scratch disappears; verify both parts."""
    run = same_run(env, image)
    runtime_root = root / "runtime"
    runtime = verify_stage(runtime_root, RUNTIME_RECEIPT, "runtime", run)
    direct_bytes=0;direct_sha=None
    runtime_sha=file_identity(runtime_root/RUNTIME_RECEIPT)["sha256"]
    if direct_runtime_receipt is None:
        need(runtime.get("offline_adapter_sha256") is None,"offline stage requires actual direct receipt")
        bind_runtime_members(runtime, work, runtime_roots, run, expected)
    else:
        d=direct_runtime_receipt
        need(d["runtime_build_network_none"] is True and d["readonly_host_inputs"] is True and d["release_authorized"] is False
             and d["runtime_stage_sha256"]==runtime_sha and whole.SHA.fullmatch(d["direct_input_stage_sha256"]),"direct runtime actual stage binding")
        retained_root=root/"direct";direct=verify_stage(retained_root,DIRECT_INPUT_RECEIPT,"direct-input",run)
        direct_sha=file_identity(retained_root/DIRECT_INPUT_RECEIPT)["sha256"]
        need(direct_sha==d["direct_input_stage_sha256"],"direct input stage receipt changed")
        adapter=bind_direct_input(retained_root,direct,runtime,run,d)
        # The full guest stage holds the original producer out/evidence set and
        # unstripped DLL. Never reinterpret a guest path at the host or expect
        # those bytes to exist in the seven-file quarantine copy.
        need(all(file_identity(work/name)==row for name,row in d["copyout"].items()),"direct quarantine copyout changed")
        bind_runtime_members(runtime,runtime_root,runtime_roots,run,expected,
                             offline_adapter=adapter,linked_path=runtime_root/"linked/libmpv-2.dll")
        direct_bytes=direct["member_bytes"]
    runtime_binary_sha = expected["runtime_binary_sha256"]
    generated, selected_caches, selected_recipes = whole.graph(original)
    need(whole.sha(generated.encode("utf-8")) == generated_sha
         and len(sources) == len(selected_caches)
         and {(r["stage"], r["download_command_sha256"]) for r in sources} == set(selected_caches)
         and set(recipes) == set(selected_recipes), "selected source/recipe coverage differs from actual graph")
    stage = Stage(root / "graph", MAX_TOTAL - runtime["member_bytes"] - direct_bytes)
    need(sources and len(sources) <= 256, "graph selected source count")
    for row in sources:
        name = row["cache_archive"]
        match = whole.CACHE.fullmatch(".cache/downloads/" + name)
        need(match is not None and match.groups() == (row["stage"], row["download_command_sha256"]),
             "wrong selected graph source archive")
        cache = up / ".cache/downloads"
        stage.add("source-cache/" + name, cache / name, row["sha256"], row["bytes"])
        receipt = "rillframe-meta-" + name.removesuffix(".tar.xz") + ".json"
        path = cache / receipt
        expected = {k: v for k, v in row.items() if k not in ("cache_archive", "bytes", "sha256")}
        raw = whole.read(ordinary(path))
        actual = json.loads(raw, object_pairs_hook=whole.unique_json_object)
        need(whole.canonical(actual) == whole.canonical(expected), "graph source receipt differs")
        stage.add("source-cache/" + receipt, path, whole.sha(raw))
    if public_source_witnesses is not None:
        need(type(public_source_witnesses) is dict and set(public_source_witnesses)=={row["cache_archive"] for row in sources},"public source witness coverage")
        for source,record in sorted(public_source_witnesses.items()):
            expected_name="rillframe-public-source-"+source.removesuffix(".tar.xz")+".json"
            need(set(record)=={"path","sha256","bytes"} and record["path"]==expected_name,"public source witness name")
            stage.add("source-policy/"+source+".json",up/".cache/downloads"/expected_name,record["sha256"],record["bytes"])
    if opus_profile_proof is not None:
        import opus_default_off as opus_profile
        need(public_source_witnesses is not None,"Opus profile requires source policy")
        bytes_member(stage,opus_profile.PROOF,whole.canonical(opus_profile_proof))
    if direct_runtime_receipt is not None and direct_runtime_receipt.get("relink_smoke") is not None:
        import relink_smoke as relink
        relink.verify_receipt(direct_runtime_receipt["relink_smoke"],runtime)
        smoke=direct_runtime_receipt["relink_smoke"]
        bytes_member(stage,relink.PROOF,whole.canonical({**run,**smoke}))
        import relink_sdk as sdk
        need(sdk_export_root is not None,"missing mandatory clean SDK export")
        identity={"bytes":smoke["sdk_export_index_bytes"],"sha256":smoke["sdk_export_index_sha256"]}
        sdk_index,sdk_plan=sdk.verify_export(sdk_export_root,identity)
        sdk.verify_portable_plan(sdk_plan,runtime)
        need(whole.sha(whole.canonical(sdk_plan))==smoke["sdk_plan_sha256"],"SDK plan stage identity")
        for name,row in sdk_index["members"].items():
            stage.add("rebuild-sdk/"+name,sdk_export_root/name,row["sha256"],row["bytes"])
        stage.add("rebuild-sdk/"+sdk.SDK_INDEX,sdk_export_root/sdk.SDK_INDEX,identity["sha256"],identity["bytes"])
    if gme_profile is not None:
        import relink_smoke as relink
        bytes_member(stage,relink.GME_PROOF,whole.canonical({**run,**gme_profile}))
    if toolchain_probe is not None:
        import toolchain_notices as tc
        # Public text from the reviewed producer checkout; only a bounded
        # fixed path set is admitted, never host/toolchain raw content.
        tcroot=Path(__file__).parent/"toolchain-notices"
        notices=tc.notice_rows(tcroot)
        need(public_source_witnesses is not None,"toolchain notices require consumer source policy")
        for name,row in sorted(notices.items()):
            stage.add(tc.ROOT+name,tcroot/name,row["sha256"],row["bytes"])
        bytes_member(stage,tc.PROBE,whole.canonical({**toolchain_probe,**run,"notices":notices,"pinned_base_image":whole.BASE}))
    for name, row in sorted(recipes.items()):
        need(whole.STAGE.fullmatch(name) is not None, "unknown effective stage recipe")
        stage.add("recipe/" + name, up.joinpath(*relative(name).parts), row.get("effective_sha256", row["sha256"]))
    for name, oid in whole.PINS.items():
        if name == "download.sh":
            expected = acquisition_sha
        else:
            raw = whole.read(ordinary(up / name))
            need(whole.git_blob(raw) == oid, "pinned graph utility changed")
            expected = whole.sha(raw)
        stage.add("recipe/" + name, up / name, expected)
    stage.add("recipe/Dockerfile", up / "Dockerfile", generated_sha)
    need(whole.HEX.fullmatch(upstream_tree) and whole.HEX.fullmatch(producer_tree), "recipe tree identity")
    stage.add("recipe/original-upstream-recipe.tar", upstream_recipe_archive,
              file_identity(upstream_recipe_archive)["sha256"])
    stage.add("recipe/original-producer-recipe.tar", producer_recipe_archive,
              file_identity(producer_recipe_archive)["sha256"])
    # The original graph was generated in memory, then rewritten with the
    # pinned base. Store the original exact bytes, not a reverse transform.
    original_path = stage.root / "original-graph.Dockerfile"
    original_raw = original.encode("utf-8")
    need(0 < len(original_raw) <= 2 * 1024**2 and stage.total + len(original_raw) <= stage.budget,
         "original graph cap")
    with original_path.open("xb") as stream:
        stream.write(original_raw)
    identity = file_identity(ordinary(original_path))
    need(identity["sha256"] == whole.sha(original_raw), "original graph copy mismatch")
    stage.rows["original-graph.Dockerfile"] = identity
    stage.total += identity["bytes"]
    for label, path in (("base-prefix.json", base_path),
                        ("prefix-before.json", work / "prefix-before.json"),
                        ("prefix-after.json", work / "prefix-after.json")):
        stage.add("prefix-inventory/" + label, path, prefix_shas[label])
    observation_sha=None
    if stage_observation is not None:
        from whole_stage_observer import CONTEXT,verify_context,collect_receipts,review_observation
        import whole_stage_provenance as provenance
        need(direct_sha is not None,"stage observation requires actual direct runtime")
        evidence_root,summary=stage_observation
        context=provenance.load(evidence_root/"context.json");plan=provenance.load(evidence_root/"stage-plan.json")
        collection=provenance.load(evidence_root/"collection.json");resolution=provenance.load(evidence_root/"resolution.json")
        frozen=provenance.load(evidence_root/"summary.json")
        need(frozen==summary and summary["runtime_binary_sha256"]==runtime_binary_sha and summary["fresh_local_image_id"]==image
             and all(summary[k]==v for k,v in run.items()) and all(summary[k] is False for k in provenance.NEGATIVE)
             and summary["raw_bytes_uploaded"] is False and summary["context_sha256"]==provenance.canonical_sha(context)
             and summary["collection_sha256"]==provenance.canonical_sha(collection) and summary["resolution_sha256"]==provenance.canonical_sha(resolution)
             and summary["link_material_receipt_sha256"]==runtime["link_material_receipt_sha256"]
             and all(summary[k]==prefix_shas[n] for k,n in (("base_prefix_sha256","base-prefix.json"),("before_runtime_prefix_sha256","prefix-before.json"),("after_runtime_prefix_sha256","prefix-after.json"))),"local observer summary binding")
        verify_context(up,context)
        receipts,observed=collect_receipts(evidence_root/"receipts",plan,context)
        need(observed==collection,"local observed stage collection changed")
        checked_summary,checked_resolution=review_observation(plan,receipts,context,observed,image,runtime_binary_sha,
             whole.read(runtime_root/"out/build/link-material-preservation.json"),whole.read(base_path),
             whole.read(work/"prefix-before.json"),whole.read(work/"prefix-after.json"))
        need(checked_summary==summary and checked_resolution==resolution,"local observed resolution changed")
        stage.add("stage-observer/instrumented.Dockerfile",up/"Dockerfile.rillframe-observed",summary["instrumented_graph_sha256"])
        for name,value in (("context.json",context),("stage-plan.json",plan),("collection.json",collection),("resolution.json",resolution),("summary.json",summary)):
            stage.add("stage-observer/"+name,evidence_root/name,provenance.canonical_sha(value))
        for name,row in context["members"].items():
            stage.add("stage-observer/context/"+name,up/CONTEXT/name,row["sha256"],row["bytes"])
        for name,row in collection["stage_receipt_members"].items():
            stage.add("stage-observer/receipts/"+name,evidence_root/"receipts"/name,row["sha256"],row["bytes"])
        observation_sha=provenance.canonical_sha(summary)
    graph = stage.receipt(FINAL_RECEIPT, {
        "schema": SCHEMA, "part": "graph", **run, **NEGATIVE,
        "runtime_binary_sha256": runtime_binary_sha,
        "runtime_stage_sha256": file_identity(runtime_root / RUNTIME_RECEIPT)["sha256"],
        "direct_input_stage_sha256":direct_sha,
        **({"stage_observation_summary_sha256":observation_sha} if observation_sha is not None else {}),
        "selected_graph_source_archives": len(sources),
        "effective_graph_recipe_files": len(recipes),
        "upstream_recipe_commit": whole.COMMIT, "upstream_recipe_tree": upstream_tree,
        "original_recipe_archive_sha256": stage.rows["recipe/original-upstream-recipe.tar"]["sha256"],
        "producer_recipe_tree": producer_tree,
        "original_producer_archive_sha256": stage.rows["recipe/original-producer-recipe.tar"]["sha256"],
        "runtime_direct_source_acquisition_network_isolated": False,
        "base_toolchain_full_source_verified": False,
    })
    need(verify_stage(stage.root, FINAL_RECEIPT, "graph", run) == graph, "graph stage changed")
    need(runtime["member_bytes"] + graph["member_bytes"] + direct_bytes <= MAX_TOTAL, "whole local stage byte bound")
    need({p.name for p in root.iterdir()} == ({"runtime", "graph"} if direct_sha is None else {"runtime","graph","direct"}), "unexpected local handoff root members")
    result = {"schema": SCHEMA, **run, **NEGATIVE,
              "status": "LOCAL_OBSERVED_BYTES_ONLY",
              "runtime_binary_sha256": runtime_binary_sha,
              "runtime_stage_sha256": graph["runtime_stage_sha256"],
              "graph_stage_sha256": file_identity(stage.root / FINAL_RECEIPT)["sha256"],
              "direct_input_stage_sha256":direct_sha,
              "direct_input_member_bytes":direct_bytes,
              "runtime_build_network_none":direct_sha is not None,
              "member_bytes": runtime["member_bytes"] + graph["member_bytes"] + direct_bytes,
              "runtime_members": len(runtime["members"]), "graph_members": len(graph["members"]),
              "bytes_uploaded": False,
              "runtime_direct_source_acquisition_network_isolated": False,
              "base_toolchain_full_source_verified": False}
    whole.write(root / "local-handoff.json", result)
    return result


def review_direct_stage(root, result, *, env=None, verify_existing_index=False):
    """Rehash local bytes; the default producer exclusively writes its raw index."""
    need(type(verify_existing_index) is bool, "offline review index mode")
    run=same_run(os.environ if env is None else env,result["fresh_local_image_id"])
    ordinary(root,True)
    need({p.name for p in root.iterdir()}=={"runtime","graph","direct","local-handoff.json"},
         "offline review handoff root membership")
    handoff_raw=whole.read(ordinary(root/"local-handoff.json"))
    need(handoff_raw==whole.canonical(result) and result.get("schema")==SCHEMA
         and result.get("status")=="LOCAL_OBSERVED_BYTES_ONLY"
         and all(type(result.get(k)) is type(v) and result[k]==v for k,v in run.items())
         and all(result.get(k) is False for k in NEGATIVE)
         and result.get("bytes_uploaded") is False and result.get("runtime_build_network_none") is True
         and result.get("runtime_direct_source_acquisition_network_isolated") is False
         and result.get("base_toolchain_full_source_verified") is False,"offline review handoff identity")
    parts={};summaries={};total=0
    for label,part,name,key in (("runtime","runtime",RUNTIME_RECEIPT,"runtime_stage_sha256"),
                               ("graph","graph",FINAL_RECEIPT,"graph_stage_sha256"),
                               ("direct","direct-input",DIRECT_INPUT_RECEIPT,"direct_input_stage_sha256")):
        path=root/label/name
        identity=file_identity(ordinary(path),whole.MAX_META)
        need(identity["sha256"]==result[key],"offline review receipt digest mismatch")
        saved=verify_stage(root/label,name,part,run)
        need(file_identity(ordinary(path),whole.MAX_META)==identity,"offline review receipt changed")
        total+=saved["member_bytes"];need(total<=MAX_TOTAL,"offline review aggregate byte cap")
        parts[label]=saved
        summaries[label]={"sha256":identity["sha256"],"member_bytes":saved["member_bytes"],"members":len(saved["members"])}
    runtime,graph,direct=(parts[k] for k in ("runtime","graph","direct"))
    need(runtime["runtime_binary_sha256"]==graph["runtime_binary_sha256"]==result["runtime_binary_sha256"]
         ==runtime["members"]["out/runtime/libmpv-2.dll"]["sha256"]
         and runtime["all_observed_resolved_input_bytes_staged"] is True
         and runtime["offline_adapter_sha256"]==direct["offline_adapter_sha256"]
         and whole.SHA.fullmatch(runtime["offline_adapter_sha256"])
         and direct["all_observed_retained_input_bytes_staged"] is True
         and direct["retained_partition_count"]==len(profile.PARTITIONS)
         and graph["runtime_stage_sha256"]==direct["runtime_stage_sha256"]==summaries["runtime"]["sha256"]
         and graph["direct_input_stage_sha256"]==summaries["direct"]["sha256"]
         and result["member_bytes"]==total and result["direct_input_member_bytes"]==direct["member_bytes"]
         and result["runtime_members"]==summaries["runtime"]["members"] and result["graph_members"]==summaries["graph"]["members"],
         "offline review cross-stage binding")
    observer_sha=graph.get("stage_observation_summary_sha256")
    source_notice_summary=None
    if observer_sha is not None:
        observer_name="stage-observer/summary.json"
        need(graph["members"][observer_name]["sha256"]==observer_sha,"offline review stage observer digest")
        from whole_source_notice_index import review_observed_handoff
        source_notice_summary=review_observed_handoff(root,run,graph,observer_sha,staged_bytes=total,verify_existing_index=verify_existing_index)
    else:
        need(not verify_existing_index and not any(name.startswith("stage-observer/") for name in graph["members"]),
             "unexpected or missing stage observer members")
    need(whole.read(ordinary(root/"local-handoff.json"))==handoff_raw,"offline review handoff changed")
    return {"schema":"windows-whole-local-inventory-review-v1",**run,**NEGATIVE,
            "status":"OBSERVED_LOCAL_MEMBER_INVENTORIES_REVERIFIED",
            "local_handoff_sha256":whole.sha(handoff_raw),"parts":summaries,"member_bytes":total,
            **({"stage_observation_summary_sha256":observer_sha} if observer_sha is not None else {}),
            **({"source_notice_index_review":source_notice_summary} if source_notice_summary is not None else {}),
            "runtime_binary_sha256":runtime["runtime_binary_sha256"],
            "runtime_build_network_none":True,"bytes_uploaded":False,
            "runtime_direct_source_acquisition_network_isolated":False,"base_toolchain_full_source_verified":False}


if __name__ == "__main__":
    # Fixed local paths; the default public lane does not enable this helper.
    if sys.argv[1:] != ["stage-runtime"] or os.name != "posix":
        raise SystemExit("unsupported local handoff operation")
    work = Path("/workspace/producer")
    runtime_stage(work, {"direct_build": work / "work/mpv/build",
                         "opaque_ffbuild_prefix": Path("/opt/ffbuild"),
                         "cross_toolchain": Path("/opt/ct-ng")},
                  Path("/handoff-stage/runtime"), os.environ,
                  os.environ.get("RILLFRAME_FRESH_PREFIX_IMAGE_ID", ""))
