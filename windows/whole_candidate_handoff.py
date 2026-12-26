"""Local-only assembly of observed Windows whole-graph candidate bytes.

This is NOT a publisher or complete-source/relink proof. The public workflow
cannot enable staging; a future separately reviewed local consumer can invoke
the Python handoff hook before the owned runner scratch is discarded.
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
DIRECT_ROLES = tuple(pin.role for pin in profile.GIT if pin.role != "windows-rs")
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


def checksum_set(out):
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
    need(mandatory <= set(rows) and len(rows) <= MAX_ROWS, "missing mandatory producer output")
    need(all(rows[name] == digest for name, digest in ARCHIVES.items()), "pinned direct archive checksum differs")
    roles = set()
    for name in set(rows) - mandatory:
        parts = PurePosixPath(name).parts
        need(len(parts) == 3 and parts[0] == "licenses" and parts[1] in DIRECT_ROLES
             and parts[2].lower().startswith(("license", "copying", "copyright")),
             "unexpected producer output member")
        roles.add(parts[1])
    need(roles == set(DIRECT_ROLES), "missing observed direct license role")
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


def runtime_stage(work, roots, dest, env, image):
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
    checksums, checksum_sha = checksum_set(out)
    need(members(out) == set(checksums) | {"SHA256SUMS"}, "producer output/checksum membership mismatch")
    need(checksums["runtime/libmpv-2.dll"] == candidate["runtime_binary_sha256"]
         and checksums["build/link-evidence-identity.json"] == candidate["link_pointer_sha256"],
         "producer output checksum/identity mismatch")
    stage = Stage(dest)
    for name, digest in sorted(checksums.items()):
        stage.add("out/" + name, out.joinpath(*relative(name).parts), digest)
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


def bind_runtime_members(runtime, work, roots, run, expected):
    """Re-derive exact member coverage from host-visible producer receipts.

    Container-only paths are matched lexically to fixed domain roots.  The
    host rehashes the staged copy; it never opens a recorded container path.
    """
    out, evidence = work / "out", work / "review-evidence"
    checksums, checksum_sha = checksum_set(out)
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
    linked = ordinary(work / "work/mpv/build/libmpv-2.dll")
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
         and runtime["linked_binary_sha256"] == candidate["linked_binary_sha256"]
         and all(runtime[k] == v for k, v in expected.items())
         and runtime["members"] == rows, "runtime stage omitted or changed observed producer members")


def graph_stage(root, up, sources, recipes, base_path, work, original,
                generated_sha, acquisition_sha, prefix_shas, env, image, expected, runtime_roots,
                upstream_recipe_archive, upstream_tree, producer_recipe_archive, producer_tree):
    """Run on the host before source-cache scratch disappears; verify both parts."""
    run = same_run(env, image)
    runtime_root = root / "runtime"
    runtime = verify_stage(runtime_root, RUNTIME_RECEIPT, "runtime", run)
    bind_runtime_members(runtime, work, runtime_roots, run, expected)
    runtime_binary_sha = expected["runtime_binary_sha256"]
    generated, selected_caches, selected_recipes = whole.graph(original)
    need(whole.sha(generated.encode("utf-8")) == generated_sha
         and len(sources) == len(selected_caches)
         and {(r["stage"], r["download_command_sha256"]) for r in sources} == set(selected_caches)
         and set(recipes) == set(selected_recipes), "selected source/recipe coverage differs from actual graph")
    stage = Stage(root / "graph", MAX_TOTAL - runtime["member_bytes"])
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
    graph = stage.receipt(FINAL_RECEIPT, {
        "schema": SCHEMA, "part": "graph", **run, **NEGATIVE,
        "runtime_binary_sha256": runtime_binary_sha,
        "runtime_stage_sha256": file_identity(runtime_root / RUNTIME_RECEIPT)["sha256"],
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
    need(runtime["member_bytes"] + graph["member_bytes"] <= MAX_TOTAL, "whole local stage byte bound")
    need({p.name for p in root.iterdir()} == {"runtime", "graph"}, "unexpected local handoff root members")
    result = {"schema": SCHEMA, **run, **NEGATIVE,
              "status": "LOCAL_OBSERVED_BYTES_ONLY",
              "runtime_binary_sha256": runtime_binary_sha,
              "runtime_stage_sha256": graph["runtime_stage_sha256"],
              "graph_stage_sha256": file_identity(stage.root / FINAL_RECEIPT)["sha256"],
              "member_bytes": runtime["member_bytes"] + graph["member_bytes"],
              "runtime_members": len(runtime["members"]), "graph_members": len(graph["members"]),
              "bytes_uploaded": False,
              "runtime_direct_source_acquisition_network_isolated": False,
              "base_toolchain_full_source_verified": False}
    whole.write(root / "local-handoff.json", result)
    return result


if __name__ == "__main__":
    # Fixed local paths for a future explicitly wired Python-only review hook.
    # No workflow input or environment variable enables this on the public lane.
    if sys.argv[1:] != ["stage-runtime"] or os.name != "posix":
        raise SystemExit("unsupported local handoff operation")
    work = Path("/workspace/producer")
    runtime_stage(work, {"direct_build": work / "work/mpv/build",
                         "opaque_ffbuild_prefix": Path("/opt/ffbuild"),
                         "cross_toolchain": Path("/opt/ct-ng")},
                  Path("/handoff-stage/runtime"), os.environ,
                  os.environ.get("RILLFRAME_FRESH_PREFIX_IMAGE_ID", ""))
