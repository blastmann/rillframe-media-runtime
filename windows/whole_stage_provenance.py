"""Bound observed whole-graph install deltas to actual resolved prefix inputs.

Source-reviewed interface for the explicit whole-graph observer. It
does not run stages, modify Dockerfiles, upload bytes, classify licenses or
establish corresponding source / link closure. All snapshots cover regular
link-material candidates only, with aliases deliberately not followed.
"""
from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

import fresh_whole_prefix as whole
from whole_candidate_handoff import file_identity, ordinary

SCHEMA = "windows-whole-stage-ownership-v1"
MAX_STAGES = 256
MAX_FILES = 16384
MAX_PAYLOAD = 8 * whole.GIB
MAX_CACHE = 6 * whole.GIB
MAX_RECEIPT_METADATA = 64*1024**2
ROOT_COPY_SCOPE_SCHEMA = "windows-whole-root-copy-scope-v1"
# Exact original pinned generator output independently reproduced from COMMIT
# and confirmed by the authenticated 0.5.8 candidate (run 52039496252).
# This binds every instruction, not only the two root COPY lines: combine is
# 73 ordered COPYs, final is three COPYs followed by the six-field FF_* ENV.
# No new RUN, ENV, base mutation or other graph shape can lift the blanket
# unresolved condition without an independent review and updated graph pin.
ROOT_COPY_GRAPH_SHA256 = "d67007030e178ea327b60f03014c95d306a3f42d51a67aad25371a8e2f26e79a"
ROOT_COPY_OPERATIONS = (
    ("mingw", "combine-layer", "COPY --link --from=mingw /opt/mingw/. /"),
    ("combine-layer", "final", "COPY --link --from=combine-layer /opt/mingw/. /"),
)
ROOT_COPY_KINDS = {"absent", "directory", "non-directory", "unknown"}

MATERIAL_SUFFIXES = (".a", ".o", ".obj", ".lib", ".dll", ".res", ".def", ".ld", ".syms")
NEGATIVE = {"complete_corresponding_source_verified": False,
            "notice_completeness_verified": False, "actual_link_closure_verified": False,
            "exact_selected_occurrences_verified": False, "relink_verified": False,
            "distribution_rights_reviewed": False, "release_authorized": False}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical_sha(value):
    return whole.sha(whole.canonical(value))


def canonical_rel(value):
    need(type(value) is str and 0 < len(value) <= 1024 and
         re.fullmatch(r"[A-Za-z0-9_.+ /-]+", value), "invalid material path")
    p = PurePosixPath(value)
    need(not p.is_absolute() and p.as_posix() == value and p.parts and
         all(x not in (".", "..") and not x.endswith((".", " ")) for x in p.parts),
         "material path escaped canonical relative root")
    return p


def artifact_identity(row):
    need(type(row) is dict and type(row.get("bytes")) is int and 0 <= row["bytes"] <= 2 * whole.GIB
         and type(row.get("sha256")) is str and whole.SHA.fullmatch(row["sha256"]), "invalid material identity")
    return {"bytes": row["bytes"], "sha256": row["sha256"]}


def root_copy_scope_supported(plan):
    """Only the exact reviewed original graph and ordered root copies qualify."""
    return (type(plan) is list and bool(plan) and
            all(d["original_graph_sha256"] == ROOT_COPY_GRAPH_SHA256 and
                d["unverified_prefix_copy_operations"] == [v[2] for v in ROOT_COPY_OPERATIONS]
                for d in plan))


def root_scope_is_disjoint(shape):
    """Prove only absence of a path capable of replacing /opt/ffbuild.

    Unrelated symbols/files inside the overlay are irrelevant. Any unavailable
    observation, alias/special ancestor, possible whiteout/opaque marker or
    present prefix retains the unresolved classification.
    """
    need(type(shape) is dict and set(shape) == {"source_opt", "source_mingw", "overlay_opt", "overlay_ffbuild",
         "overlay_root_markers", "overlay_opt_markers"}, "root copy scope shape")
    need(all(type(shape[k]) is str and shape[k] in ROOT_COPY_KINDS for k in ("source_opt", "source_mingw", "overlay_opt", "overlay_ffbuild"))
         and all(shape[k] is None or type(shape[k]) is bool for k in ("overlay_root_markers", "overlay_opt_markers")),
         "root copy scope observation kinds")
    if (shape["source_opt"], shape["source_mingw"], shape["overlay_root_markers"]) != ("directory", "directory", False):
        return False
    if shape["overlay_opt"] == "absent":
        return shape["overlay_ffbuild"] == "unknown" and shape["overlay_opt_markers"] is None
    return (shape["overlay_opt"], shape["overlay_ffbuild"], shape["overlay_opt_markers"]) == ("directory", "absent", False)


def validate_root_copy_scopes(plan, receipts, module_sha):
    """Bind fixed scope receipts to the exact same-run graph descriptor."""
    need(root_copy_scope_supported(plan) and type(receipts) is list and len(receipts) == len(ROOT_COPY_OPERATIONS)
         and type(module_sha) is str and whole.SHA.fullmatch(module_sha), "unsupported root copy scope evidence")
    desc = plan[0]; unresolved = []
    for index, (receipt, spec) in enumerate(zip(receipts, ROOT_COPY_OPERATIONS, strict=True)):
        source, dest, operation = spec
        expected = {"schema":ROOT_COPY_SCOPE_SCHEMA, "operation_index":index, "source_stage":source,
                    "destination_stage":dest, "operation":operation, "source_root":"/", "copy_source":"/opt/mingw/.",
                    "copy_destination":"/", "descriptor_sha256":canonical_sha(desc), "module_index_sha256":module_sha,
                    **{k:desc[k] for k in ("recipe_revision","run_id","run_attempt","candidate_version","original_graph_sha256")}}
        need(type(receipt) is dict and set(receipt) == set(expected)|{"shape","prefix_disjoint"}
             and all(type(receipt[k]) is type(v) and receipt[k] == v for k,v in expected.items())
             and type(receipt["prefix_disjoint"]) is bool
             and receipt["prefix_disjoint"] == root_scope_is_disjoint(receipt["shape"]), "root copy scope receipt identity")
        if not receipt["prefix_disjoint"]: unresolved.append(operation)
    return unresolved


def material_name(path):
    return path.lower().endswith(MATERIAL_SUFFIXES)


def stage_plan(original, recipes, sources, run):
    """Derive ordered stage descriptors from the original validated Dockerfile.

    The caller must supply the exact host-verified original/effective recipe
    rows and actual acquired archive identities, not prior build observations.
    A cache-less stage is represented but cannot establish source ownership.
    """
    need(type(run) is dict and set(run) == {"recipe_revision", "run_id", "run_attempt", "candidate_version"}
         and whole.HEX.fullmatch(run.get("recipe_revision", "")) and type(run["run_id"]) is int
         and 0 < run["run_id"] < 10**18 and type(run["run_attempt"]) is int and run["run_attempt"] == 1
         and whole.VERSION.fullmatch(run.get("candidate_version", "")), "invalid run identity")
    _, cached, selected = whole.graph(original)
    need(type(recipes) is dict and set(recipes) == set(selected) and len(recipes) <= MAX_STAGES,
         "recipe coverage")
    need(type(sources) is list and len(sources) == len(cached), "source coverage")
    by_cache = {}
    for row in sources:
        stage, command = row.get("stage"), row.get("download_command_sha256")
        key = (stage, command)
        need(key in cached and key not in by_cache and row.get("cache_archive") == f"{stage}_{command}.tar.xz"
             and type(row.get("bytes")) is int and 0 < row["bytes"] <= MAX_CACHE
             and type(row.get("sha256")) is str and whole.SHA.fullmatch(row["sha256"])
             and row.get("complete_source_verified") is False, "source cache identity")
        receipt = {k: v for k, v in row.items() if k not in ("cache_archive", "bytes", "sha256")}
        by_cache[key] = {"archive": row["cache_archive"], "bytes": row["bytes"], "sha256": row["sha256"],
                         "command_sha256": command, "acquisition_receipt_sha256": canonical_sha(receipt)}
    need(sum(v["bytes"] for v in by_cache.values()) <= MAX_CACHE, "source cache aggregate cap")
    descriptors = []
    seen = set()
    used_cache = set()
    alias = None
    combined = set(); combined_into_final = False; unverified_copies = []
    # Pinned generator emits literal single-line recipe/cache mounts. Reject
    # unknown or duplicated associations; whole.graph already checks syntax.
    for line in original.splitlines():
        if line.startswith("FROM "):
            from_match = re.fullmatch(r"FROM [A-Za-z0-9_./:+@-]+(?: AS ([A-Za-z0-9_.+-]+))?", line)
            need(from_match is not None, "unexpected stage alias")
            alias = from_match[1]
        if alias == "combine-layer" and line.startswith("COPY "):
            copied = re.fullmatch(r"COPY --link --from=([A-Za-z0-9_.+-]+) \$FFBUILD_DESTPREFIX/\. \$FFBUILD_PREFIX", line)
            if copied:
                combined.add(copied[1])
                continue
        if alias is None and line.startswith("COPY ") and line == "COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX":
            combined_into_final = True
            continue
        if alias in (None, "combine-layer") and line.startswith("COPY "):
            # Pinned generator also copies toolchain/native tools via literal
            # paths. A disjoint destination doesn't target /opt/ffbuild;
            # however a root or ancestor copy (mingw) can, and a noncanonical
            # expression cannot be interpreted here. Preserve the unknown
            # potentially overlapping operation instead of claiming uniqueness.
            copied = re.fullmatch(r"COPY --link --from=[A-Za-z0-9_.+-]+ /[A-Za-z0-9_./+-]+ (/[A-Za-z0-9_./+-]*)", line)
            target = PurePosixPath(copied[1]) if copied else None
            prefix = PurePosixPath("/opt/ffbuild")
            if (target is None or ".." in target.parts or target.is_relative_to(prefix)
                    or prefix.is_relative_to(target)):
                need(len(unverified_copies) < MAX_STAGES and len(line) <= 2048, "unverified copy bound")
                unverified_copies.append(line)
        paths = re.findall(r"--mount=src=(scripts\.d/[^,\s]+),dst=/stage\.sh", line)
        caches = re.findall(r"--mount=src=(\.cache/downloads/[^,\s]+),dst=/cache\.tar\.xz", line)
        if not paths and not caches:
            continue
        need(alias and line.startswith("RUN ") and len(paths) == 1 and len(caches) <= 1,
             "unrecognized stage operation")
        recipe = paths[0]
        need(recipe in recipes and recipe not in seen and whole.STAGE.fullmatch(recipe), "duplicate stage recipe")
        seen.add(recipe)
        row = recipes[recipe]
        need(type(row) is dict and set(row) in ({"git_blob", "sha256"}, {"git_blob", "sha256", "effective_sha256"})
             and whole.HEX.fullmatch(row.get("git_blob", "")) and whole.SHA.fullmatch(row.get("sha256", ""))
             and whole.SHA.fullmatch(row.get("effective_sha256", row["sha256"])), "recipe identity")
        source = None
        if caches:
            match = whole.CACHE.fullmatch(caches[0]); need(match is not None, "invalid source mount")
            key = match.groups()
            need(key in by_cache and key not in used_cache and key[0] == PurePosixPath(recipe).stem,
                 "source cache associated with wrong recipe")
            source = by_cache[key]; used_cache.add(key)
        descriptors.append({"schema": SCHEMA, **run, "upstream_recipe_commit": whole.COMMIT,
                            "original_graph_sha256": whole.sha(original.encode("utf-8")),
                            "ordinal": len(descriptors), "stage_alias": alias, "recipe": recipe,
                            "original_recipe_git_blob": row["git_blob"], "original_recipe_sha256": row["sha256"],
                            "effective_recipe_sha256": row.get("effective_sha256", row["sha256"]), "source": source})
    need(seen == set(selected) and used_cache == set(cached) and combined_into_final
         and combined <= {d["stage_alias"] for d in descriptors}, "incomplete ordered stage coverage")
    # A stage not observed to contribute its canonical DESTPREFIX to the
    # combine layer is not a candidate owner, even if its bytes happen to match.
    for desc in descriptors:
        desc["canonical_final_prefix_copy"] = desc["stage_alias"] in combined
        desc["unverified_prefix_copy_operations"] = unverified_copies
    return descriptors


def verify_inputs(desc, mounted_recipe, cache_archive, acquisition_receipt):
    need(file_identity(mounted_recipe, cap=2*1024**2)["sha256"] == desc["effective_recipe_sha256"],
         "mounted stage recipe differs")
    source = desc["source"]
    if source is None:
        need(cache_archive is None and acquisition_receipt is None, "unexpected source files without cache mount")
        return
    need(cache_archive is not None and acquisition_receipt is not None, "missing source mount evidence")
    need(file_identity(cache_archive, cap=MAX_CACHE) == {k: source[k] for k in ("bytes", "sha256")},
         "mounted cache bytes differ")
    # Require exact canonical acquisition receipt bytes without interpreting
    # an arbitrary path/URL from the receipt. Its SHA is bound by stage_plan.
    need(file_identity(acquisition_receipt, cap=whole.MAX_META)["sha256"] == source["acquisition_receipt_sha256"],
         "mounted acquisition receipt differs")


def snapshot(prefix):
    """Observe actual regular candidate files of a DESTPREFIX, not aliases."""
    need(prefix.is_absolute() and prefix.resolve() == prefix, "invalid stage prefix root")
    if not prefix.exists():
        need(not prefix.is_symlink(), "dangling prefix alias")
        return {"files": {}, "payload_bytes": 0}
    ordinary(prefix, True)
    files = {}; total = visited = 0
    def fail(err):
        raise err
    for here, dirs, names in os.walk(prefix, followlinks=False, onerror=fail):
        p = Path(here); ordinary(p, True)
        visited += len(dirs) + len(names)
        need(visited <= whole.MAX_ROWS, "stage walk bound")
        for name in list(dirs):
            s = (p/name).lstat()
            if stat.S_ISLNK(s.st_mode) or getattr(s, "st_file_attributes", 0) & 0x400:
                dirs.remove(name)  # never follow aliases; coverage remains observational
            else:
                need(stat.S_ISDIR(s.st_mode), "invalid stage directory")
        for name in names:
            child = p/name; s = child.lstat()
            if stat.S_ISLNK(s.st_mode) or getattr(s, "st_file_attributes", 0) & 0x400:
                continue
            need(stat.S_ISREG(s.st_mode), "special stage output")
            rel = child.relative_to(prefix).as_posix()
            if not material_name(rel):
                continue
            canonical_rel(rel)
            need(rel not in files and len(files) < MAX_FILES, "stage file bound")
            row = file_identity(child, cap=2*whole.GIB)
            total += row["bytes"]; need(total <= MAX_PAYLOAD, "stage payload bound")
            files[rel] = row
    return {"files": files, "payload_bytes": total}


def validate_snapshot(value):
    need(type(value) is dict and set(value) == {"files", "payload_bytes"} and type(value["files"]) is dict
         and len(value["files"]) <= MAX_FILES and type(value["payload_bytes"]) is int, "stage snapshot shape")
    files = value["files"]
    for key, row in files.items():
        canonical_rel(key)
        need(material_name(key) and artifact_identity(row) == row, "invalid stage member")
    need(sum(row["bytes"] for row in files.values()) == value["payload_bytes"] <= MAX_PAYLOAD, "stage snapshot bytes")
    return files


def delta(before, after):
    old, new = validate_snapshot(before), validate_snapshot(after)
    return {"added_or_changed": {p: v for p, v in new.items() if old.get(p) != v},
            "removed": sorted(set(old)-set(new))}


def before_stage(desc, prefix, recipe, cache=None, receipt=None):
    verify_inputs(desc, recipe, cache, receipt)
    return {"phase": "before", "descriptor_sha256": canonical_sha(desc), "snapshot": snapshot(prefix)}


def after_stage(desc, prefix, recipe, before, cache=None, receipt=None):
    verify_inputs(desc, recipe, cache, receipt)
    need(type(before) is dict and set(before) == {"phase", "descriptor_sha256", "snapshot"}
         and before["phase"] == "before" and before["descriptor_sha256"] == canonical_sha(desc), "stage before identity")
    after = snapshot(prefix)
    return {"schema": SCHEMA, "descriptor": desc, "before": before["snapshot"], "after": after,
            **delta(before["snapshot"], after), **NEGATIVE}


def validate_receipts(plan, receipts):
    need(type(plan) is list and type(receipts) is list and 0 < len(plan) == len(receipts) <= MAX_STAGES,
         "stage receipt count")
    by_ord = {}; receipt_bytes = 0
    for r in receipts:
        need(type(r) is dict and set(r) == {"schema", "descriptor", "before", "after", "added_or_changed", "removed"} | set(NEGATIVE)
             and r["schema"] == SCHEMA and all(r[k] is False for k in NEGATIVE), "stage receipt shape")
        ordinal = r["descriptor"]["ordinal"]
        need(type(ordinal) is int and 0 <= ordinal < len(plan) and ordinal not in by_ord and r["descriptor"] == plan[ordinal],
             "receipt descriptor identity")
        need(delta(r["before"], r["after"]) == {k: r[k] for k in ("added_or_changed", "removed")}, "invalid observed stage delta")
        receipt_bytes += len(whole.canonical(r))
        need(receipt_bytes <= MAX_RECEIPT_METADATA, "aggregate stage receipt metadata bound")
        by_ord[ordinal] = r
    # Track only currently observed group outputs. A later same-alias
    # removal/overwrite invalidates the earlier owner; a byte-identical
    # unchanged output carries forward. Unobserved changes between group
    # stages invalidate that alias's prior provenance, rather than guessing.
    groups = {}; previous = {}
    for ordinal in range(len(plan)):
        r = by_ord[ordinal]; desc = r["descriptor"]; alias = desc["stage_alias"]
        old, new = r["before"]["files"], r["after"]["files"]
        owners = groups.setdefault(alias, {})
        if alias in previous and old != previous[alias]:
            for path in list(owners):
                if old.get(path) != previous[alias].get(path):
                    owners.pop(path)
        for path in r["removed"]:
            owners.pop(path, None)
        for path, identity in r["added_or_changed"].items():
            owners[path] = (identity, desc)
        previous[alias] = new
    # Return final observed bytes even when their owner was never observed.
    # Otherwise a copied alias with the same unowned bytes could be silently
    # excluded from the candidate set, falsely leaving another alias unique.
    return groups, previous


def prefix_file(prefix, relative):
    row = prefix["files"].get(relative)
    if row is None or row.get("kind") != "file":
        return None
    return artifact_identity(row)


def resolve(plan, receipts, base, before_runtime, after_runtime, material_receipt, *, root_copy_scopes=None, module_sha=None):
    """Bind actual resolved prefix material bytes to observed stage ownership.

    Base/overlay and other domains retain explicit unresolved classifications.
    The caller supplies exact same-run frozen prefix and preserved material
    receipts, individually verified by the whole-runtime handoff.
    """
    groups, final_alias_files = validate_receipts(plan, receipts)
    combined_aliases = {d["stage_alias"] for d in plan if d["canonical_final_prefix_copy"]}
    unverified_copies = plan[0]["unverified_prefix_copy_operations"]
    need(all(d["unverified_prefix_copy_operations"] == unverified_copies for d in plan), "copy scope mismatch")
    original_unverified_copies = unverified_copies
    scope_digest = None
    if root_copy_scopes is not None:
        unverified_copies = validate_root_copy_scopes(plan, root_copy_scopes, module_sha)
        scope_digest = canonical_sha(root_copy_scopes)
    need(material_receipt.get("post_test_resolved_input_bytes_match_link_observation") is True
         and material_receipt.get("release_authorized") is False and all(
             type(material_receipt.get(k)) is type(plan[0][k]) and material_receipt[k] == plan[0][k]
             for k in ("recipe_revision", "run_id", "run_attempt")), "unverified material receipt")
    rows = []; seen = set(); materials = material_receipt["materials"]
    need(type(materials) is list and len(materials) <= MAX_FILES, "material receipt bound")
    for material in materials:
        domain, path = material["domain"], material["path"]
        need(domain in ("direct_build", "opaque_ffbuild_prefix", "cross_toolchain") and path not in seen,
             "unexpected actual material domain/path")
        seen.add(path); identity = artifact_identity(material); candidates = []; unknown_aliases = []; observed_status = None
        if domain == "opaque_ffbuild_prefix":
            p = PurePosixPath(path); root = PurePosixPath("/opt/ffbuild")
            need(p.is_absolute() and p != root and p.is_relative_to(root) and p.as_posix() == path, "prefix path escaped")
            rel = canonical_rel(p.relative_to(root).as_posix()).as_posix()
            need(prefix_file(after_runtime, rel) == identity, "actual prefix material differs from final snapshot")
            if prefix_file(before_runtime, rel) != identity:
                status = "runtime_overlay_added_or_changed"
            else:
                for alias in sorted(combined_aliases):
                    if final_alias_files[alias].get(rel) != identity:
                        continue
                    owner = groups[alias].get(rel)
                    if owner is None or owner[0] != identity:
                        unknown_aliases.append(alias)
                    else:
                        candidates.append(owner[1])
                if prefix_file(base, rel) == identity:
                    status = "base_equal_stage_owner_ambiguous" if candidates or unknown_aliases else "base_inherited"
                elif len(candidates) > 1 or (candidates and unknown_aliases):
                    status = "ambiguous_stage_owner"
                elif unknown_aliases:
                    status = "unresolved_unobserved_alias_owner"
                elif not candidates:
                    status = "unmatched_stage_owner"
                elif candidates[0]["source"] is None:
                    status = "stage_output_without_acquired_source"
                else:
                    status = "unique_observed_stage_output"
                if unverified_copies:
                    observed_status = status
                    status = "unresolved_custom_prefix_copy_scope"
        else:
            status = "unresolved_" + domain
        rows.append({"domain": domain, "path": path, **identity, "status": status,
                     "candidate_stage_ordinals": sorted(desc["ordinal"] for desc in candidates),
                     "unobserved_matching_aliases": unknown_aliases,
                     "observed_status_before_custom_copy_boundary": observed_status})
    counts = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    ordered = [canonical_sha(r) for r in sorted(receipts, key=lambda r:r["descriptor"]["ordinal"])]
    return {"schema": SCHEMA, "status": "OBSERVED_INSTALL_DELTA_MAPPING_ONLY", "stage_plan_sha256": canonical_sha(plan),
            "ordered_stage_receipt_sha256": canonical_sha(ordered), "stage_count": len(plan),
            "unverified_prefix_copy_operations": unverified_copies,
            **({"root_copy_scope_receipts_sha256":scope_digest,
                "original_unverified_prefix_copy_operations":original_unverified_copies,
                "observed_disjoint_root_copy_count":len(original_unverified_copies)-len(unverified_copies)} if scope_digest is not None else {}),
            "material_receipt_sha256": canonical_sha(material_receipt), "base_prefix_sha256": canonical_sha(base),
            "before_runtime_prefix_sha256": canonical_sha(before_runtime), "after_runtime_prefix_sha256": canonical_sha(after_runtime),
            "material_status_counts": counts, "materials": rows, **NEGATIVE}


def load(path):
    # The local review uses canonical JSON created in runner-owned
    # scratch. Duplicate keys never silently overwrite identity fields.
    raw = whole.read(ordinary(path))
    value = json.loads(raw, object_pairs_hook=whole.unique_json_object)
    need(whole.canonical(value) == raw, "noncanonical receipt bytes")
    return value
