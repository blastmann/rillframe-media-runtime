"""Local exact-byte source/notice/relink review index; never a release proof."""
from __future__ import annotations

import lzma
import os
from pathlib import PurePosixPath
import re
import tarfile

import archive_evidence
import fresh_whole_prefix as whole
import link_evidence
import whole_candidate_handoff as handoff
import whole_stage_provenance as provenance

SCHEMA = "windows-whole-source-notice-review-v1"
MAX_EXPANDED = 48 * whole.GIB
MAX_ENTRIES = 500_000
MAX_NOTICE_BYTES = 2 * 1024**2
MAX_NOTICES = 20_000
MAX_ARCHIVE_NAMES = 200_000
MAX_ARCHIVE_PATH_BYTES = 32 * 1024**2
MAX_ALL_PATH_BYTES = 128 * 1024**2
MAX_NOTICE_METADATA = 8 * 1024**2
MAX_METADATA = 32 * 1024**2
NOTICE_NAME = re.compile(r"^(?:licen[cs]e|copying|copyright|notice|authors)(?:[._-].*)?$", re.I)
ROOTS = {"direct_build": PurePosixPath("/workspace/producer/work/mpv/build"),
         "opaque_ffbuild_prefix": PurePosixPath("/opt/ffbuild"),
         "cross_toolchain": PurePosixPath("/opt/ct-ng")}

def need(ok, message):
    if not ok:
        raise ValueError(message)


def rel(path):
    return handoff.relative(path)


class TarInfo(tarfile.TarInfo):
    # TarFile otherwise allocates the entire GNU/PAX extension before exposing
    # the next member to our loop. Reject unsupported sparse metadata entirely.
    def _proc_pax(self, tar):
        need(self.size <= MAX_NOTICE_BYTES, "source tar extended metadata cap")
        return super()._proc_pax(tar)

    def _proc_gnulong(self, tar):
        need(self.size <= MAX_NOTICE_BYTES, "source tar long name cap")
        return super()._proc_gnulong(tar)

    def _proc_sparse(self, tar):
        raise ValueError("unsupported source tar sparse metadata")

    def _proc_gnusparse_10(self, *args):
        raise ValueError("unsupported source tar sparse metadata")


class Expanded:
    def __init__(self, stream, budget):
        self.stream = stream
        self.budget = budget

    def read(self, count):
        need(type(count) is int and 0 <= count <= 1024**2, "source tar stream read cap")
        raw = self.stream.read(count)
        self.budget["bytes"] += len(raw)
        need(self.budget["bytes"] <= MAX_EXPANDED, "source tar expansion cap")
        return raw


def archive_notices(path, expected, budget):
    """Inventory candidate notice bytes, without extracting or following any link.

    This is a locator, not a manifest of complete source or license texts.
    Link-like notice names, duplicates, unsupported members and nested archives
    are explicitly retained as uncertainty, not treated as missing obligations.
    """
    need(handoff.file_identity(path) == expected, "source archive changed")
    before = handoff.state(path)
    notices = []; names = set(); duplicate_names = 0; links = 0; nested = 0; special = 0
    name_bytes = 0
    with path.open("rb") as raw:
        need(handoff.identity(os.fstat(raw.fileno())) == before, "source archive handle changed")
        with lzma.LZMAFile(raw) as decoded:
            bounded = Expanded(decoded, budget)
            with tarfile.open(fileobj=bounded, mode="r|", tarinfo=TarInfo) as archive:
                for member in archive:
                    archive.members.clear()  # stream only; no link lookup or extraction to disk
                    budget["entries"] += 1
                    need(budget["entries"] <= MAX_ENTRIES, "source tar entry cap")
                    name = member.name
                    need(type(name) is str and 0 < len(name) <= 4096 and "\x00" not in name,
                         "source tar path cap")
                    encoded_size = len(name.encode("utf-8",errors="surrogateescape"))
                    name_bytes += encoded_size; budget["path_bytes"] += encoded_size
                    need(name_bytes <= MAX_ARCHIVE_PATH_BYTES and budget["path_bytes"] <= MAX_ALL_PATH_BYTES
                         and len(names) < MAX_ARCHIVE_NAMES, "source tar pathname memory cap")
                    normalized = name.removeprefix("./").rstrip("/")
                    parts = PurePosixPath(normalized).parts
                    need(not normalized.startswith("/") and ".." not in parts and "\\" not in normalized,
                         "source tar path escaped")
                    if normalized in names:
                        duplicate_names += 1
                    names.add(normalized)
                    if member.issym() or member.islnk():
                        links += 1
                    elif not member.isfile() and not member.isdir():
                        special += 1
                    if member.isfile() and normalized.lower().endswith((".zip", ".tar", ".tgz", ".tar.gz", ".tar.xz", ".crate", ".tar.bz2")):
                        nested += 1
                    if not parts or ".git" in parts or not NOTICE_NAME.fullmatch(parts[-1]):
                        continue
                    budget["notices"] += 1
                    need(budget["notices"] <= MAX_NOTICES, "source notice count cap")
                    row = {"path": normalized, "occurrence": budget["entries"], "bytes": member.size}
                    if member.isfile() and not member.issparse() and 0 <= member.size <= MAX_NOTICE_BYTES:
                        stream = archive.extractfile(member)
                        need(stream is not None, "notice member missing")
                        with stream:
                            data = stream.read(MAX_NOTICE_BYTES + 1)
                        need(len(data) == member.size, "notice member truncated")
                        row.update(status="observed_notice_named_regular_bytes", sha256=whole.sha(data))
                    else:
                        row.update(status="unresolved_notice_named_nonregular_or_oversized", sha256=None)
                    budget["notice_metadata_bytes"] += len(whole.canonical(row))
                    need(budget["notice_metadata_bytes"] <= MAX_NOTICE_METADATA, "source notice metadata budget")
                    notices.append(row)
            # Drain decompressed stream, including trailing bytes, to verify the
            # compressed stream checksum and expansion limit. TarFile ignores
            # possible extra concatenated content after end marker: no closure.
            while bounded.read(1024**2):
                pass
        need(handoff.identity(os.fstat(raw.fileno())) == before, "source archive changed during scan")
    need(handoff.state(path) == before and handoff.file_identity(path) == expected, "source archive changed during scan")
    return {"archive": expected, "candidate_notices": notices, "duplicate_path_records": duplicate_names,
            "link_records": links, "nested_archive_records": nested, "other_special_records": special,
            "notice_inventory_complete": False, "source_archive_extraction_verified": False}


def staged_json(root, rows, name, cap=whole.MAX_META):
    path = root.joinpath(*rel(name).parts)
    need(name in rows and handoff.file_identity(path, cap=cap) == rows[name], "different staged receipt bytes")
    value = handoff.read_json(path, cap)
    need(handoff.file_identity(path, cap=cap) == rows[name], "staged receipt changed during read")
    return value


def index_link_selections(runtime, mapped, supplement, material, ownership, *, offline=False):
    """Join all map selectors/LOADs; never identify chosen member from name."""
    archive_evidence.verify_supplement(supplement, mapped)
    materials = {row["path"]:row for row in material["materials"]}
    owners = {row["path"]:row for row in ownership["materials"]}
    need(len(materials) == len(material["materials"]) == len(owners) == len(ownership["materials"])
         and set(materials) == set(owners), "link ownership coverage")
    output = []; counts = {}; unresolved = []; material_names = set(); metadata_bytes = 0
    for path, row in materials.items():
        owner = owners[path]
        domain = row["domain"]
        need(owner["domain"] == domain and provenance.artifact_identity(owner) == provenance.artifact_identity(row)
             and domain in ROOTS, "link ownership identity")
        p = PurePosixPath(path); root = (PurePosixPath("/work/producer/work/mpv/build")
            if offline and domain == "direct_build" else ROOTS[domain])
        need(p.is_absolute() and p != root and p.is_relative_to(root) and p.as_posix() == path,
             "link material outside expected runtime root")
        name = f"relink-inputs/{domain}/{p.relative_to(root).as_posix()}"
        rel(name)
        need(runtime.get(name) == provenance.artifact_identity(row), "missing exact retained relink input")
        material_names.add(name)
        counts[path] = {"load_records":0, "selected_member_records":0}
    need({name for name in runtime if name.startswith("relink-inputs/")} == material_names,
         "extra relink inputs")
    pairs = ((kind, rows, extras) for kind, rows, extras in (
        ("selected_member", mapped["gnu_map_selected_archive_members"], supplement["archive_member_candidates"]),
        ("load", mapped["gnu_map_load_records"], [None]*len(mapped["gnu_map_load_records"]))))
    for kind, rows, extras in pairs:
        for row, extra in zip(rows, extras):
            key = row.get("resolved_path")
            result = {"kind":kind, "observed_name":row["path"], "member":row.get("member"),
                      "material_path":key, "exact_selected_occurrence_verified":False}
            if key is None:
                unresolved.append({"kind":kind,"path":row["path"], **({"member":row["member"]} if kind=="selected_member" else {})})
                result["status"] = "unresolved_link_path"
            else:
                need(key in materials and provenance.artifact_identity(materials[key]) == provenance.artifact_identity(row),
                     "link selection differs from retained material")
                counts[key]["load_records" if kind=="load" else "selected_member_records"] += 1
                result["status"] = owners[key]["status"]
            if extra is not None:
                result["candidate_occurrences"] = extra["candidates"]
                result["archive_candidate_status"] = extra["status"]
            metadata_bytes += len(whole.canonical(result))
            need(metadata_bytes <= MAX_METADATA//2, "link selection metadata budget")
            output.append(result)
    need(len(output) <= link_evidence.MAX_INPUTS and unresolved == material["unresolved_paths"]
         and all(all(materials[path][k] == v for k,v in cnt.items()) for path,cnt in counts.items()),
         "link selection counts differ")
    return output


def review(root, run, plan, receipts, *, root_copy_scopes=None, module_sha=None):
    """Call only inside the existing exact same-run owned handoff boundary.

    Run includes the actual fresh image ID, and the caller has already
    collected observer receipts from that container. No raw upload or relink.
    """
    need(type(plan) is list and 0 < len(plan) <= provenance.MAX_STAGES, "invalid stage plan")
    rroot, groot = root/"runtime", root/"graph"
    runtime = handoff.verify_stage(rroot, handoff.RUNTIME_RECEIPT, "runtime", run)
    graph = handoff.verify_stage(groot, handoff.FINAL_RECEIPT, "graph", run)
    rr, gr = runtime["members"], graph["members"]
    runtime_sha = handoff.file_identity(rroot/handoff.RUNTIME_RECEIPT)["sha256"]
    need(graph["runtime_stage_sha256"] == runtime_sha and graph["runtime_binary_sha256"] == runtime["runtime_binary_sha256"]
         and runtime["all_observed_resolved_input_bytes_staged"] is True
         and all(all(type(d[k]) is type(run[k]) and d[k] == run[k] for k in ("recipe_revision","run_id","run_attempt","candidate_version")) for d in plan),
         "same run graph/runtime differs")
    material = staged_json(rroot, rr, "out/build/link-material-preservation.json", 8*1024**2)
    mapped = staged_json(rroot, rr, "review-evidence/link-input-intake.json", link_evidence.MAX_TEXT)
    supplement = staged_json(rroot, rr, "review-evidence/archive-member-intake.json", link_evidence.MAX_TEXT)
    need(material["link_input_intake_sha256"] == rr["review-evidence/link-input-intake.json"]["sha256"]
         and material["candidate_archive_intake_sha256"] == rr["review-evidence/archive-member-intake.json"]["sha256"]
         and runtime["link_material_receipt_sha256"] == rr["out/build/link-material-preservation.json"]["sha256"],
         "same run map/receipt identity differs")
    snapshots = [staged_json(groot,gr,"prefix-inventory/"+name) for name in
                 ("base-prefix.json","prefix-before.json","prefix-after.json")]
    original = "original-graph.Dockerfile"
    need(gr[original]["sha256"] == plan[0]["original_graph_sha256"] == handoff.file_identity(groot/original)["sha256"]
         and all(d["original_graph_sha256"] == gr[original]["sha256"] for d in plan), "original stage graph differs")
    # Reconstruct exact plan from original graph and original tracked recipes,
    # never infer aliases/source associations from the supplied descriptors.
    original_raw = whole.read(groot/original)
    _, caches, selected = whole.graph(original_raw.decode("utf-8"))
    recipe_archive = "recipe/original-upstream-recipe.tar"
    need(gr[recipe_archive]["bytes"] <= 16*1024**2 and graph["upstream_recipe_commit"] == whole.COMMIT
         and graph["original_recipe_archive_sha256"] == gr[recipe_archive]["sha256"], "original recipe archive identity")
    recipes = {}
    with tarfile.open(groot/recipe_archive,"r:") as ar:
        need(ar.pax_headers.get("comment") == whole.COMMIT, "original recipe Git archive commit")
        for member in ar:
            if not member.name.startswith("ffbuild-recipe/"):
                continue
            name=member.name.removeprefix("ffbuild-recipe/")
            if name not in selected:continue
            need(name not in recipes and member.isfile() and 0 < member.size <= 2*1024**2,
                 "duplicate or invalid original recipe member")
            f=ar.extractfile(member);need(f is not None,"missing original recipe member")
            with f:raw=f.read(2*1024**2+1)
            need(len(raw)==member.size,"truncated original recipe member")
            effective=gr["recipe/"+name]["sha256"]
            recipes[name]={"git_blob":whole.git_blob(raw),"sha256":whole.sha(raw),"effective_sha256":effective}
    need(set(recipes)==set(selected) and len(recipes)==graph["effective_graph_recipe_files"],
         "original effective recipe coverage")
    source_rows=[]
    for name,command in caches:
        archive="source-cache/"+f"{name}_{command}.tar.xz"
        meta="source-cache/rillframe-meta-"+f"{name}_{command}.json"
        source_rows.append({**staged_json(groot,gr,meta),**gr[archive],"cache_archive":archive.removeprefix("source-cache/")})
    canonical=provenance.stage_plan(original_raw.decode("utf-8"),recipes,source_rows,
                                    {k:run[k] for k in ("recipe_revision","run_id","run_attempt","candidate_version")})
    need(canonical==[{k:v for k,v in d.items() if k!="observed_patch_tree"} for d in plan],
         "canonical original graph plan differs")
    ownership = provenance.resolve(plan, receipts, *snapshots, material,root_copy_scopes=root_copy_scopes,module_sha=module_sha)
    direct, adapter = graph.get("direct_input_stage_sha256"), runtime.get("offline_adapter_sha256")
    offline = direct is not None or adapter is not None
    if offline:
        need(type(direct) is str and whole.SHA.fullmatch(direct) and type(adapter) is str
             and whole.SHA.fullmatch(adapter), "offline handoff identities differ")
        direct_root = root/"direct"
        d = handoff.verify_stage(direct_root,handoff.DIRECT_INPUT_RECEIPT,"direct-input",run)
        need(handoff.file_identity(direct_root/handoff.DIRECT_INPUT_RECEIPT)["sha256"] == direct
             and d["runtime_stage_sha256"] == runtime_sha and d["offline_adapter_sha256"] == adapter,
             "offline direct stage identity differs")
    selections = index_link_selections(rr,mapped,supplement,material,ownership,offline=offline)
    budget = {"bytes":0,"entries":0,"notices":0,"path_bytes":0,"notice_metadata_bytes":0}; sources = {}; cache_members = set()
    for d in plan:
        recipe = "recipe/"+d["recipe"]
        need(gr[recipe]["sha256"] == d["effective_recipe_sha256"], "effective stage recipe differs")
        source = d["source"]
        if source is None:
            continue
        ordinal = str(d["ordinal"]); archive = "source-cache/"+source["archive"]
        meta = "source-cache/rillframe-meta-"+source["archive"].removesuffix(".tar.xz")+".json"
        need(archive not in cache_members and gr[archive] == {k:source[k] for k in ("bytes","sha256")}
             and gr[meta]["sha256"] == source["acquisition_receipt_sha256"], "same run stage source differs")
        cache_members.update((archive,meta))
        receipt = staged_json(groot,gr,meta)
        need(type(receipt) is dict and set(receipt)=={"stage","download_command_sha256","git_repositories",
             "observed_git_commit_tree_metadata_only","complete_source_verified","cargo_vendor","pinned_submodule"}
             and receipt["complete_source_verified"] is False and receipt["observed_git_commit_tree_metadata_only"] is True
             and receipt["stage"] == PurePosixPath(d["recipe"]).stem
             and receipt["download_command_sha256"] == source["command_sha256"],
             "acquisition receipt boundary")
        sources[ordinal] = {"source_member":archive,"acquisition_receipt_member":meta,
                             "recipe_member":recipe,"source_observation":archive_notices(groot/rel(archive),gr[archive],budget)}
    need({name for name in gr if name.startswith("source-cache/")} == cache_members
         and len(sources) == graph["selected_graph_source_archives"], "source cache coverage")
    # Copy all actual output ownership candidates into the index, preserving
    # ambiguity. No archive candidate name is equated with source filename.
    result = {"schema":SCHEMA, **run, **handoff.NEGATIVE,
              "status":"OBSERVED_SOURCE_NOTICE_LOCATORS_NOT_CORRESPONDENCE",
              "runtime_stage_sha256":runtime_sha,
              "graph_stage_sha256":handoff.file_identity(groot/handoff.FINAL_RECEIPT)["sha256"],
              "runtime_binary_sha256":runtime["runtime_binary_sha256"],"ownership":ownership,
              "link_selections":selections,"observed_source_archives":sources,
              "direct_producer_notice_members":{n:v for n,v in rr.items() if n.startswith("out/licenses/")},
              "review_scope":["direct_build_source_objects_unmapped","cross_toolchain_sources_unmapped",
                              "base_and_overlay_source_unmapped",
                              *( ["custom_prefix_copy_scope_unresolved"] if ownership["unverified_prefix_copy_operations"] else [] ),
                              *( ["root_copy_scope_observed_only"] if "root_copy_scope_receipts_sha256" in ownership else [] ),
                              "nested_archives_and_notice_contents_require_review","selected_occurrence_unproved",
                              "actual_link_replay_not_run"],"scan_budget_used":budget,"bytes_uploaded":False}
    need(len(whole.canonical(result)) <= MAX_METADATA, "source notice review metadata cap")
    return result

def review_observed_handoff(root, run, graph, observer_sha, *, staged_bytes, verify_existing_index=False):
    """Fixed host-only local callback for the already observed offline graph.

    Never place raw review data in the upload path or the staged inventory.
    The caller owns the enclosing temporary directory; return metadata only.
    """
    import shutil
    from whole_stage_observer import collect_receipts, review_observation

    groot = root/"graph"; rroot = root/"runtime"; rows = graph["members"]
    need(graph["stage_observation_summary_sha256"] == observer_sha
         and rows["stage-observer/summary.json"]["sha256"] == observer_sha,
         "observed source index summary identity")
    context, plan, collection, resolution, summary = (
        staged_json(groot,rows,"stage-observer/"+name) for name in
        ("context.json","stage-plan.json","collection.json","resolution.json","summary.json"))
    need(summary["status"] == "ACTUAL_SAME_RUN_INSTALL_DELTA_OBSERVED_ONLY"
         and all(type(summary[k]) is type(v) and summary[k] == v for k,v in run.items())
         and summary["runtime_binary_sha256"] == graph["runtime_binary_sha256"]
         and summary["raw_bytes_uploaded"] is False
         and all(summary[k] is False for k in provenance.NEGATIVE)
         and summary["context_sha256"] == provenance.canonical_sha(context)
         and summary["collection_sha256"] == provenance.canonical_sha(collection)
         and summary["resolution_sha256"] == provenance.canonical_sha(resolution),
         "observed source index cross-stage identity")
    receipts, checked_collection = collect_receipts(groot/"stage-observer/receipts",plan,context)
    need(checked_collection == collection, "observed source index receipt collection differs")
    # Derive the previously observed resolution again from held stage bytes;
    # this uses canonical file identities, not untrusted names or prior runs.
    raws = [whole.read(handoff.ordinary(p)) for p in (
        rroot/"out/build/link-material-preservation.json",
        groot/"prefix-inventory/base-prefix.json",
        groot/"prefix-inventory/prefix-before.json",
        groot/"prefix-inventory/prefix-after.json")]
    checked_summary, checked_resolution = review_observation(plan,receipts,context,checked_collection,
        run["fresh_local_image_id"],graph["runtime_binary_sha256"],*raws)
    need(checked_summary == summary and checked_resolution == resolution,
         "observed source index resolution differs")
    need(type(verify_existing_index) is bool and type(staged_bytes) is int and 0 < staged_bytes <= handoff.MAX_TOTAL
         and (verify_existing_index or shutil.disk_usage(root.parent).free >= 2*MAX_METADATA),
         "source index scratch budget")
    # This exact helper re-verifies all staged runtime/graph/direct members
    # again before source scanning. No second staging or archive extraction.
    if "root_copy_scope_receipts" in checked_collection:
        index = review(root,run,plan,receipts,root_copy_scopes=checked_collection["root_copy_scope_receipts"],module_sha=context["module_index_sha256"])
    else:
        index = review(root,run,plan,receipts)
    need(index["ownership"] == resolution
         and index["runtime_stage_sha256"] == graph["runtime_stage_sha256"]
         and index["graph_stage_sha256"] == handoff.file_identity(groot/handoff.FINAL_RECEIPT)["sha256"]
         and index["runtime_binary_sha256"] == graph["runtime_binary_sha256"]
         and all(index[k] is False for k in handoff.NEGATIVE)
         and index["bytes_uploaded"] is False, "observed source index differs from actual receipt")
    raw = whole.canonical(index)
    need(0 < len(raw) <= MAX_METADATA and staged_bytes+len(raw) <= handoff.MAX_TOTAL,
         "source index aggregate scratch bound")
    path = root.parent/"source-notice-index.json"
    handoff.ordinary(path.parent,True)
    if not verify_existing_index:
        with path.open("xb") as stream:
            stream.write(raw)
    identity = handoff.file_identity(path,cap=MAX_METADATA)
    need(identity == {"bytes":len(raw),"sha256":whole.sha(raw)}, "source index retained bytes differ")

    # The only emitted data is bounded semantic counts, ordinals and hashes.
    # In particular no path/notice/member string, archive bytes, or full index.
    stages = {str(d["ordinal"]):{"ordinal":d["ordinal"],"has_acquired_source":d["source"] is not None,
        "observed_changed_materials":len(r["added_or_changed"]),"observed_removed_materials":len(r["removed"]),
        "linked_material_candidate_count":0,"notice_named_regular_count":0,
        "unresolved_notice_named_count":0,"nested_archive_count":0,"source_link_count":0,
        "duplicate_archive_path_count":0,"other_special_archive_count":0}
        for d,r in zip(plan,receipts)}
    for row in resolution["materials"]:
        for ordinal in row["candidate_stage_ordinals"]:
            stages[str(ordinal)]["linked_material_candidate_count"]+=1
    for ordinal,value in index["observed_source_archives"].items():
        observation=value["source_observation"]; stage=stages[ordinal]
        need(observation["notice_inventory_complete"] is False
             and observation["source_archive_extraction_verified"] is False,"source archive proof boundary")
        notices = observation["candidate_notices"]
        observed=sum(r["status"]=="observed_notice_named_regular_bytes" for r in notices)
        stage.update(notice_named_regular_count=observed,unresolved_notice_named_count=len(notices)-observed,
                     nested_archive_count=observation["nested_archive_records"],
                     source_link_count=observation["link_records"],duplicate_archive_path_count=observation["duplicate_path_records"],
                     other_special_archive_count=observation["other_special_records"])
    selections=index["link_selections"]
    need(all(s["exact_selected_occurrence_verified"] is False for s in selections),"link selection proof boundary")
    result={"schema":"windows-whole-source-notice-local-summary-v1",**run,**handoff.NEGATIVE,
            "status":"LOCAL_SOURCE_NOTICE_LOCATORS_INDEXED_NOT_CORRESPONDENCE",
            "runtime_binary_sha256":index["runtime_binary_sha256"],"source_notice_index_sha256":identity["sha256"],
            "source_notice_index_bytes":identity["bytes"],"graph_stage_sha256":index["graph_stage_sha256"],
            "runtime_stage_sha256":index["runtime_stage_sha256"],"stage_observation_summary_sha256":observer_sha,
            "resolution_sha256":summary["resolution_sha256"],
            "stage_count":len(stages),"source_archive_count":len(index["observed_source_archives"]),
            "material_status_counts":resolution["material_status_counts"],
            "link_selection_count":len(selections),"unresolved_link_path_count":sum(s["material_path"] is None for s in selections),
            "selected_occurrence_unproven_count":sum(s["kind"]=="selected_member" for s in selections),
            "source_notice_correspondence_unproven_material_count":len(resolution["materials"]),
            "direct_notice_locator_count":len(index["direct_producer_notice_members"]),
            "per_stage_counts":[stages[str(i)] for i in range(len(stages))],
            "scan_budget_used":index["scan_budget_used"],"raw_index_retained_only_in_owned_scratch":True,"bytes_uploaded":False}
    need(len(whole.canonical(result))<=128*1024,"source index summary metadata bound")
    # Verify the exact staged observer evidence still exists plus raw index
    # bytes and all three receipt identities before the scratch owner exits.
    rechecked,rechecked_collection=collect_receipts(groot/"stage-observer/receipts",plan,context)
    need(rechecked==receipts and rechecked_collection==collection
         and handoff.file_identity(path,cap=MAX_METADATA)==identity
         and handoff.file_identity(groot/handoff.FINAL_RECEIPT)["sha256"]==index["graph_stage_sha256"]
         and handoff.file_identity(rroot/handoff.RUNTIME_RECEIPT)["sha256"]==index["runtime_stage_sha256"]
         and handoff.file_identity(root/"direct"/handoff.DIRECT_INPUT_RECEIPT)["sha256"]==graph["direct_input_stage_sha256"],
         "source index staged identities changed")
    return result
