"""Exact whole-graph stage observation wiring.

Prepare a private BuildKit context for one existing pinned graph, instrument
only its recognized stage invocations, and collect stage receipt bytes from
that same final image. No build, workflow dispatch, transfer or release here.
"""
from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

import fresh_whole_prefix as whole
import whole_stage_provenance as provenance
from whole_candidate_handoff import file_identity, members, ordinary

SCHEMA = "windows-whole-stage-observer-context-v1"
CONTEXT = ".rillframe-stage-observer"
MODULE_MOUNT = "/rillframe-stage-observer"
DESCRIPTOR_MOUNT = "/rillframe-stage-descriptor.json"
ACQUISITION_MOUNT = "/rillframe-stage-acquisition.json"
RECEIPT_ROOT = "/rillframe-stage-receipts"
RECEIPT_BUNDLE = "rillframe-observer-receipt-bundle"
ROOT_COPY_SOURCE_MOUNT = "/rillframe-root-copy-source"
ROOT_COPY_RECEIPT_DIRS = ("rillframe-root-copy-combine", "rillframe-root-copy-final")
START_ROOT = "/rillframe-stage-before"
DESTPREFIX = "/opt/ffdest/opt/ffbuild"
MAX_CONTEXT_BYTES = 64*1024**2
MODULES = ("archive_evidence.py", "candidate_manifest.py", "direct_media_profile.py", "fresh_whole_prefix.py",
           "link_evidence.py", "link_material_preservation.py", "whole_candidate_handoff.py",
           "whole_stage_observer.py", "whole_stage_provenance.py")
PATCH_STAGES = {"scripts.d/50-aom.sh": "patches/aom", "scripts.d/50-libaribb24.sh": "patches/aribb24"}
STAGE_LINE = re.compile(r"RUN --mount=src=(scripts\.d/[A-Za-z0-9_.+/-]+\.sh),dst=/stage\.sh"
                        r"(?: --mount=src=(\.cache/downloads/[A-Za-z0-9_.+-]+_[0-9a-f]{64}\.tar\.xz),dst=/cache\.tar\.xz)?"
                        r"(?: --mount=src=(patches/(?:aom|aribb24)),dst=/patches)?"
                        r" run_stage /stage\.sh\Z")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def ordinal_name(desc):
    ordinal = desc["ordinal"]
    need(type(ordinal) is int and 0 <= ordinal < provenance.MAX_STAGES, "invalid observer ordinal")
    return f"{ordinal:03d}"


def alias_name(desc):
    alias = desc["stage_alias"]
    need(type(alias) is str and re.fullmatch(r"[A-Za-z0-9_.+-]+", alias) and alias not in (".", ".."), "invalid observer alias")
    return alias


def receipt_name(desc):
    return f"{alias_name(desc)}/{ordinal_name(desc)}.json"


def scope_name(index):
    need(type(index) is int and 0 <= index < len(ROOT_COPY_RECEIPT_DIRS), "root copy scope ordinal")
    return f"{ROOT_COPY_RECEIPT_DIRS[index]}/{index:03d}.json"


def expected_receipt_names(plan):
    names = {receipt_name(d) for d in plan}
    need(len(names) == len(plan), "duplicate stage receipt")
    if provenance.root_copy_scope_supported(plan):
        scopes = {scope_name(i) for i in range(len(ROOT_COPY_RECEIPT_DIRS))}
        need(not names.intersection(scopes), "root copy scope receipt collision")
        names.update(scopes)
    return names


def _entry_kind(path):
    try:
        mode = path.lstat()
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unknown"
    if stat.S_ISDIR(mode.st_mode) and not stat.S_ISLNK(mode.st_mode) and not getattr(mode,"st_file_attributes",0)&0x400:
        return "directory"
    return "non-directory"


def _overlay_markers(path, child):
    """Inspect only potential overlay markers on the relevant directories.

    The source bind is readonly from a fixed BuildKit stage snapshot. No
    ordinary directory is followed through a visible link or reparse point.
    Unknown/opaque/redirect/whiteout forms never prove disjointness.
    """
    try:
        ordinary(path, True)
        marker_kinds = [_entry_kind(path/name) for name in (".wh."+child,".wh..wh..opq")]
        if "unknown" in marker_kinds: return None
        if any(kind != "absent" for kind in marker_kinds): return True
        if not hasattr(os,"listxattr"):
            return None
        attrs = os.listxattr(path, follow_symlinks=False)
        return any(name.startswith(("trusted.overlay.","user.overlay.")) for name in attrs)
    except (OSError, ValueError):
        return None


def observe_root_copy_shape(source):
    """Read only /opt/mingw, its opt/ffbuild branch and relevant marker types."""
    shape = {"source_opt":"unknown", "source_mingw":"unknown", "overlay_opt":"unknown", "overlay_ffbuild":"unknown",
             "overlay_root_markers":None, "overlay_opt_markers":None}
    ordinary(source, True)
    source_opt = source/"opt"; shape["source_opt"] = _entry_kind(source_opt)
    if shape["source_opt"] != "directory": return shape
    overlay = source_opt/"mingw"; shape["source_mingw"] = _entry_kind(overlay)
    if shape["source_mingw"] != "directory": return shape
    shape["overlay_root_markers"] = _overlay_markers(overlay,"opt")
    opt = overlay/"opt"; shape["overlay_opt"] = _entry_kind(opt)
    if shape["overlay_opt"] != "directory": return shape
    shape["overlay_opt_markers"] = _overlay_markers(opt,"ffbuild")
    shape["overlay_ffbuild"] = _entry_kind(opt/"ffbuild")
    return shape


def verify_root_copy_mountinfo(raw):
    """Require the fixed whole-stage source mount readonly and unshadowed."""
    need(type(raw) is bytes and 0 < len(raw) <= 4*1024**2, "root copy source mount table bound")
    found = []
    for line in raw.decode("utf-8").splitlines():
        fields = line.split()
        need(len(fields)>=10 and "-" in fields,"invalid root copy source mount table")
        target = fields[4]
        if target == ROOT_COPY_SOURCE_MOUNT:
            opts = set(fields[5].split(",")); need("ro" in opts and "rw" not in opts,"root copy source mount is writable")
            found.append(target)
        else:
            need(not target.startswith(ROOT_COPY_SOURCE_MOUNT+"/"),"root copy source mount is shadowed")
    need(len(found)==1,"root copy source mount is missing or ambiguous")


def root_copy_scope_receipt(index, desc, module_sha, source, module_root):
    scope_name(index)
    need(provenance.root_copy_scope_supported([desc]), "unexpected root copy operations")
    verify_module_mount(module_root,module_sha,desc["recipe_revision"])
    source_stage,dest_stage,operation = provenance.ROOT_COPY_OPERATIONS[index]
    shape = observe_root_copy_shape(source)
    receipt = {"schema":provenance.ROOT_COPY_SCOPE_SCHEMA, "operation_index":index, "source_stage":source_stage,
               "destination_stage":dest_stage, "operation":operation, "source_root":"/", "copy_source":"/opt/mingw/.",
               "copy_destination":"/", "descriptor_sha256":provenance.canonical_sha(desc), "module_index_sha256":module_sha,
               **{k:desc[k] for k in ("recipe_revision","run_id","run_attempt","candidate_version","original_graph_sha256")},
               "shape":shape, "prefix_disjoint":provenance.root_scope_is_disjoint(shape)}
    return receipt


def instrument(original, pinned_generated, plan, module_index_sha):
    """Transform exact stage RUNs, consolidate receipts outside the final image.

    Do not accept caller text as an arbitrary Docker command. Every original
    stage invocation must be recognized exactly; unsupported graph shapes
    refuse before any run/build. Original graph network/mount policy checked
    by whole.graph; this transformation adds fixed default-RO binds and, for
    the exact reviewed whole graph only, normalizes final prefix ownership.
    """
    generated, _, recipes = whole.graph(original)
    need(pinned_generated == generated and pinned_generated.endswith("\n") and "\r" not in pinned_generated
         and whole.SHA.fullmatch(module_index_sha), "pinned graph/module identity")
    need(type(plan) is list and 0 < len(plan) <= provenance.MAX_STAGES and
         {d["recipe"] for d in plan} == set(recipes) and len(plan) == len(recipes), "observer stage coverage")
    need(not any(token.lower() in pinned_generated.lower() for token in (CONTEXT, MODULE_MOUNT, DESCRIPTOR_MOUNT, ACQUISITION_MOUNT,
                                                        RECEIPT_ROOT, START_ROOT, RECEIPT_BUNDLE, ROOT_COPY_SOURCE_MOUNT,
                                                        *ROOT_COPY_RECEIPT_DIRS, "RILLFRAME_STAGE_BEFORE")),
         "observer names collide with original graph")
    lines = pinned_generated.splitlines(); out = []; seen = 0; alias = None; final_from = 0
    scope_enabled = provenance.root_copy_scope_supported(plan)
    owned_prefix_copies = 0
    if scope_enabled:
        # Validate both positions in the original graph, not a caller-provided
        # source-stage selector. The separate observer stages read the same
        # immutable source snapshots used by these ordered COPY operations.
        base_match = re.fullmatch(r"FROM "+re.escape(whole.BASE)+r" AS ([A-Za-z0-9_.+-]+)",lines[0])
        need(base_match is not None,"unsupported root copy witness base")
        scope_base=base_match[1]; original_scopes=[]; current=None
        for line in lines:
            if line.startswith("FROM "):
                current = re.fullmatch(r"FROM [A-Za-z0-9_./:+@-]+(?: AS ([A-Za-z0-9_.+-]+))?",line)[1]
            if current in ("combine-layer",None) and line in [v[2] for v in provenance.ROOT_COPY_OPERATIONS]:
                original_scopes.append((current or "final",line))
        need(original_scopes == [(dest,op) for _,dest,op in provenance.ROOT_COPY_OPERATIONS],"unexpected root copy order or destination")
        need(whole.sha(original.encode("utf-8")) == provenance.ROOT_COPY_GRAPH_SHA256,
             "prefix ownership normalization requires exact reviewed graph")
    original_graph_sha = whole.sha(original.encode("utf-8"))
    for line in lines:
        if line.startswith("FROM "):
            match = re.fullmatch(r"FROM [A-Za-z0-9_./:+@-]+(?: AS ([A-Za-z0-9_.+-]+))?", line)
            need(match is not None and final_from == 0, "invalid final graph phase")
            alias = match[1]
            final_from += alias is None
            if alias is None:
                # Put the disjoint, alias-specific receipts in an intermediate
                # scratch stage, NOT 70+ additional layers in the actual image
                # exported by BuildKit. No compiler/prefix bytes come from this
                # stage; the original anonymous final FROM and its remaining
                # COPY/ENV directives are emitted unchanged below except
                # the exact final ffbuild ownership normalization.
                need(seen == len(plan), "observer bundle before all stages")
                if scope_enabled:
                    # Each witness executes from the original pinned base, not
                    # a root-overlaid destination that could replace its tools
                    # or receipt. Bind the whole source stage readonly, not its
                    # /opt/mingw child which could silently follow an alias.
                    for index,(source,_,_) in enumerate(provenance.ROOT_COPY_OPERATIONS):
                        out.append(f"FROM {scope_base} AS {ROOT_COPY_RECEIPT_DIRS[index]}")
                        out.append(f"RUN --mount=type=bind,from={source},source=/,target={ROOT_COPY_SOURCE_MOUNT}"
                                   f" --mount=src={CONTEXT}/modules,dst={MODULE_MOUNT}"
                                   f" --mount=src={CONTEXT}/stages/000.json,dst={DESCRIPTOR_MOUNT}"
                                   f" python3 -B -E -s {MODULE_MOUNT}/whole_stage_observer.py root-copy-scope {index} {provenance.canonical_sha(plan[0])} {module_index_sha}")
                out.append(f"FROM scratch AS {RECEIPT_BUNDLE}")
                for name in sorted({alias_name(d) for d in plan}):
                    out.append(f"COPY --link --from={name} {RECEIPT_ROOT}/{name}/ {RECEIPT_ROOT}/{name}/")
                if scope_enabled:
                    for scope in ROOT_COPY_RECEIPT_DIRS:
                        out.append(f"COPY --link --from={scope} {RECEIPT_ROOT}/{scope}/ {RECEIPT_ROOT}/{scope}/")
        if scope_enabled and alias is None and line == "COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX":
            # Acquisition uses the hosted UID/GID. A root stage can preserve
            # those tar owners (e.g. AMF mv), but the actual direct guest is
            # root with ALL capabilities dropped. A foreign-owned 0755 dir
            # cannot be relocated across parents there. Normalize numeric
            # ownership on this one final copy without touching paths, modes,
            # file bytes, the intermediate receipts or either root overlay.
            owned_prefix_copies += 1
            line = "COPY --link --chown=0:0 --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX"
        if "/stage.sh" not in line and "/cache.tar.xz" not in line:
            out.append(line)
            continue
        match = STAGE_LINE.fullmatch(line)
        need(match is not None and seen < len(plan) and alias is not None, "unsupported original stage invocation")
        recipe, cache, patch = match.groups(); desc = plan[seen]
        need(desc["ordinal"] == seen and desc["stage_alias"] == alias and desc["recipe"] == recipe
             and desc["original_graph_sha256"] == original_graph_sha, "unexpected stage order/identity")
        source = desc["source"]
        need((cache is None and source is None) or (source is not None and cache == ".cache/downloads/"+source["archive"]),
             "unexpected source mount association")
        patch_tree = desc["observed_patch_tree"]
        need(patch == PATCH_STAGES.get(recipe) and ((patch_tree is None and patch is None)
             or (patch_tree is not None and patch_tree["path"] == patch)), "unexpected stage patch mount")
        name = ordinal_name(desc); args = f"{provenance.canonical_sha(desc)} {module_index_sha}"
        binds = (f" --mount=src={CONTEXT}/modules,dst={MODULE_MOUNT}"
                 f" --mount=src={CONTEXT}/stages/{name}.json,dst={DESCRIPTOR_MOUNT}")
        if source is not None:
            binds += f" --mount=src={CONTEXT}/stages/{name}-acquisition.json,dst={ACQUISITION_MOUNT}"
        prefix = line.removesuffix(" run_stage /stage.sh")
        guest = f"python3 -B -E -s {MODULE_MOUNT}/whole_stage_observer.py"
        out.append(prefix+binds+f' RILLFRAME_STAGE_BEFORE="$({guest} before {args})" && run_stage /stage.sh'
                   +f' && {guest} after {args} "$RILLFRAME_STAGE_BEFORE"')
        seen += 1
    need(seen == len(plan) and final_from == 1, "incomplete observer graph")
    need(owned_prefix_copies == int(scope_enabled), "unexpected final prefix ownership copy count")
    # A regular COPY materializes the merged receipt tree in one final layer;
    # the scratch stage's individual linked layers are not final-image layers.
    # Exact receipt membership and bytes are still checked from the loaded
    # actual image by collect_image before runtime compilation/acceptance.
    out.append(f"COPY --from={RECEIPT_BUNDLE} {RECEIPT_ROOT}/ {RECEIPT_ROOT}/")
    result = "\n".join(out)+"\n"
    need(len(result.encode("utf-8")) <= 4*1024**2, "instrumented graph bound")
    return result


def tracked_modules(producer, revision):
    """Read precisely the fixed producer module allowlist from verified HEAD."""
    ordinary(producer, True)
    need(whole.HEX.fullmatch(revision) and whole.cmd(["git", "-C", str(producer), "rev-parse", "HEAD"], capture=True).decode().strip() == revision,
         "observer producer checkout identity")
    data = {}; rows = {}
    for name in MODULES:
        path = producer/"windows"/name
        raw = whole.read(ordinary(path), cap=2*1024**2)
        actual = file_identity(path, cap=2*1024**2)
        tracked = whole.cmd(["git", "-C", str(producer), "show", revision+":windows/"+name], capture=True)
        need(raw == tracked and actual == {"bytes": len(raw), "sha256": whole.sha(raw)}, "observer module differs from producer commit")
        data[name] = raw; rows[name] = actual
    return data, rows


def tracked_patch_tree(upstream, path):
    """Bind the two actual extra stage patch mounts to the pinned Git tree."""
    need(path in PATCH_STAGES.values(), "unknown stage patch tree")
    root = upstream.joinpath(*PurePosixPath(path).parts); ordinary(root, True)
    listing = whole.cmd(["git", "-C", str(upstream), "ls-tree", "-r", "-z", whole.COMMIT+":"+path], capture=True)
    need(listing.endswith(b"\0") and len(listing) <= 64*1024, "invalid patch listing")
    rows = {}; total = 0
    for line in listing[:-1].split(b"\0"):
        m = re.fullmatch(rb"(100644|100755) blob ([0-9a-f]{40})\t([A-Za-z0-9_.+/-]+)", line)
        need(m is not None, "unsupported patch member")
        mode, oid, rel = (v.decode("ascii") for v in m.groups()); p = provenance.canonical_rel(rel)
        need(rel not in rows and len(rows) < 64, "patch member bound")
        member = root.joinpath(*p.parts); raw = whole.read(ordinary(member), cap=2*1024**2)
        row = file_identity(member, cap=2*1024**2)
        need(whole.git_blob(raw) == oid and row == {"bytes": len(raw), "sha256": whole.sha(raw)}, "stage patch differs from Git")
        if os.name == "posix":
            need(bool(member.stat().st_mode & stat.S_IXUSR) == (mode == "100755"), "stage patch executable mode differs")
        total += row["bytes"]; need(total <= 8*1024**2, "patch aggregate bound")
        rows[rel] = {**row, "git_blob": oid, "git_mode": mode}
    need(rows and members(root) == set(rows), "stage patch tree membership")
    return {"path": path, "git_tree_listing_sha256": whole.sha(listing), "members": rows}


def verify_patch_mount(desc, root):
    expected = desc["observed_patch_tree"]
    if expected is None:
        need(root is None, "unexpected patch mount")
        return
    need(root is not None and expected["path"] == PATCH_STAGES.get(desc["recipe"]) and
         whole.SHA.fullmatch(expected["git_tree_listing_sha256"]), "patch mount identity")
    rows = expected["members"]
    need(type(rows) is dict and 0 < len(rows) <= 64 and members(root) == set(rows), "patch mount membership")
    total = 0
    for rel, row in rows.items():
        need(set(row) == {"bytes", "sha256", "git_blob", "git_mode"} and whole.HEX.fullmatch(row["git_blob"])
             and row["git_mode"] in ("100644", "100755"), "patch mount member identity")
        member = root.joinpath(*provenance.canonical_rel(rel).parts)
        actual = file_identity(member, cap=2*1024**2)
        need(actual == {k:row[k] for k in ("bytes", "sha256")}, "mounted stage patch changed")
        if os.name == "posix":
            need(bool(member.stat().st_mode & stat.S_IXUSR) == (row["git_mode"] == "100755"), "mounted patch executable mode differs")
        total += actual["bytes"]; need(total <= 8*1024**2, "mounted patch aggregate bound")


def write_exact(root, name, raw):
    rel = provenance.canonical_rel(name)
    need(type(raw) is bytes and 0 < len(raw) <= whole.MAX_META, "observer context member bound")
    path = root.joinpath(*rel.parts); path.parent.mkdir(parents=True, exist_ok=True); ordinary(path.parent, True)
    with path.open("xb") as f:
        f.write(raw)
    row = file_identity(path, cap=whole.MAX_META)
    need(row == {"bytes": len(raw), "sha256": whole.sha(raw)}, "observer context copied bytes differ")
    return row


def prepare_context(upstream, producer, original, pinned_generated, recipes, sources, run):
    """Create bounded observer context inside the exact owned upstream tree.

    The caller supplied same-run source/cache receipts verified by whole
    acquisition. Only their small canonical JSONs are copied; original source
    archive mounts stay unchanged. Returns instrumented Dockerfile text, plan
    and receipt; caller owns actual graph write/build after review.
    """
    ordinary(upstream, True)
    need(whole.cmd(["git", "-C", str(upstream), "rev-parse", "HEAD"], capture=True).decode().strip() == whole.COMMIT,
         "observer upstream checkout identity")
    plan = provenance.stage_plan(original, recipes, sources, run)
    for desc in plan:
        patch = PATCH_STAGES.get(desc["recipe"])
        desc["observed_patch_tree"] = tracked_patch_tree(upstream, patch) if patch else None
    data, module_rows = tracked_modules(producer, run["recipe_revision"])
    module_index = whole.canonical({"schema": SCHEMA, "producer_revision": run["recipe_revision"], "modules": module_rows})
    module_sha = whole.sha(module_index); instrumented = instrument(original, pinned_generated, plan, module_sha)
    root = upstream/CONTEXT; root.mkdir(); ordinary(root, True)
    rows = {}; total = 0
    def add(name, raw):
        nonlocal total
        need(name not in rows and 0 < len(raw) <= whole.MAX_META and total + len(raw) <= MAX_CONTEXT_BYTES,
             "observer context aggregate cap")
        rows[name] = write_exact(root, name, raw)
        total += rows[name]["bytes"]
    for name, raw in data.items():
        add("modules/"+name, raw)
    add("modules/index.json", module_index)
    for desc in plan:
        name = f"stages/{ordinal_name(desc)}"
        add(name+".json", whole.canonical(desc))
        source = desc["source"]
        if source is not None:
            archive = source["archive"]
            need(whole.CACHE.fullmatch(".cache/downloads/"+archive) is not None, "invalid source receipt path")
            path = upstream/".cache/downloads"/("rillframe-meta-"+archive.removesuffix(".tar.xz")+".json")
            raw = whole.read(ordinary(path))
            need(whole.sha(raw) == source["acquisition_receipt_sha256"], "actual acquisition receipt changed")
            add(name+"-acquisition.json", raw)
    fact = {"schema": SCHEMA, **run, "upstream_recipe_commit": whole.COMMIT,
            "original_graph_sha256": whole.sha(original.encode("utf-8")),
            "pinned_generated_graph_sha256": whole.sha(pinned_generated.encode("utf-8")),
            "instrumented_graph_sha256": whole.sha(instrumented.encode("utf-8")),
            "stage_plan_sha256": provenance.canonical_sha(plan), "module_index_sha256": module_sha,
            "members": rows, "stage_count": len(plan), **provenance.NEGATIVE}
    verify_context(upstream, fact)
    return instrumented, plan, fact


def verify_context(upstream, receipt):
    root = upstream/CONTEXT; ordinary(root, True)
    need(receipt["schema"] == SCHEMA and all(receipt[k] is False for k in provenance.NEGATIVE), "observer context receipt")
    rows = receipt["members"]
    need(type(rows) is dict and 0 < len(rows) <= 2*provenance.MAX_STAGES+len(MODULES)+1
         and members(root) == set(rows), "observer context membership differs")
    total = 0
    for key, expected in rows.items():
        rel = provenance.canonical_rel(key); path = root.joinpath(*rel.parts)
        need(file_identity(path, cap=whole.MAX_META) == expected, "observer context member changed")
        total += expected["bytes"]; need(total <= MAX_CONTEXT_BYTES, "observer context aggregate cap")


def verify_module_mount(module_root, module_sha, revision):
    raw = whole.read(ordinary(module_root/"index.json"))
    need(whole.sha(raw) == module_sha, "observer module index changed")
    data = provenance.load(module_root/"index.json")
    need(provenance.canonical_sha(data) == module_sha and set(data) == {"schema", "producer_revision", "modules"} and data["schema"] == SCHEMA
         and data["producer_revision"] == revision and set(data["modules"]) == set(MODULES)
         and members(module_root) == set(MODULES)|{"index.json"}, "observer module membership")
    for name in MODULES:
        need(file_identity(module_root/name, cap=2*1024**2) == data["modules"][name], "observer module changed")


def guest_phase(phase, desc, descriptor_sha, module_sha, prefix, recipe, cache, acquisition,
                module_root, before_root, receipt_root, env, before_sha=None, patch_root=None):
    """One observed stage boundary. CLI fixes guest paths and requires POSIX."""
    need(provenance.canonical_sha(desc) == descriptor_sha and whole.SHA.fullmatch(module_sha)
         and desc.get("schema") == provenance.SCHEMA and desc["upstream_recipe_commit"] == whole.COMMIT,
         "observer descriptor identity")
    need(env.get("TARGET") == "win64" and env.get("VARIANT") == "lgpl" and env.get("FFBUILD_TOOLCHAIN") == "x86_64-w64-mingw32"
         and env.get("FFBUILD_PREFIX") == "/opt/ffbuild" and env.get("FFBUILD_DESTDIR") == "/opt/ffdest"
         and env.get("FFBUILD_DESTPREFIX") == DESTPREFIX and env.get("SELF") == desc["recipe"]
         and env.get("STAGENAME") == PurePosixPath(desc["recipe"]).stem, "unexpected observer stage environment")
    verify_module_mount(module_root, module_sha, desc["recipe_revision"])
    verify_patch_mount(desc, patch_root)
    # Alias-specific outputs live outside DESTPREFIX. Only our exact receipt
    # path is removed/created; shell retains before SHA across run_stage.
    rel = PurePosixPath(receipt_name(desc)); start = before_root.joinpath(*rel.parts); result = receipt_root.joinpath(*rel.parts)
    if phase == "before":
        need(before_sha is None, "unexpected before receipt digest")
        start.parent.mkdir(parents=True, exist_ok=True); ordinary(start.parent, True)
        before = provenance.before_stage(desc, prefix, recipe, cache, acquisition)
        whole.write(start, before)
        return file_identity(start, cap=whole.MAX_META)["sha256"]
    need(phase == "after" and type(before_sha) is str and whole.SHA.fullmatch(before_sha), "observer stage phase")
    need(file_identity(start, cap=whole.MAX_META)["sha256"] == before_sha, "before receipt changed during stage")
    before = provenance.load(start)
    need(provenance.canonical_sha(before) == before_sha, "before receipt changed during read")
    after = provenance.after_stage(desc, prefix, recipe, before, cache, acquisition)
    result.parent.mkdir(parents=True, exist_ok=True); ordinary(result.parent, True)
    whole.write(result, after)
    start.unlink()
    return None


def collect_receipts(root, plan, context_receipt):
    """Validate exact final-image receipt directory copied to owned scratch."""
    ordinary(root, True)
    need(context_receipt["schema"] == SCHEMA and all(context_receipt[k] is False for k in provenance.NEGATIVE)
         and type(plan) is list and plan and provenance.canonical_sha(plan) == context_receipt["stage_plan_sha256"]
         and len(plan) == context_receipt["stage_count"] and all(context_receipt[k] == plan[0][k]
             for k in ("recipe_revision", "run_id", "run_attempt", "candidate_version")), "final observer plan differs")
    expected = expected_receipt_names(plan)
    need(members(root) == expected, "final observer receipt membership differs")
    receipts = []; rows = {}; total = 0
    for desc in plan:
        name = receipt_name(desc); path = root.joinpath(*PurePosixPath(name).parts)
        row = file_identity(path, cap=whole.MAX_META); total += row["bytes"]
        need(total <= provenance.MAX_RECEIPT_METADATA, "final observer receipts cap")
        value = provenance.load(path)
        need(provenance.canonical_sha(value) == row["sha256"], "final observer receipt changed")
        receipts.append(value); rows[name] = row
    provenance.validate_receipts(plan, receipts)
    scopes = None
    if provenance.root_copy_scope_supported(plan):
        scopes = []
        for index in range(len(ROOT_COPY_RECEIPT_DIRS)):
            name = scope_name(index); path = root.joinpath(*PurePosixPath(name).parts)
            row = file_identity(path, cap=whole.MAX_META); total += row["bytes"]
            need(total <= provenance.MAX_RECEIPT_METADATA, "final observer receipts cap")
            value = provenance.load(path)
            need(provenance.canonical_sha(value) == row["sha256"], "root copy scope receipt changed")
            scopes.append(value); rows[name] = row
        provenance.validate_root_copy_scopes(plan, scopes, context_receipt["module_index_sha256"])
    return receipts, {"schema": SCHEMA, "stage_plan_sha256": provenance.canonical_sha(plan),
                      **({"root_copy_scope_receipts":scopes} if scopes is not None else {}),
                      "context_sha256": provenance.canonical_sha(context_receipt), "stage_receipt_members": rows,
                      "stage_receipt_member_bytes": total, **provenance.NEGATIVE}


def final_inventory(root):
    """Bound the exact final image receipt tree before host copy-out."""
    rows={};total=0
    for name in sorted(members(root)):
        need(re.fullmatch(r"[A-Za-z0-9_.+-]+/[0-9]{3}\.json",name),"unexpected final receipt path")
        row=file_identity(root.joinpath(*PurePosixPath(name).parts),cap=whole.MAX_META)
        total+=row["bytes"];need(total<=provenance.MAX_RECEIPT_METADATA and len(rows)<provenance.MAX_STAGES+len(ROOT_COPY_RECEIPT_DIRS),"final receipt inventory cap")
        rows[name]=row
    need(rows,"empty final receipt inventory")
    return {"members":rows,"member_bytes":total}


def collect_image(upstream, image, plan, context_receipt, dest):
    """Run only the bounded inventory reader in the exact fresh image, then copy receipts."""
    need(whole.IMAGE.fullmatch(image),"observer image identity")
    verify_context(upstream,context_receipt)
    module_root=upstream/CONTEXT/"modules"
    ordinary(dest.parent,True);need(not dest.exists(),"observer receipt output already exists")
    args=["docker","create","--pull","never","--platform","linux/amd64","--network","none","--read-only",
          "--cap-drop","ALL","--security-opt","no-new-privileges","--log-driver","none","--ipc","private","--pids-limit","64",
          "--user","0:0","--workdir","/","--entrypoint","/usr/bin/python3",
          "--mount",f"type=bind,src={module_root},dst={MODULE_MOUNT},readonly",image,
          "-B","-E","-s",MODULE_MOUNT+"/whole_stage_observer.py","inventory-final",context_receipt["module_index_sha256"],context_receipt["recipe_revision"]]
    cid=whole.cmd(args,capture=True).decode().strip();need(re.fullmatch(r"[0-9a-f]{64}",cid),"owned observer inventory container")
    try:
        values=json.loads(whole.cmd(["docker","inspect",cid],capture=True));need(len(values)==1,"observer container cardinality")
        info=values[0];hc=info["HostConfig"];mounts=info["Mounts"];cfg=info["Config"]
        need(info["Id"]==cid and info["Image"]==image and hc["NetworkMode"]=="none" and hc["ReadonlyRootfs"] is True
             and hc["CapDrop"]==["ALL"] and hc["Privileged"] is False and len(mounts)==1
             and hc.get("CapAdd") in (None,[]) and hc["SecurityOpt"] in (["no-new-privileges"],["no-new-privileges:true"])
             and hc["LogConfig"]["Type"]=="none" and hc.get("Devices") in (None,[]) and hc.get("DeviceRequests") in (None,[])
             and hc.get("PortBindings") in (None,{}) and hc["PublishAllPorts"] is False and hc["IpcMode"]=="private"
             and hc.get("PidMode") in ("","private") and hc["PidsLimit"]==64
             and cfg["Entrypoint"]==["/usr/bin/python3"] and cfg["Cmd"]==args[-7:] and cfg["User"]=="0:0" and cfg["WorkingDir"]=="/"
             and info["State"]["Status"]=="created" and not info["State"]["Running"]
             and mounts[0]["Type"]=="bind" and mounts[0]["Propagation"]=="rprivate" and mounts[0]["Source"]==str(module_root) and mounts[0]["Destination"]==MODULE_MOUNT and mounts[0]["RW"] is False,
             "observer inventory isolation")
        raw=whole.cmd(["docker","start","-a",cid],capture=True,timeout=180)
        value=json.loads(raw,object_pairs_hook=whole.unique_json_object);need(whole.canonical(value)==raw,"observer inventory canonical receipt")
        state=json.loads(whole.cmd(["docker","inspect",cid],capture=True))[0]["State"]
        need(not state["Running"] and state["ExitCode"]==0,"observer inventory exit")
        rows=value["members"]
        need(set(value)=={"members","member_bytes"} and type(rows) is dict and set(rows)==expected_receipt_names(plan),"observer inventory exact membership")
        total=0
        for name,row in rows.items():
            need(type(row) is dict and set(row)=={"bytes","sha256"} and type(row["bytes"]) is int
                 and 0<row["bytes"]<=whole.MAX_META and whole.SHA.fullmatch(row["sha256"]),"observer inventory member identity")
            total+=row["bytes"];need(total<=provenance.MAX_RECEIPT_METADATA,"observer copyout cap")
        need(value["member_bytes"]==total,"observer inventory total")
        whole.cmd(["docker","cp",cid+":"+RECEIPT_ROOT,str(dest)],timeout=180)
        need(final_inventory(dest)==value,"copied observer receipt bytes changed")
        receipts,summary=collect_receipts(dest,plan,context_receipt)
        need(summary["stage_receipt_members"]==rows,"observed receipt collection changed")
    finally:whole.cmd(["docker","rm","-f",cid])
    verify_context(upstream,context_receipt)
    return receipts,summary


def review_observation(plan,receipts,context,collection,image,binary_sha,material_raw,base_raw,before_raw,after_raw):
    """Resolve actual same-run linkage while raw local observations still exist."""
    need(whole.IMAGE.fullmatch(image) and whole.SHA.fullmatch(binary_sha),"observed runtime identity")
    need(collection["context_sha256"]==provenance.canonical_sha(context)
         and collection["stage_plan_sha256"]==provenance.canonical_sha(plan),"observed context binding")
    values=[json.loads(raw,object_pairs_hook=whole.unique_json_object) for raw in (material_raw,base_raw,before_raw,after_raw)]
    need(values[0]["runtime_binary_sha256"]==binary_sha,"observed material DLL identity")
    resolved=provenance.resolve(plan,receipts,*values[1:],values[0],root_copy_scopes=collection.get("root_copy_scope_receipts"),
                                module_sha=context["module_index_sha256"])
    need(resolved["material_receipt_sha256"]==whole.sha(material_raw) and resolved["base_prefix_sha256"]==whole.sha(base_raw)
         and resolved["before_runtime_prefix_sha256"]==whole.sha(before_raw) and resolved["after_runtime_prefix_sha256"]==whole.sha(after_raw),
         "observed frozen producer receipts differ")
    summary={"schema":"windows-whole-stage-observation-summary-v1","status":"ACTUAL_SAME_RUN_INSTALL_DELTA_OBSERVED_ONLY",
             **{k:context[k] for k in ("recipe_revision","run_id","run_attempt","candidate_version","pinned_generated_graph_sha256","instrumented_graph_sha256","stage_plan_sha256","module_index_sha256")},
             "fresh_local_image_id":image,"runtime_binary_sha256":binary_sha,"context_sha256":collection["context_sha256"],
             "collection_sha256":provenance.canonical_sha(collection),"resolution_sha256":provenance.canonical_sha(resolved),
             "ordered_stage_receipt_sha256":resolved["ordered_stage_receipt_sha256"],"stage_count":resolved["stage_count"],
             "stage_receipt_member_bytes":collection["stage_receipt_member_bytes"],"material_status_counts":resolved["material_status_counts"],
             "unverified_prefix_copy_operation_count":len(resolved["unverified_prefix_copy_operations"]),
             **({"root_copy_scope_receipts_sha256":resolved["root_copy_scope_receipts_sha256"],
                 "observed_disjoint_root_copy_count":resolved["observed_disjoint_root_copy_count"]} if "root_copy_scope_receipts_sha256" in resolved else {}),
             "link_material_receipt_sha256":whole.sha(material_raw),"base_prefix_sha256":whole.sha(base_raw),
             "before_runtime_prefix_sha256":whole.sha(before_raw),"after_runtime_prefix_sha256":whole.sha(after_raw),
             "raw_bytes_uploaded":False,**provenance.NEGATIVE}
    return summary,resolved


def main(argv):
    # Explicit fixed POSIX stage-side entry points only. No build command,
    # host upload or workflow activation. Args are only literal SHA values.
    if os.name=="posix" and len(argv)==3 and argv[0]=="inventory-final":
        need(whole.SHA.fullmatch(argv[1]) and whole.HEX.fullmatch(argv[2]),"final observer inventory arguments")
        verify_module_mount(Path(MODULE_MOUNT),argv[1],argv[2])
        sys.stdout.buffer.write(whole.canonical(final_inventory(Path(RECEIPT_ROOT))))
        return
    if os.name=="posix" and len(argv)==4 and argv[0]=="root-copy-scope":
        _, index, desc_sha, module_sha = argv
        need(index in ("0","1") and whole.SHA.fullmatch(desc_sha) and whole.SHA.fullmatch(module_sha), "root copy scope arguments")
        desc = provenance.load(Path(DESCRIPTOR_MOUNT))
        need(provenance.canonical_sha(desc)==desc_sha, "root copy scope descriptor changed")
        with Path("/proc/self/mountinfo").open("rb") as stream:
            verify_root_copy_mountinfo(stream.read(4*1024**2+1))
        receipt = root_copy_scope_receipt(int(index),desc,module_sha,Path(ROOT_COPY_SOURCE_MOUNT),Path(MODULE_MOUNT))
        path = Path(RECEIPT_ROOT).joinpath(*PurePosixPath(scope_name(int(index))).parts)
        path.parent.mkdir(parents=True,exist_ok=True); ordinary(path.parent,True); whole.write(path,receipt)
        return
    need(os.name == "posix" and len(argv) in (3,4) and argv[0] in ("before", "after")
         and (argv[0] == "before") == (len(argv) == 3), "unsupported stage observer operation")
    phase, desc_sha, module_sha = argv[:3]
    need(whole.SHA.fullmatch(desc_sha) and whole.SHA.fullmatch(module_sha), "observer SHA arguments")
    desc = provenance.load(Path(DESCRIPTOR_MOUNT)); before_sha = argv[3] if len(argv) == 4 else None
    cache = Path("/cache.tar.xz") if desc["source"] is not None else None
    acquisition = Path(ACQUISITION_MOUNT) if cache is not None else None
    patch = Path("/patches") if desc["observed_patch_tree"] is not None else None
    result = guest_phase(phase, desc, desc_sha, module_sha, Path(DESTPREFIX), Path("/stage.sh"), cache, acquisition,
                         Path(MODULE_MOUNT), Path(START_ROOT), Path(RECEIPT_ROOT), os.environ, before_sha, patch)
    if result is not None:
        print(result, flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
