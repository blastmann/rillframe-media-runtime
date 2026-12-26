"""Bounded producer archive-member candidates; never infer selected occurrence."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

MAX_ARCHIVE = 2 * 1024**3
MAX_TOTAL_ARCHIVES = 8 * 1024**3
MAX_MEMBER = 128 * 1024**2
MAX_HEADERS = 250_000
MAX_LONG_TABLE = 16 * 1024**2
MAX_LONG_ENTRIES = 250_000
MAX_CANDIDATES = 65_536
SCHEMA = "rillframe-windows-archive-candidate-intake-v1"
IMAGE = "ghcr.io/ffmpeg-builds/ffmpeg-builds/win64-lgpl@sha256:dab52ef55a953011d2b476462d16ca5948f982fad4f9c4cca2662b441ee6bedf"
LD_VERSION = "GNU ld (crosstool-NG 1.29.0.36_fbb6372) 2.47.20260726"
SYNTHETIC_SOURCE = {
    "commit": "6ce87bbc521cf46eaee9a1f7ef61cee2cdfb3e32",
    "path": "ld/pe-dll.c",
    "sha256": "5b2d9a049c76e58796c6568a6035750f990089afe0e5733b62a5be3fbe8e05f0",
    "function": "build_filler_bfd",
    "source_url": "https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_47/ld/pe-dll.c",
}
REQUIREMENTS = [
    "selected_occurrence_disambiguation_or_conservative_all_candidate_materials",
    "exact_component_source_revision_and_modification_mapping_for_each_actual_input",
    "component_notice_and_license_documents_and_review",
    "compiler_runtime_and_platform_import_objects_classification",
    "full_build_environment_and_objects_or_other_relink_materials",
    "independent_rebuild_or_relink_verification",
    "dynamic_loader_inventory_and_native_compatibility_verification",
]


def hash_bytes(stream, n):
    h = hashlib.sha256()
    while n:
        block = stream.read(min(n, 1024 * 1024))
        if not block:
            raise ValueError("Truncated archive payload")
        h.update(block)
        n -= len(block)
    return h.hexdigest()


def exact_digest(path):
    size = path.stat().st_size
    if not 0 < size <= MAX_ARCHIVE:
        raise ValueError("Archive size outside producer bound")
    with path.open("rb") as stream:
        result = hash_bytes(stream, size)
        if stream.read(1):
            raise ValueError("Archive grew during digest")
    return result


def archive_candidates(path, wanted, archive_sha, size):
    """Regular GNU/BSD ar only; no extraction, thin archives, or guessed names.

    Ordinal is zero-based among regular member headers, excluding archive
    metadata; offsets are absolute byte positions in the verified archive.
    """
    path = Path(path)
    if path.is_symlink() or path.stat().st_size != size or exact_digest(path) != archive_sha:
        raise ValueError("Archive identity differs from observed linker input")
    result = {name: [] for name in wanted}
    number = ordinal = total = 0
    table = None
    long_names = {}
    with path.open("rb") as f:
        if f.read(8) != b"!<arch>\n":
            raise ValueError("Unsupported archive magic (thin/unknown archives blocked)")
        pos = 8
        while pos < size:
            number += 1
            if number > MAX_HEADERS or size - pos < 60:
                raise ValueError("Archive header count or truncation")
            f.seek(pos)
            h = f.read(60)
            if len(h) != 60 or h[58:] != b"`\n":
                raise ValueError("Invalid archive member header")
            raw = h[:16].rstrip(b" ")
            digits = h[48:58].strip()
            if not re.fullmatch(rb"[0-9]+", digits):
                raise ValueError("Invalid archive member size")
            length = int(digits)
            data = pos + 60
            end = data + length
            next_pos = end + (length & 1)
            if next_pos > size or next_pos <= pos:
                raise ValueError("Archive payload exceeds verified size")
            if length & 1:
                f.seek(end)
                if f.read(1) != b"\n":
                    raise ValueError("Invalid archive padding")
            if raw == b"//":
                if table is not None or not 0 < length <= MAX_LONG_TABLE:
                    raise ValueError("Duplicate or over-bound archive name table")
                f.seek(data); table = f.read(length)
                offset = 0
                while offset < len(table):
                    stop = table.find(b"/\n", offset)
                    if stop < 0:
                        if table[offset:] in (b"\n", b""):
                            break
                        raise ValueError("Malformed GNU long-name table")
                    name = table[offset:stop]
                    if not name:
                        raise ValueError("Empty GNU archive long name")
                    if len(long_names) >= MAX_LONG_ENTRIES:
                        raise ValueError("Archive long-name table entry count exceeds bound")
                    long_names[offset] = name.decode("utf-8", "strict")
                    offset = stop + 2
            elif raw in (b"/", b"/SYM64/"):
                pass
            else:
                payload_offset, payload_size = data, length
                if raw.startswith(b"#1/"):
                    n = raw[3:]
                    if not re.fullmatch(rb"[0-9]+", n) or not 0 < int(n) <= min(length, 8192):
                        raise ValueError("Invalid BSD extended archive name")
                    n = int(n); f.seek(data)
                    name = f.read(n).rstrip(b"\x00").decode("utf-8", "strict")
                    payload_offset += n; payload_size -= n
                elif raw.startswith(b"/"):
                    if not re.fullmatch(rb"/[0-9]+", raw) or int(raw[1:]) not in long_names:
                        raise ValueError("Unsupported or invalid GNU long-name offset")
                    name = long_names[int(raw[1:])]
                else:
                    name = raw[:-1].decode("utf-8", "strict") if raw.endswith(b"/") else raw.decode("utf-8", "strict")
                if name not in ("__.SYMDEF", "__.SYMDEF SORTED", "__.SYMDEF_64", "__.SYMDEF_64 SORTED"):
                    if not name or any(ord(c) < 32 for c in name):
                        raise ValueError("Invalid archive member name")
                    if name in wanted:
                        total += 1
                        if total > MAX_CANDIDATES or payload_size > MAX_MEMBER:
                            raise ValueError("Archive member evidence exceeds bound")
                        f.seek(payload_offset)
                        result[name].append({"ordinal": ordinal, "header_offset": pos,
                            "payload_offset": payload_offset, "bytes": payload_size,
                            "sha256": hash_bytes(f, payload_size)})
                    ordinal += 1
            pos = next_pos
        if pos != size:
            raise ValueError("Archive trailing bytes")
    if path.stat().st_size != size or exact_digest(path) != archive_sha:
        raise ValueError("Archive changed during candidate inspection")
    return result


def observed_synthetic(mapped, linker):
    # Do not reclassify generic missing paths. The raw v1 unresolved row is
    # retained, and the supplemental interpretation is separately explicit.
    observed = []
    for row in mapped["gnu_map_load_records"]:
        if row.get("status") != "unresolved_outside_or_missing":
            continue
        status = "unresolved"
        record = {"path": row["path"], "status": status}
        if row["path"] == "dll stuff" and linker.get("verified_pinned_ld") is True:
            record.update(status="synthetic_linker_generated", source=SYNTHETIC_SOURCE)
        observed.append(record)
    return observed


def candidate_count_bound(rows):
    # Count emitted logical rows, including all aliases of one physical archive.
    total = 0
    for row in rows:
        count = row.get("member_name_occurrences", 0)
        if type(count) is not int or count < 0:
            raise ValueError("Invalid archive member occurrence count")
        total += count
        if total > MAX_CANDIDATES:
            raise ValueError("Emitted archive candidate count exceeds bound")
    return total


def make_supplement(mapped, linker, reader=archive_candidates):
    candidate_count_bound(mapped["gnu_map_selected_archive_members"])
    groups = {}
    for row in mapped["gnu_map_selected_archive_members"]:
        if "resolved_path" in row:
            key = (row["resolved_path"], row["sha256"], row["bytes"])
            groups.setdefault(key, set()).add(row["member"])
    if sum(k[2] for k in groups) > MAX_TOTAL_ARCHIVES:
        raise ValueError("Archive evidence aggregate exceeds bound")
    # Each resolved archive is inspected once; exact counts cross-check ar t.
    inspected = {}
    total_candidates = 0
    for k,wanted in groups.items():
        captured = reader(k[0], wanted, k[1], k[2])
        total_candidates += sum(len(rows) for rows in captured.values())
        if total_candidates > MAX_CANDIDATES:
            raise ValueError("Aggregate archive-member candidate count exceeds bound")
        inspected[k] = captured
    entries = []
    for row in mapped["gnu_map_selected_archive_members"]:
        candidates = []
        if "resolved_path" in row:
            key = (row["resolved_path"], row["sha256"], row["bytes"])
            candidates = inspected[key][row["member"]]
            if len(candidates) != row["member_name_occurrences"]:
                raise ValueError("Archive candidate count differs from independent ar listing")
        entries.append({"path": row["path"], "member": row["member"],
            "archive_sha256": row.get("sha256"), "archive_bytes": row.get("bytes"),
            "status": ("unique_name_candidate" if len(candidates)==1 else
                       "ambiguous_all_candidates_retained" if candidates else "unresolved"),
            "chosen_occurrence_proven": False, "candidates": candidates,
            "source_notice_mapping_status": "not_reviewed"})
    return {"schema": SCHEMA, "archive_member_candidates": entries,
        "unresolved_or_synthetic_loads": observed_synthetic(mapped, linker),
        "linker_identity": linker, "source_relink_requirements": REQUIREMENTS,
        "actual_link_closure_verified": False, "release_authorized": False}


def sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def verify_supplement(supplement, mapped):
    keys = {"schema", "archive_member_candidates", "unresolved_or_synthetic_loads",
            "linker_identity", "source_relink_requirements", "actual_link_closure_verified", "release_authorized"}
    if not isinstance(supplement, dict) or set(supplement) != keys or supplement["schema"] != SCHEMA or supplement["actual_link_closure_verified"] is not False or supplement["release_authorized"] is not False or supplement["source_relink_requirements"] != REQUIREMENTS:
        raise ValueError("Invalid blocked archive candidate supplement")
    linker = supplement["linker_identity"]
    if not isinstance(linker, dict) or type(linker.get("verified_pinned_ld")) is not bool:
        raise ValueError("Missing linker classification evidence")
    if linker["verified_pinned_ld"]:
        if set(linker) != {"verified_pinned_ld", "container_image", "gcc_selected_ld", "configured_ld", "tool", "no_linker_override", "proof_actions_identity"} or linker["container_image"] != IMAGE or linker["gcc_selected_ld"] != linker["configured_ld"] or linker["tool"]["path"] != linker["configured_ld"] or not sha(linker["tool"]["sha256"]) or linker["tool"]["version"].splitlines()[0] != LD_VERSION or linker["no_linker_override"] is not True or linker["proof_actions_identity"] is not True:
            raise ValueError("Unverified synthetic linker binding")
    if supplement["unresolved_or_synthetic_loads"] != observed_synthetic(mapped, linker):
        raise ValueError("Missing or invalid synthetic/unresolved LOAD mapping")
    entries = supplement["archive_member_candidates"]
    rows = mapped["gnu_map_selected_archive_members"]
    candidate_count_bound(rows)
    if not isinstance(entries, list) or len(entries) != len(rows):
        raise ValueError("Archive candidate coverage differs from actual map records")
    for entry,row in zip(entries,rows):
        if not isinstance(entry, dict) or set(entry) != {"path", "member", "archive_sha256", "archive_bytes", "status", "chosen_occurrence_proven", "candidates", "source_notice_mapping_status"} or entry["path"] != row["path"] or entry["member"] != row["member"] or entry["archive_sha256"] != row.get("sha256") or entry["archive_bytes"] != row.get("bytes") or entry["chosen_occurrence_proven"] is not False or entry["source_notice_mapping_status"] != "not_reviewed":
            raise ValueError("Invalid archive candidate map identity or claim")
        candidates = entry["candidates"]
        count = row.get("member_name_occurrences", 0)
        expected = "unique_name_candidate" if count==1 else "ambiguous_all_candidates_retained" if count else "unresolved"
        if not isinstance(candidates,list) or len(candidates)!=count or entry["status"]!=expected:
            raise ValueError("Missing or falsely resolved archive candidate occurrence")
        previous_ordinal = previous_header = -1
        for c in candidates:
            if not isinstance(c,dict) or set(c)!={"ordinal","header_offset","payload_offset","bytes","sha256"} or not sha(c["sha256"]) or any(type(c[k]) is not int for k in ("ordinal","header_offset","payload_offset","bytes")) or c["ordinal"]<=previous_ordinal or c["header_offset"]<=previous_header or c["header_offset"]<8 or c["payload_offset"]<c["header_offset"]+60 or not 0<=c["bytes"]<=MAX_MEMBER or c["payload_offset"]+c["bytes"]>entry["archive_bytes"]:
                raise ValueError("Invalid archive candidate byte/ordinal identity")
            previous_ordinal,previous_header=c["ordinal"],c["header_offset"]
