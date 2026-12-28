"""Compare exact XZ/TAR source-cache archives without extracting or executing bytes.

The canonical member view is a diagnostic, not source assembly, Git provenance,
license completeness, relink, or release proof. Nothing is uploaded or modified.
"""
from __future__ import annotations

import argparse
import hashlib
import lzma
import os
from pathlib import Path
import re
import sys
import tarfile
import time

import fresh_whole_prefix as whole
import whole_candidate_handoff as handoff
import public_source_notices as notice_policy

SCHEMA = "windows-source-archive-observed-member-manifest-v1"
CHUNK = 1024**2
MAX_EXPANDED = 48 * whole.GIB
MAX_METADATA = 64 * CHUNK
MAX_ENTRIES = 200_000
MAX_PATH_BYTES = 32 * CHUNK
MAX_EXTENSION = 2 * CHUNK
MAX_MEMLIMIT = 256 * CHUNK
MAX_SECONDS = 900
NEGATIVE = {**handoff.NEGATIVE, "source_archive_extraction_verified": False,
            "source_tree_equivalence_verified": False, "link_targets_resolved": False}
META_PAX = {"uid", "gid", "uname", "gname", "mtime", "atime", "ctime"}
MEMBER_PAX = META_PAX | {"path", "linkpath", "size"}
need = handoff.need


class XzStream:
    """Strict single XZ stream, bounded output; only valid XZ zero padding may follow."""
    def __init__(self, raw):
        self.raw = raw
        self.decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=MAX_MEMLIMIT)
        self.expanded = 0
        self.finished = False
        self.deadline = time.monotonic() + MAX_SECONDS

    def check_time(self):
        need(time.monotonic() <= self.deadline, "source archive scan time bound")

    def read(self, count):
        need(type(count) is int and 0 < count <= CHUNK, "source archive read bound")
        out = bytearray()
        while len(out) < count and not self.finished:
            self.check_time()
            if self.decoder.eof:
                need(lzma.is_check_supported(self.decoder.check), "unsupported XZ integrity check")
                unused = self.decoder.unused_data
                need(not any(unused), "unexpected data after XZ stream")
                padding = len(unused)
                while True:
                    self.check_time()
                    block = self.raw.read(CHUNK)
                    if not block:
                        break
                    need(not any(block), "unexpected data after XZ stream")
                    padding += len(block)
                need(padding % 4 == 0, "invalid XZ stream padding")
                self.finished = True
                break
            data = self.raw.read(CHUNK) if self.decoder.needs_input else b""
            if self.decoder.needs_input:
                need(bool(data), "truncated XZ stream")
            block = self.decoder.decompress(data, max_length=count-len(out))
            self.expanded += len(block)
            need(self.expanded <= MAX_EXPANDED, "source archive expansion bound")
            out.extend(block)
        return bytes(out)

    def exact(self, size):
        need(0 <= size <= CHUNK, "source archive exact read bound")
        if not size:
            return b""
        raw = self.read(size)
        need(len(raw) == size, "truncated TAR stream")
        return raw


def valid_text(value):
    need(type(value) is str and 0 < len(value.encode("utf-8", errors="strict")) <= 4096
         and not any(ord(c) < 32 or ord(c) == 127 for c in value),
         "source archive pathname or link text bound")
    return value


def normalize_path(name, *, directory=False):
    name = valid_text(name)
    need(not name.startswith("/") and "\\" not in name, "unsafe TAR member path")
    # GNU tar normally emits ./ prefixes and trailing directory slashes.
    # Normalize those exact conventions, not arbitrary path aliases.
    if directory and name in (".","./"):
        return "."
    if name.startswith("./"):
        name = name[2:]
    if directory and name.endswith("/"):
        name = name[:-1]
    need(bool(name) and not re.match(r"^[A-Za-z]:",name)
         and all(part not in ("", ".", "..") for part in name.split("/")),
         "noncanonical or unsafe TAR member path")
    return name


def tar_text(field):
    """Decode raw string fields without stdlib directory name normalization."""
    text, sep, rest = field.partition(b"\0")
    need(not sep or not any(rest), "nonzero TAR string field padding")
    return text.decode("utf-8",errors="strict")


def tar_number(field):
    # GNU base-256 integers use the explicit 0x80 or 0xff marker.
    if field[0] in (0x80,0xff):
        return tarfile.nti(field)
    text, sep, rest = field.partition(b"\0")
    need(not sep or all(c in (0,32) for c in rest), "invalid TAR numeric padding")
    text = text.strip(b" ")
    need(not text or re.fullmatch(rb"[0-7]+",text), "invalid TAR octal field")
    return int(text,8) if text else 0


def tar_header(block):
    """Read exactly the supported raw GNU/USTAR name and numeric fields.

    TarInfo.frombuf strips all trailing directory slashes and, for GNU
    ordinary members, can misinterpret GNU atime/ctime as a USTAR prefix.
    Validate the original checksum and use raw type/path/link fields instead.
    """
    check = block[:148] + b" "*8 + block[156:]
    if tar_number(block[148:156]) not in (sum(check),sum(b if b<128 else b-256 for b in check)):
        raise tarfile.InvalidHeaderError("bad TAR header checksum")
    magic = block[257:265]; kind = block[156:157]
    need(magic in (b"ustar\0"+b"00",b"ustar  \0"), "unsupported TAR header format")
    name = tar_text(block[:100]); target = tar_text(block[157:257])
    if magic == b"ustar\0"+b"00":
        prefix = tar_text(block[345:500])
        need(not any(block[500:512]), "unsupported USTAR reserved bytes")
        if prefix:
            name = prefix + "/" + name
    else:
        # GNU oldgnu uses these offsets for atime, ctime and the multi-volume
        # offset, not a name prefix. Raw bytes are part of header identity.
        tar_number(block[345:357]); tar_number(block[357:369])
        need(tar_number(block[369:381]) == 0 and not any(block[381:512]),
             "unsupported GNU continuation/sparse extension fields")
    # Validate numeric metadata even when it is separate from member semantics.
    for start,end in ((108,116),(116,124),(136,148),(329,337),(337,345)):
        tar_number(block[start:end])
    return kind,name,target,tar_number(block[100:108]),tar_number(block[124:136])


def pax_records(raw, *, glob=False):
    rows = {}
    offset = 0
    allowed = META_PAX if glob else MEMBER_PAX
    while offset < len(raw):
        split = raw.find(b" ", offset, min(len(raw), offset+12))
        need(split > offset, "invalid PAX length")
        number = raw[offset:split]
        need(re.fullmatch(rb"[1-9][0-9]{0,9}", number), "invalid PAX length")
        end = offset + int(number)
        need(split+2 < end <= len(raw) and raw[end-1:end] == b"\n", "invalid PAX record bound")
        record = raw[split+1:end-1]
        key, sep, value = record.partition(b"=")
        need(bool(sep) and bool(value), "unsupported empty or invalid PAX attribute")
        key = key.decode("ascii")
        need(key in allowed and key not in rows, "unsupported or duplicate PAX attribute")
        value = value.decode("utf-8", errors="strict")
        need("\x00" not in value, "invalid PAX text")
        if key in {"size", "uid", "gid"}:
            need(re.fullmatch(r"[0-9]{1,20}", value), "invalid PAX integer")
        if key in {"mtime", "atime", "ctime"}:
            need(re.fullmatch(r"-?[0-9]{1,20}(?:\.[0-9]{1,20})?", value), "invalid PAX timestamp")
        rows[key] = value
        offset = end
    need(bool(rows), "empty PAX extension")
    return rows


def extension(stream, header_hash, size):
    need(0 < size <= MAX_EXTENSION, "TAR extension size bound")
    raw = b"".join(stream.exact(min(CHUNK, size-i)) for i in range(0,size,CHUNK))
    header_hash.update(raw)
    header_hash.update(stream.exact(-size % 512))
    return raw


def long_text(raw):
    need(raw.endswith(b"\0") and b"\0" not in raw[:-1], "invalid GNU long name/link")
    return valid_text(raw[:-1].decode("utf-8",errors="strict"))


def checked_manifest(path, expected_sha256, *, filtered_tar=None, allowed_paths=None, validate_content=None, capture_paths=None, captured=None,
                     capture_limit=notice_policy.MAX_STAGE_NOTICES, capture_prefixes=None):
    # Optional caller-owned TAR stream receives exactly non-.git members;
    # it is not a publication nor a proof of corresponding-source completeness.
    need(allowed_paths is None or (filtered_tar is not None and type(allowed_paths) is set),"archive selection requires output stream")
    need(validate_content is None or (filtered_tar is not None and callable(validate_content)),"archive content validation requires output stream")
    need(type(capture_limit) is int and capture_limit in notice_policy.CAPTURE_LIMITS,
         "notice capture count limit")
    need((capture_paths is None and captured is None and capture_limit==notice_policy.MAX_STAGE_NOTICES) or
         (type(capture_paths) is set and len(capture_paths)<=capture_limit and type(captured) is dict and not captured
          and allowed_paths is not None and capture_paths<=allowed_paths),"bounded selected ordinary notice capture")
    prefixes={} if capture_prefixes is None else capture_prefixes
    need(type(prefixes) is dict and len(prefixes)<=notice_policy.MAX_EMBEDDED_PATHS
         and (not prefixes or (capture_paths is not None and set(prefixes)<=capture_paths))
         and all(notice_policy.embedded_capture_allowed(name,pin) for name,pin in prefixes.items()),
         "pinned embedded notice capture request")
    capture_total=0
    need(type(expected_sha256) is str and whole.SHA.fullmatch(expected_sha256), "expected independent archive SHA-256")
    expected = handoff.file_identity(path)
    need(expected["sha256"] == expected_sha256 and expected["bytes"] > 0, "source archive digest mismatch")
    before = handoff.state(path)
    rows = {}; meta_bytes = 0; path_bytes = 0; header_hash = hashlib.sha256()
    header_count = 0; local = None; name_override = None; link_override = None
    with path.open("rb") as raw:
        need(handoff.identity(os.fstat(raw.fileno())) == before, "source archive handle changed")
        stream = XzStream(raw)
        while True:
            block = stream.exact(512)
            header_hash.update(block)
            if block == bytes(512):
                second = stream.exact(512)
                need(second == bytes(512), "invalid TAR end marker")
                header_hash.update(second)
                need(local is None and name_override is None and link_override is None, "orphan TAR member extension")
                trailing = 0
                while chunk := stream.read(CHUNK):
                    need(not any(chunk), "nonzero TAR trailing data")
                    trailing += len(chunk)
                    header_hash.update(chunk)
                need(trailing % 512 == 0 and stream.finished, "invalid TAR trailing padding")
                if filtered_tar is not None:
                    filtered_tar.write(bytes(1024))
                break
            header_count += 1
            need(header_count <= 2*MAX_ENTRIES, "TAR header count bound")
            raw_type, raw_name, raw_target, mode, raw_size = tar_header(block)
            need(0 <= raw_size <= MAX_EXPANDED, "TAR member size bound")
            if raw_type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
                data = extension(stream, header_hash, raw_size)
                if raw_type == tarfile.XGLTYPE:
                    need(local is None and name_override is None and link_override is None, "global PAX within local member extensions")
                    # Only ownership/time metadata is accepted globally; raw bytes
                    # and ordering are retained in header identity, never silently ignored.
                    pax_records(data,glob=True)
                elif raw_type == tarfile.XHDTYPE:
                    need(local is None, "duplicate local PAX extension")
                    local = pax_records(data)
                elif raw_type == tarfile.GNUTYPE_LONGNAME:
                    need(name_override is None, "duplicate GNU name extension")
                    name_override = long_text(data)
                else:
                    need(link_override is None, "duplicate GNU link extension")
                    link_override = long_text(data)
                continue
            local = {} if local is None else local
            need(not ("path" in local and name_override is not None)
                 and not ("linkpath" in local and link_override is not None), "ambiguous TAR name or link extension")
            need(type(mode) is int and 0 <= mode <= 0o7777, "unsupported TAR mode")
            kinds = {tarfile.REGTYPE:"file", tarfile.AREGTYPE:"file", tarfile.DIRTYPE:"directory",
                     tarfile.SYMTYPE:"symlink", tarfile.LNKTYPE:"hardlink"}
            need(raw_type in kinds, "unsupported TAR member type")
            kind = kinds[raw_type]
            effective_name = local.get("path", name_override if name_override is not None else raw_name)
            # AREG (NUL) is only an ordinary file in this GNU/USTAR profile.
            # Do not silently recognize old V7 directory-by-suffix semantics.
            need(raw_type != tarfile.AREGTYPE or not effective_name.endswith("/"), "unsupported implicit TAR type")
            name = normalize_path(effective_name,directory=kind=="directory")
            size = int(local["size"]) if "size" in local else raw_size
            need(0 <= size <= MAX_EXPANDED and (kind=="file" or size==0), "invalid TAR payload size")
            need(name not in rows and len(rows) < MAX_ENTRIES, "duplicate TAR path or member count bound")
            target = local.get("linkpath",link_override if link_override is not None else raw_target)
            digest = None
            emit=filtered_tar is not None and ".git" not in name.split("/") and (allowed_paths is None or name in allowed_paths)
            if emit:
                member=tarfile.TarInfo(name)
                member.type={"file":tarfile.REGTYPE,"directory":tarfile.DIRTYPE,
                             "symlink":tarfile.SYMTYPE,"hardlink":tarfile.LNKTYPE}[kind]
                member.mode=mode;member.size=size;member.linkname=target
                filtered_tar.write(member.tobuf(format=tarfile.PAX_FORMAT,encoding="utf-8",errors="strict"))
            capture=capture_paths is not None and name in capture_paths
            prefix=prefixes.get(name);capture_bytes=prefix["bytes"] if prefix else size
            need(not capture or (emit and kind=="file" and 0<capture_bytes<=notice_policy.MAX_NOTICE
                 and (prefix is None or (0<capture_bytes<=notice_policy.MAX_EMBEDDED_NOTICE and capture_bytes<=size<=notice_policy.MAX_EMBEDDED_SOURCE and size==prefix["source_bytes"]))
                 and capture_total+capture_bytes<=notice_policy.MAX_TOTAL),
                 "notice capture outside bounded selected text")
            notice=bytearray() if capture else None
            if kind == "file":
                need(not target, "unexpected regular TAR member link")
                content_hash = hashlib.sha256()
                remaining = size
                first=True
                while remaining:
                    content = stream.exact(min(CHUNK,remaining))
                    if first and emit and validate_content is not None:validate_content(name,content[:512])
                    first=False
                    content_hash.update(content);remaining -= len(content)
                    if emit:filtered_tar.write(content)
                    if capture:notice.extend(content[:capture_bytes-len(notice)])
                digest = content_hash.hexdigest()
                if capture:
                    need(len(notice)==capture_bytes and (prefix is None or (digest==prefix["source_sha256"]
                         and hashlib.sha256(notice).hexdigest()==prefix["sha256"])),"pinned embedded notice capture differs")
                    captured[name]=bytes(notice);capture_total+=capture_bytes
                padding=stream.exact(-size % 512)
                header_hash.update(padding)
                if emit:filtered_tar.write(bytes(len(padding)))
            elif kind in ("symlink","hardlink"):
                # Preserve exact target text; do not normalize, open, resolve or
                # infer the target file bytes. Even external targets are only text.
                valid_text(target)
            else:
                need(not target, "unexpected directory TAR member link")
            row = {"path":name,"type":kind,"mode":mode,"bytes":size,
                   "content_sha256":digest,"link_target":target or None}
            path_bytes += len(name.encode("utf-8")) + len((target or "").encode("utf-8"))
            meta_bytes += len(whole.canonical(row))
            need(path_bytes <= MAX_PATH_BYTES and meta_bytes <= MAX_METADATA, "source archive manifest memory bound")
            rows[name] = row
            local = None; name_override = None; link_override = None
        need(handoff.identity(os.fstat(raw.fileno())) == before, "source archive changed during scan")
    need(bool(rows) and handoff.state(path) == before and handoff.file_identity(path) == expected,
         "empty source archive or changed input")
    need(capture_paths is None or set(captured)==capture_paths,"selected notice capture missing member")
    ordered = [rows[name] for name in sorted(rows)]
    admin = [r for r in ordered if ".git" in r["path"].split("/")]
    other = [r for r in ordered if ".git" not in r["path"].split("/")]
    raw_members = whole.canonical(ordered)
    need(len(raw_members) <= MAX_METADATA, "source archive manifest output bound")
    return {"schema":SCHEMA,**NEGATIVE,"archive":expected,
            "ordered_raw_header_and_padding_sha256":header_hash.hexdigest(),
            "expanded_bytes":stream.expanded,"member_count":len(ordered),
            "member_manifest_sha256":whole.sha(raw_members),
            "git_admin_member_manifest_sha256":whole.sha(whole.canonical(admin)),
            "non_git_admin_member_manifest_sha256":whole.sha(whole.canonical(other)),
            "git_admin_member_count":len(admin),"non_git_admin_member_count":len(other),
            "members":ordered}


def compare(left, right):
    # In the CLI both values are freshly generated from the held raw archives;
    # never interpret a supplied manifest document as evidence of its raw bytes.
    for value in (left,right):
        records=value["members"]
        need(value.get("schema")==SCHEMA and all(value.get(k) is False for k in NEGATIVE)
             and value.get("member_count")==len(records)
             and [r["path"] for r in records]==sorted({r["path"] for r in records})
             and value.get("member_manifest_sha256")==whole.sha(whole.canonical(records)),
             "invalid observed member manifest")
    lrows = {r["path"]:r for r in left["members"]}
    rrows = {r["path"]:r for r in right["members"]}
    changed = sorted(name for name in lrows.keys() | rrows.keys() if lrows.get(name)!=rrows.get(name))
    equal = not changed
    admin_only = not equal and all(".git" in name.split("/") for name in changed)
    if left["archive"] == right["archive"]:
        need(equal and left["ordered_raw_header_and_padding_sha256"]==right["ordered_raw_header_and_padding_sha256"],
             "identical archive identity but different observed manifest")
        classification = "exact_archive_bytes_match"
    elif equal:
        classification = "recorded_member_fields_match_container_or_header_differs"
    elif admin_only:
        classification = "recorded_non_git_admin_member_fields_match_git_admin_differs"
    else:
        classification = "recorded_non_git_admin_member_fields_differ"
    return {"schema":"windows-source-archive-observed-member-comparison-v1",**NEGATIVE,
            "classification":classification,"left_archive":left["archive"],"right_archive":right["archive"],
            "left_member_manifest_sha256":left["member_manifest_sha256"],
            "right_member_manifest_sha256":right["member_manifest_sha256"],
            "ordered_raw_header_and_padding_match":left["ordered_raw_header_and_padding_sha256"]==right["ordered_raw_header_and_padding_sha256"],
            "recorded_member_fields_match":equal,"changed_member_count":len(changed),
            "added_member_count":len(rrows.keys()-lrows.keys()),"removed_member_count":len(lrows.keys()-rrows.keys()),
            "changed_member_paths_sample":changed[:64],"changed_member_paths_sample_complete":len(changed)<=64}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command",required=True)
    manifest = sub.add_parser("manifest")
    manifest.add_argument("archive",type=Path)
    manifest.add_argument("sha256")
    diff = sub.add_parser("compare")
    diff.add_argument("left",type=Path);diff.add_argument("left_sha256")
    diff.add_argument("right",type=Path);diff.add_argument("right_sha256")
    args = parser.parse_args()
    if args.command=="manifest":
        result = checked_manifest(args.archive.absolute(),args.sha256)
    else:
        result = compare(checked_manifest(args.left.absolute(),args.left_sha256),
                         checked_manifest(args.right.absolute(),args.right_sha256))
    sys.stdout.buffer.write(whole.canonical(result))


if __name__ == "__main__":
    main()
