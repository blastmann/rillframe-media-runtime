"""Strict, bounded GNU ar / ordinary AMD64 COFF byte comparison; no extraction."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import os
import re
import stat
import struct
import sys
import time
from staged_source_manifest import (absolute_directory, absolute_parts, check_time,
                                    metadata, mount_id, named_open_file, canonical_json)

SCHEMA="rillframe-windows-gnu-ar-coff-comparison-v1"
MAX_ARCHIVE=128*1024**2
MAX_MEMBER=32*1024**2
MAX_METADATA=16*1024**2
MAX_MEMBERS=4096
MAX_SYMBOLS=1_000_000
MAX_SECTIONS=96
MAX_TOTAL_SECTIONS=32768
MAX_COFF_NAME=4096
MAX_NAME=255
MAX_OUTPUT=16*1024**2
MAX_SECONDS=120
SHA=re.compile(r"[a-f0-9]{64}")
ROLES=("raw_install","postprocess_install","new_candidate","historical_input")
NEGATIVE=("historical_binary_correspondence_verified","historical_cached_source_verified",
          "historical_build_environment_verified","actual_complete_toolchain_source_verified",
          "source_assembly_verified","actual_link_closure_verified","relink_verified","release_authorized",
          "ordinary_coff_import_thunk_classification_verified")


def need(condition,message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require_digest(value):
    need(isinstance(value,str) and SHA.fullmatch(value),"Expected independent SHA-256")
    return value


def numeric(field,base=10,*,blank=False):
    # Preserve the original member header digest as evidence. Only the
    # ordinary GNU left-aligned decimal/octal form (and metadata blanks) is accepted.
    pattern=rb"[0-9]+ *" if base==10 else rb"[0-7]+ *"
    if blank and field==b" "*len(field):
        return None
    need(re.fullmatch(pattern,field),"Malformed archive numeric field")
    return int(field.rstrip(b" "),base)


def safe_name(raw):
    need(0<len(raw)<=MAX_NAME,"Archive member name bound")
    name=raw.decode("utf-8","strict")
    need(name not in (".","..") and not any(c in name for c in ("/","\\",":"))
         and not name.startswith(" ") and not name.endswith((" ","."))
         and all(ord(c)>=32 and ord(c)!=127 for c in name),"Unsafe archive member basename")
    return name


def region(ranges,start,length,size,label,minimum):
    if length:
        need(minimum<=start<=size and 0<length<=size-start,"COFF "+label+" range")
        ranges.append((start,start+length,label))
    elif start:
        need(minimum<=start<=size,"COFF empty "+label+" pointer")


def coff_object(payload,deadline):
    """Structural ordinary COFF headers/regions, not symbol/link semantics."""
    size=len(payload)
    need(20<=size<=MAX_MEMBER,"COFF object size")
    machine,sections,timestamp,sym_ptr,symbols,opt_size,flags=struct.unpack_from("<HHIIIHH",payload)
    need(machine==0x8664 and 0<sections<=MAX_SECTIONS and opt_size==0
         and not flags&0x2002,"Expected ordinary AMD64 COFF header (not PE/short-import/bigobj)")
    end_headers=20+40*sections
    need(end_headers<=size and symbols<=MAX_SYMBOLS,"COFF headers/symbol count")
    ranges=[(0,end_headers,"headers")]
    strings=None
    if sym_ptr:
        region(ranges,sym_ptr,symbols*18,size,"symbols",end_headers)
        str_ptr=sym_ptr+symbols*18
        need(str_ptr+4<=size,"COFF string table header")
        str_size=struct.unpack_from("<I",payload,str_ptr)[0]
        need(4<=str_size<=size-str_ptr,"COFF string table size")
        region(ranges,str_ptr,str_size,size,"strings",end_headers)
        strings=payload[str_ptr:str_ptr+str_size]
        need(str_size==4 or strings[-1]==0,"COFF string table missing termination")
    else:
        need(symbols==0,"COFF symbol pointer missing")

    def string_at(offset):
        need(strings is not None and 4<=offset<len(strings),"COFF long name outside string table")
        # COFF names may share suffix offsets; validate termination, not
        # invented string-start identity.
        stop=strings.find(b"\0",offset,min(len(strings),offset+MAX_COFF_NAME+1))
        need(stop>offset,"COFF malformed long name")

    n=0; primary_symbols=set()
    while n<symbols:
        check_time(deadline)
        primary_symbols.add(n)
        off=sym_ptr+n*18
        name=payload[off:off+8]
        if name[:4]==b"\0"*4:
            string_at(struct.unpack_from("<I",name,4)[0])
        aux=payload[off+17]
        need(n+1+aux<=symbols,"COFF auxiliary symbol count")
        n+=1+aux

    section_rows=[]
    for i in range(sections):
        check_time(deadline)
        offset=20+40*i
        name,vsize,vaddr,raw_size,raw_ptr,rel_ptr,line_ptr,relocs,lines,characteristics=struct.unpack_from("<8sIIIIIIHHI",payload,offset)
        if name.startswith(b"/"):
            ref=name[1:].rstrip(b"\0")
            need(re.fullmatch(rb"[0-9]+",ref),"Unsupported COFF long section name")
            string_at(int(ref))
        else:
            need(bool(name.rstrip(b"\0")),"Empty COFF section name")
        need(not characteristics&0x01000000 and relocs!=65535,"COFF relocation overflow unsupported")
        if raw_size and raw_ptr==0:
            need(characteristics&0x80,"COFF initialized section missing raw bytes")
        else:
            region(ranges,raw_ptr,raw_size,size,"section data",end_headers)
        region(ranges,rel_ptr,relocs*10,size,"relocations",end_headers)
        region(ranges,line_ptr,lines*6,size,"line numbers",end_headers)
        if relocs:
            need(symbols>0,"COFF relocation symbols missing")
            for j in range(relocs):
                if j%128==0:
                    check_time(deadline)
                _,symbol_index,rel_type=struct.unpack_from("<IIH",payload,rel_ptr+10*j)
                # IMAGE_REL_AMD64_ABSOLUTE is ignored by linker; every
                # other ordinary AMD64 relocation references a symbol.
                need(rel_type==0 or symbol_index in primary_symbols,"COFF relocation symbol index")
        section_rows.append({"ordinal":i,"raw_bytes":raw_size,"relocations":relocs,
                             "line_numbers":lines,"characteristics":characteristics})
    ranges.sort()
    previous_end=0
    for start,end,_ in ranges:
        need(start>=previous_end,"Overlapping COFF regions")
        previous_end=end
    need(previous_end==size,"Unaccounted trailing COFF bytes")
    return {"machine":"amd64","machine_code":machine,"timestamp":timestamp,
            "section_count":sections,"symbol_count":symbols,"characteristics":flags,
            "sections":section_rows}


def long_names(payload,deadline):
    result={}
    cursor=0
    while cursor<len(payload):
        check_time(deadline)
        if len(payload)-cursor==1 and payload[cursor]==10:
            break # GNU internal alignment byte, retained in metadata digest.
        stop=payload.find(b"/\n",cursor)
        need(stop>cursor and len(result)<MAX_MEMBERS,"Malformed GNU long-name table")
        result[cursor]=safe_name(payload[cursor:stop])
        cursor=stop+2
    need(bool(result),"Empty GNU long-name table")
    return result


def symbol_index(payload,width,deadline):
    need(len(payload)>=width,"GNU symbol index count missing")
    count=int.from_bytes(payload[:width],"big")
    need(count<=MAX_SYMBOLS and count<=(len(payload)-width)//width,"GNU symbol index count bound")
    end=width*(count+1)
    offsets=set()
    for i in range(count):
        if i%128==0: check_time(deadline)
        offsets.add(int.from_bytes(payload[width*(i+1):width*(i+2)],"big"))
    cursor=end
    for i in range(count):
        if i%128==0: check_time(deadline)
        stop=payload.find(b"\0",cursor)
        need(stop>cursor,"Malformed GNU symbol index name")
        cursor=stop+1
    # Actual GNU ar may include a single internal NUL for even alignment.
    need(payload[cursor:] in (b"",b"\0"),"Trailing GNU symbol index bytes")
    return count,offsets


def parse_archive(raw,expected_sha256,deadline=None):
    require_digest(expected_sha256)
    deadline=time.monotonic()+MAX_SECONDS if deadline is None else deadline
    need(type(raw) is bytes and 8<len(raw)<=MAX_ARCHIVE and sha(raw)==expected_sha256,
         "Archive digest or size mismatch")
    need(raw[:8]==b"!<arch>\n","Thin or unknown archive refused")
    pos=8
    members=[]; metadata_rows=[]; names={}; occurrences=Counter(); index_offsets=None
    total_sections=0;total_metadata=0
    while pos<len(raw):
        check_time(deadline)
        need(len(members)<MAX_MEMBERS and len(raw)-pos>=60,"Archive header count/truncation")
        header=raw[pos:pos+60]
        need(header[58:]==b"`\n","Malformed GNU member header")
        token=header[:16].rstrip(b" ")
        need(bool(token),"Empty GNU member token")
        special=token in (b"/",b"/SYM64/",b"//")
        ts=numeric(header[16:28],blank=special); uid=numeric(header[28:34],blank=special)
        gid=numeric(header[34:40],blank=special); mode=numeric(header[40:48],8,blank=special)
        length=numeric(header[48:58])
        start=pos+60; end=start+length; next_pos=end+(length&1)
        need(0<length<=(MAX_METADATA if special else MAX_MEMBER) and next_pos<=len(raw),"GNU member size bound")
        if length&1:
            need(raw[end:next_pos]==b"\n","Invalid GNU member padding")
        if special:
            total_metadata+=length
            need(total_metadata<=MAX_METADATA,"GNU aggregate special metadata bound")
        payload=raw[start:end]
        row={"header_offset":pos,"payload_offset":start,"bytes":length,
             "header_sha256":sha(header),"payload_sha256":sha(payload),
             "archive_timestamp":ts,"uid":uid,"gid":gid,"mode":mode}
        if special:
            need(not members,"GNU metadata after regular member")
            if token==b"//":
                need(not names,"Duplicate GNU long-name table")
                names=long_names(payload,deadline)
                row.update(kind="gnu_long_name_table",entry_count=len(names))
            else:
                need(index_offsets is None and not metadata_rows,"Duplicate/out-of-order GNU symbol index")
                count,index_offsets=symbol_index(payload,8 if token==b"/SYM64/" else 4,deadline)
                row.update(kind="gnu_symbol_index",offset_width=8 if token==b"/SYM64/" else 4,symbol_count=count)
            metadata_rows.append(row)
        else:
            need(mode is not None and 0<=mode<=0o177777 and stat.S_IFMT(mode) in (0,stat.S_IFREG),
                 "GNU member nonregular file mode")
            if token.startswith(b"/"):
                need(re.fullmatch(rb"/[0-9]+",token) and int(token[1:]) in names,"Unknown GNU long-name offset")
                name=names[int(token[1:])]
            else:
                need(token.endswith(b"/") and not token.startswith(b"#1/"),"Non-GNU/BSD extended member refused")
                name=safe_name(token[:-1])
            occurrence=occurrences[name];occurrences[name]+=1
            coff=coff_object(payload,deadline)
            total_sections+=coff["section_count"]
            need(total_sections<=MAX_TOTAL_SECTIONS,"Archive total COFF section count bound")
            row.update(name=name,occurrence=occurrence,ordinal=len(members),coff=coff)
            members.append(row)
        pos=next_pos
    need(pos==len(raw) and bool(members),"Archive empty/trailing bytes")
    need(index_offsets is None or index_offsets<={m["header_offset"] for m in members},"GNU symbol index points outside regular headers")
    check_time(deadline)
    return {"archive_sha256":expected_sha256,"archive_bytes":len(raw),"regular_member_count":len(members),
            "metadata":metadata_rows,"members":members}


def compare(left_raw,left_sha,right_raw,right_sha,left_role,right_role,historical_sha=None,deadline=None):
    need(left_role in ROLES and right_role in ROLES,"Unknown caller archive role")
    if historical_sha is not None:
        require_digest(historical_sha)
    deadline=time.monotonic()+MAX_SECONDS if deadline is None else deadline
    left=parse_archive(left_raw,left_sha,deadline);right=parse_archive(right_raw,right_sha,deadline)
    left["caller_role"]=left_role;right["caller_role"]=right_role
    def keyed(rows):return {(m["name"],m["occurrence"]):m for m in rows}
    a=keyed(left["members"]);b=keyed(right["members"])
    diffs=[]
    for key in sorted(set(a)|set(b)):
        check_time(deadline)
        l=a.get(key);r=b.get(key)
        row={"name":key[0],"occurrence":key[1],"left_ordinal":l["ordinal"] if l else None,
             "right_ordinal":r["ordinal"] if r else None,"status":"paired" if l and r else ("left_only" if l else "right_only")}
        if l and r:
            row.update(payload_sha256_equal=l["payload_sha256"]==r["payload_sha256"],
                       archive_header_sha256_equal=l["header_sha256"]==r["header_sha256"],
                       archive_timestamp_equal=l["archive_timestamp"]==r["archive_timestamp"],
                       coff_timestamp_equal=l["coff"]["timestamp"]==r["coff"]["timestamp"],
                       architecture_equal=l["coff"]["machine_code"]==r["coff"]["machine_code"],
                       coff_structural_metadata_equal=l["coff"]==r["coff"],byte_size_delta=r["bytes"]-l["bytes"])
        else:
            row.update(payload_sha256_equal=None,archive_header_sha256_equal=None,archive_timestamp_equal=None,
                       coff_timestamp_equal=None,architecture_equal=None,coff_structural_metadata_equal=None,byte_size_delta=None)
        diffs.append(row)
    exact=left_raw==right_raw
    result={"schema":SCHEMA,"scope":"explicit_regular_gnu_ar_amd64_coff_byte_observation",
            "left":left,"right":right,"comparison":{
                "archive_exact_bytes_equal":exact,"archive_sha256_equal":left_sha==right_sha,
                "member_order_equal":list(a)==list(b),
                "all_occurrence_payloads_equal":set(a)==set(b) and all(x["payload_sha256_equal"] is True for x in diffs),
                "all_occurrence_headers_equal":set(a)==set(b) and all(x["archive_header_sha256_equal"] is True for x in diffs),
                "archive_metadata_exact_equal":left["metadata"]==right["metadata"],
                "member_diffs":diffs},
            "historical_reference":{"caller_supplied_sha256":historical_sha,
                "left_hash_equals_reference":None if historical_sha is None else left_sha==historical_sha,
                "right_hash_equals_reference":None if historical_sha is None else right_sha==historical_sha,
                "reference_provenance_verified":False},
            "roles_provenance_verified":False,"coff_link_semantics_verified":False,**{k:False for k in NEGATIVE}}
    check_time(deadline)
    encoded=canonical_json(result)
    need(len(encoded)<=MAX_OUTPUT,"Archive comparison receipt bound")
    return result


def read_archive(path,deadline):
    # Reuse the already reviewed Linux no-follow/held inode/mount and
    # absolute ancestor guard; no extraction or pathname reopen for I/O.
    parts=absolute_parts(path)
    with absolute_directory(parts[:-1],deadline) as (parent,validate_chain):
        named=os.stat(parts[-1],dir_fd=parent,follow_symlinks=False)
        need(8<named.st_size<=MAX_ARCHIVE,"Archive input size")
        fd=named_open_file(parent,parts[-1],named,mount_id(parent))
        try:
            remaining=named.st_size;out=bytearray()
            while remaining:
                check_time(deadline)
                block=os.read(fd,min(remaining,1024**2))
                need(bool(block),"Archive input shrank")
                remaining-=len(block);out.extend(block)
            need(not os.read(fd,1) and metadata(os.fstat(fd))==metadata(named)
                 and metadata(os.stat(parts[-1],dir_fd=parent,follow_symlinks=False))==metadata(named),
                 "Archive input changed")
        finally:
            os.close(fd)
        validate_chain()
        check_time(deadline)
    return bytes(out)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--left",required=True);p.add_argument("--left-sha256",required=True);p.add_argument("--left-role",choices=ROLES,required=True)
    p.add_argument("--right",required=True);p.add_argument("--right-sha256",required=True);p.add_argument("--right-role",choices=ROLES,required=True)
    p.add_argument("--historical-sha256")
    args=p.parse_args(argv)
    try:
        require_digest(args.left_sha256);require_digest(args.right_sha256)
        if args.historical_sha256 is not None:require_digest(args.historical_sha256)
        deadline=time.monotonic()+MAX_SECONDS
        result=compare(read_archive(args.left,deadline),args.left_sha256,read_archive(args.right,deadline),
                       args.right_sha256,args.left_role,args.right_role,args.historical_sha256,deadline)
        sys.stdout.buffer.write(canonical_json(result))
    except (OSError,ValueError,UnicodeError,RuntimeError,struct.error):
        print("archive_comparison_refused",file=sys.stderr)
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
