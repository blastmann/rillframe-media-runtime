"""Independent narrow GNU fixture label/identity checker, no native execution."""
from pathlib import Path
import hashlib
import json
import re
import sys

import adapter


def read_records(path, trial):
    size=path.stat().st_size
    if not 0<size<=adapter.MAX_LOG or path.is_symlink():raise ValueError("bad GNU fixture log size/path")
    rows=[json.loads(line) for line in path.read_text().splitlines()]
    if len(rows)!=2 or {x.get("context") for x in rows}!={"alpha","beta"}:
        raise ValueError("expected exactly two distinct raw-dylib crate invocations")
    mode="baseline" if trial=="baseline" else "stable"
    for row in rows:
        context=row["context"]; original=row["original_argv"]; generated=row["tool_argv"]
        expected_def=f"EXPORTS\nfixture_{context}".encode()
        if (row.get("trial")!=trial or row.get("mode")!=mode or row.get("tool_path")!=adapter.GNU_TOOL
                or row.get("tool_sha256")!=adapter.GNU_SHA or row.get("def_sha256")!=hashlib.sha256(expected_def).hexdigest()
                or not isinstance(row.get("archive_sha256"),str) or not re.fullmatch(r"[0-9a-f]{64}",row["archive_sha256"])
                or type(row.get("archive_bytes")) is not int or not 0<row["archive_bytes"]<=adapter.MAX_FILE
                or len(original)!=13 or original[0]!="-d" or original[2:4]!=["-D","fixture.dll"] or original[4]!="-l"
                or original[6:]!=["-m","i386:x86-64","-f","--64","--no-leading-underscore","--temp-prefix","fixture.dll"]):
            raise ValueError("GNU fixture invocation identity mismatch")
        expected=list(original)
        if mode=="stable":
            name=adapter.deterministic_name(context,expected_def);expected[5]=name
            if row.get("stable_label_filename")!=name:raise ValueError("fixture label identity mismatch")
        elif row.get("stable_label_filename") is not None:raise ValueError("baseline unexpectedly transformed")
        if generated!=expected:raise ValueError("unexpected tool argument transformation")
    return {x["context"]:x for x in rows}


def linked_symbols(text):
    # Exact GNU bfd map output rows contain an address and one symbol token.
    # Archive-cause, discarded input and post-map cross references are not
    # proof that a symbol occupies a retained linked section.
    result=set(); active=False; seen=False
    for line in text.splitlines():
        section=line.strip()
        if section=="Linker script and memory map":
            if seen: raise ValueError("duplicate GNU linked memory map")
            seen=active=True
            continue
        if section in ("Cross Reference Table", "Discarded input sections", "Archive member included to satisfy reference by file (symbol)", "Memory Configuration"):
            active=False
            continue
        if active:
            row=re.fullmatch(r"[ \t]+0x[0-9A-Fa-f]+[ \t]+([A-Za-z0-9_]+)[ \t]*",line)
            if row:result.add(row[1])
    if not seen:raise ValueError("missing GNU linked memory map")
    return result


def verify_labels(rows,text):
    symbols=linked_symbols(text)
    labels=[]
    for row in rows.values():
        label=re.sub(r"[^A-Za-z0-9]","_",row["tool_argv"][5]);labels.append(label)
        if "_head_"+label not in symbols or "__"+label+"_iname" not in symbols:
            raise ValueError("linked map missing expected distinct GNU import descriptor symbols")
    if len(set(labels))!=2:raise ValueError("GNU import descriptor label collision")


def compare(first,second):
    a=read_records(first,"stable-one");b=read_records(second,"stable-two")
    for context in ("alpha","beta"):
        for key in ("def_sha256","archive_sha256","archive_bytes","stable_label_filename"):
            if a[context][key]!=b[context][key]:raise ValueError("stable generated import library differs across scratch roots")
    return {"generated_import_library_bytes_match":True,"contexts":["alpha","beta"],
            "alpha_archive_sha256":a["alpha"]["archive_sha256"],"beta_archive_sha256":a["beta"]["archive_sha256"],
            "release_authorized":False,"production_adapter_approved":False}


def main(argv):
    if len(argv)==5 and argv[1]=="labels":
        path=Path(argv[4]);size=path.stat().st_size
        if not 0<size<=16*1024**2:raise ValueError("fixture map exceeds bound")
        verify_labels(read_records(Path(argv[2]),argv[3]),path.read_text())
    elif len(argv)==4 and argv[1]=="compare":
        print(json.dumps(compare(Path(argv[2]),Path(argv[3])),sort_keys=True))
    else:raise ValueError("unexpected GNU fixture proof checker arguments")


if __name__=="__main__":main(sys.argv)
