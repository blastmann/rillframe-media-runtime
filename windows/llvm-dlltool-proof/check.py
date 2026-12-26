"""Read tiny fixture evidence only (no link, execution, network or publication)."""
from pathlib import Path
import collections
import hashlib
import json
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import archive_evidence
import link_evidence


def fixture_imports(text):
    imports = set()
    active = False
    for line in text.splitlines():
        dll = re.fullmatch(r"\s*DLL Name:\s*(\S+)\s*", line)
        if dll:
            active = dll[1].lower() == "fixture.dll"
            continue
        if active:
            # Binutils PE imports: vma, ordinal, hex hint, member name.
            named = re.fullmatch(r"\s*[0-9a-fA-F]+\s+<none>\s+[0-9a-fA-F]+\s+(\S+)\s*", line)
            if named:
                imports.add(named[1])
            elif line.startswith("The ") or line.startswith("PE File Base Relocations"):
                active = False
    if not {"fixture_alpha", "fixture_beta"}.issubset(imports):
        raise ValueError("PE fixture.dll imports missing disjoint required symbols")
    return imports


def archive_record(map_path, archive, ar):
    archive = archive.resolve()
    raw = link_evidence.read_bounded(map_path, 16 * 1024**2)
    rows, loads = link_evidence.parse_map(raw)
    selected = {member for path,member in rows if Path(path).resolve() == archive}
    if not selected:
        raise ValueError("No selected members of the actual Rust aggregate archive")
    listing = link_evidence.bounded_command([ar, "t", str(archive)], timeout=20, limit=8 * 1024**2).decode().splitlines()
    counts = collections.Counter(listing)
    sha = archive_evidence.exact_digest(archive)
    candidates = archive_evidence.archive_candidates(archive, selected, sha, archive.stat().st_size)
    for name in selected:
        if counts[name] < 1 or len(candidates[name]) != counts[name]:
            raise ValueError("Selected archive member candidate count disagrees with ar listing")
    return {"archive_sha256":sha,"archive_bytes":archive.stat().st_size,
            "raw_link_map_sha256":hashlib.sha256(raw).hexdigest(),"selected_name_count":len(selected),
            "selected_duplicate_name_count":sum(counts[n]>1 for n in selected),
            "all_duplicate_name_count":sum(c>1 for c in counts.values()),
            "selected_candidate_payloads":candidates,"chosen_duplicate_occurrence_proven":False,
            "full_media_compatibility_verified":False,"release_authorized":False}


def verify_argv(log, mode, tool, digest, work):
    records=[json.loads(line) for line in link_evidence.read_bounded(log,1024*1024).decode().splitlines()]
    if not 0 < len(records) <= 128:
        raise ValueError("no actual bounded fixture dlltool invocation evidence")
    definitions=set()
    for row in records:
        if (set(row)!={"mode","tool_invocation","resolved_tool_sha256","cwd","argv","def_sha256","argv_unchanged"}
                or row["mode"]!=mode or row["tool_invocation"]!=tool or row["resolved_tool_sha256"]!=digest
                or row["argv_unchanged"] is not True or not re.fullmatch(r"[0-9a-f]{64}",row["def_sha256"])
                or not Path(row["cwd"]).is_relative_to(work)):
            raise ValueError("fixture dlltool invocation identity mismatch")
        args=row["argv"]
        if (not isinstance(args,list) or len(args)!=13 or args[0]!="-d" or args[2:4]!=["-D","fixture.dll"] or args[4]!="-l"
                or args[6:]!=["-m","i386:x86-64","-f","--64","--no-leading-underscore","--temp-prefix","fixture.dll"]):
            raise ValueError("fixture argv capture shape mismatch")
        for index in (1,5):
            if not (Path(row["cwd"])/args[index]).resolve().is_relative_to(work):
                raise ValueError("captured fixture path outside scratch")
        definitions.add(row["def_sha256"])
    if len(definitions)<2:
        raise ValueError("disjoint DEF imports were not independently generated")


def evidence_bounds(path):
    if path.is_symlink():
        raise ValueError("aliased fixture metadata directory")
    if not path.exists():
        return False
    if not path.is_dir():
        raise ValueError("invalid fixture metadata directory")
    total=0
    count=0
    for entry in path.iterdir():
        count+=1
        if count>64:
            raise ValueError("fixture metadata file count exceeds bound")
        if not entry.is_file() or entry.is_symlink() or not entry.name.endswith((".txt",".json",".jsonl")):
            raise ValueError("unexpected fixture artifact file")
        size=entry.stat().st_size
        if size>16*1024**2:
            raise ValueError("fixture metadata file exceeds bound")
        total+=size
    if total>32*1024**2:
        raise ValueError("aggregate fixture metadata exceeds bound")
    return count>0


EXPECTED_LD_CONFIGURED = "/opt/ct-ng/bin/x86_64-w64-mingw32-ld"
EXPECTED_LD_GCC_SELECTED = "/opt/ct-ng/x86_64-w64-mingw32/bin/ld"
EXPECTED_LD_SHA256 = "8a75f08c92a27cbc94e921bced10274698342060550ba8d66d691d2870cd40f7"
EXPECTED_LD_VERSION = "GNU ld (crosstool-NG 1.29.0.36_fbb6372) 2.47.20260726"


def observed_ld(path):
    resolved=Path(path).resolve(strict=True)
    return {"invocation":str(path),"resolved_path":str(resolved),
            "sha256":archive_evidence.exact_digest(resolved),
            "version":link_evidence.bounded_command([str(path),"--version"],timeout=15,limit=64*1024).decode()}


def verify_ld_byte_equivalence(configured, selected):
    # Exact observed pinned pair only; two different paths are not the same
    # file identity. Identical pinned executable bytes/version are the proof.
    for record,expected in ((configured,EXPECTED_LD_CONFIGURED),(selected,EXPECTED_LD_GCC_SELECTED)):
        if (set(record)!={"invocation","resolved_path","sha256","version"}
                or record["resolved_path"]!=expected or record["sha256"]!=EXPECTED_LD_SHA256
                or not isinstance(record["version"],str) or not record["version"].splitlines()
                or record["version"].splitlines()[0]!=EXPECTED_LD_VERSION):
            raise ValueError("LD is not the exact observed pinned path/hash/version")
    if configured["version"]!=selected["version"]:
        raise ValueError("Configured and GCC-selected LD version outputs differ")
    return {"configured":configured,"gcc_selected":selected,"byte_equivalent":True,
            "same_resolved_path":False,"release_authorized":False}


def main(argv):
    if len(argv)==3 and argv[1]=="imports":
        fixture_imports(link_evidence.read_bounded(Path(argv[2]), 16 * 1024**2).decode())
    elif len(argv)==6 and argv[1]=="archive":
        result=archive_record(Path(argv[2]),Path(argv[3]),argv[4])
        Path(argv[5]).write_text(json.dumps(result,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    elif len(argv)==7 and argv[1]=="argv":
        verify_argv(Path(argv[2]),argv[3],argv[4],argv[5],Path(argv[6]).resolve())
    elif len(argv)==3 and argv[1]=="bounds":
        print("true" if evidence_bounds(Path(argv[2])) else "false")
    elif len(argv)==4 and argv[1]=="ld":
        print(json.dumps(verify_ld_byte_equivalence(observed_ld(argv[2]),observed_ld(argv[3])),sort_keys=True))
    else:
        raise ValueError("Unexpected fixture checker arguments")
    return 0


if __name__=="__main__":
    raise SystemExit(main(sys.argv))
