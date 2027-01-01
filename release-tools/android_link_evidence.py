"""Pure Android link evidence byte/structure validator; no execution or release authority.

The caller must independently bind expected to reviewed candidate/SDK/source evidence.
This module never executes a linker, interprets response commands, extracts archives,
or certifies that a capture/selection/replay actually occurred.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile
from contextlib import contextmanager

ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")
BUILT = ("avcodec", "avdevice", "avfilter", "avformat", "avutil", "swresample", "swscale", "mpv", "player")
LINKS = {f"lib/{a}/lib{n}.so" for a in ABIS for n in BUILT}
SDK = {f"lib/{a}/libc++_shared.so" for a in ABIS}
GROUPS = set("mpv-android gas-preprocessor dav1d ffmpeg freetype2 libass libplacebo mpv mbedtls fribidi harfbuzz unibreak libxml2 fontconfig lua curl".split())
TOOLS = {"clang", "ld.lld", "llvm-readelf", "llvm-strip"}
MIB = 1024 * 1024
CAPS = {"argv.json": 4*MIB, "link.map": 128*MIB, "why-extract.txt": 64*MIB,
        "trace.txt": 64*MIB, "reproduce.tar": 1024*MIB, "before-strip.so": 256*MIB,
        "relink.so": 256*MIB, "after-strip.so": 256*MIB, "relink-response.txt": 16*MIB,
        "relocation.json": MIB, "strip-argv.json": MIB}
NEGATIVE = {"actualLinkClosureVerified": False, "actualReplayExecutionVerified": False,
            "relinkVerified": False, "fullCorrespondingSourceVerified": False,
            "noticeCompletenessVerified": False, "distributionRightsReviewed": False,
            "retentionAuthorized": False, "releaseAuthorized": False,
            "consumerLockUpdateAuthorized": False}
TOTAL_CAP = 16*1024*MIB

def need(ok, code):
    if not ok:
        raise ValueError(code)

def exact(row, keys):
    need(type(row) is dict and set(row) == set(keys), "exact evidence fields")

def pin(value, n=64):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % n, value) is not None

def strict_json(raw):
    need(type(raw) is bytes and 0 < len(raw) <= 32*MIB, "bounded receipt")
    def unique(rows):
        out = {}
        for k, v in rows:
            need(k not in out, "duplicate receipt key")
            out[k] = v
        return out
    def invalid(_):
        raise ValueError("nonfinite JSON")
    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=unique, parse_constant=invalid)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(row):
    return json.dumps(row, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")

def meta(row, cap, *, empty=False):
    exact(row, {"bytes", "sha256"})
    need(type(row["bytes"]) is int and (0 if empty else 1) <= row["bytes"] <= cap and pin(row["sha256"]), "bounded byte identity")
    return row

def safe_name(name):
    need(type(name) is str and 0 < len(name) <= 2048 and not any(c in name for c in ("\\", ":", "\x00")) and all(32 <= ord(c) < 127 for c in name), "unsafe evidence name")
    parts = name.split("/")
    need(len(parts) <= 128 and all(p not in ("", ".", "..") and p[-1] not in (" ", ".") for p in parts), "unsafe evidence path")
    return parts

def ident(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_mode, s.st_nlink)

def plain(p, directory=False):
    s = p.lstat()
    need((stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1) and
         not stat.S_ISLNK(s.st_mode) and not getattr(s, "st_file_attributes", 0) & 0x400, "ordinary held path")
    return s

def read_hash(f, count):
    h = hashlib.sha256()
    while count:
        data = f.read(min(count, MIB))
        need(bool(data), "truncated evidence")
        h.update(data)
        count -= len(data)
    return h.hexdigest()

@contextmanager
def held(root, name, row, cap):
    meta(row, cap)
    p = root.joinpath(*safe_name(name))
    need(p.resolve(strict=True) == p, "noncanonical evidence")
    for par in p.parents:
        plain(par, True)
    before = plain(p)
    need(before.st_size == row["bytes"], "evidence size changed")
    fd = os.open(p, os.O_RDONLY | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_BINARY",0) | getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd, "rb") as f:
        need(ident(os.fstat(f.fileno())) == ident(before), "evidence identity changed")
        need(read_hash(f, before.st_size) == row["sha256"] and not f.read(1), "evidence hash changed")
        f.seek(0)
        yield f
        need(ident(os.fstat(f.fileno())) == ident(before) == ident(plain(p)), "evidence identity changed")

def binary_shape(f, name):
    machine={"arm64-v8a":183,"armeabi-v7a":40,"x86_64":62}[name.split("/")[1]]
    cls=1 if machine==40 else 2
    raw=f.read(20)
    need(len(raw)==20 and raw[:7]==b"\x7fELF"+bytes([cls,1,1]) and
         raw[16:20]==bytes([3,0,machine,0]),"wrong raw binary role/ABI")

def tree_scope(root):
    expected={"links/"+name+"/"+leaf for name in LINKS for leaf in CAPS}|{"sdk/"+name for name in SDK}
    directories=set()
    for name in expected:
        parts=name.split("/")
        directories.update("/".join(parts[:i]) for i in range(1,len(parts)))
    seen=set()
    for dirpath,children,files in os.walk(root,followlinks=False):
        here=Path(dirpath)
        need(len(seen)<=len(expected)+len(directories),"evidence directory bound")
        for child in children:
            p=here/child;n=p.relative_to(root).as_posix();need(n in directories and n not in seen,"unexpected evidence directory")
            plain(p,True);seen.add(n)
        for leaf in files:
            p=here/leaf;n=p.relative_to(root).as_posix();need(n in expected and n not in seen,"unexpected evidence file")
            plain(p);seen.add(n)
    need(seen==expected|directories,"incomplete evidence tree")

def subject_check(s):
    exact(s, {"profile", "recipeHead", "recipeTree", "candidateArtifactSha256", "sourceReceiptSha256",
              "noticeReceiptSha256", "toolchainReceiptSha256", "ndkVersion", "mesonVersion", "androidApi",
              "sourceGroups", "tools", "sdkComponents", "runtimeLibraries", "sdkPrebuilt"})
    need(s["profile"] in ("gpl", "lgpl-experimental") and pin(s["recipeHead"],40) and pin(s["recipeTree"],40) and
         all(pin(s[k]) for k in ("candidateArtifactSha256","sourceReceiptSha256","noticeReceiptSha256","toolchainReceiptSha256")), "exact candidate subject")
    need(s["ndkVersion"]=="30.0.16248370" and s["mesonVersion"]=="1.12.1" and type(s["androidApi"]) is int and s["androidApi"]==23, "exact toolchain scope")
    exact(s["sourceGroups"], GROUPS)
    for g in s["sourceGroups"].values():
        exact(g, {"archiveSha256","inventorySha256","noticeEvidenceSha256"})
        need(all(pin(v) for v in g.values()), "source group identity")
    exact(s["tools"],TOOLS)
    for value in s["tools"].values():meta(value,512*MIB)
    components=s["sdkComponents"]
    need(type(components) is dict and 1 <= len(components) <= 64 and "libcxx" in components, "SDK components")
    for k,v in components.items():
        need(re.fullmatch(r"[a-z0-9-]{1,64}",k), "SDK component name")
        exact(v,{"provenanceSha256","noticeSha256"})
        need(all(pin(x) for x in v.values()), "SDK source/notice identity")
    exact(s["runtimeLibraries"],LINKS|SDK);exact(s["sdkPrebuilt"],SDK)
    for name,value in s["runtimeLibraries"].items():meta(value,256*MIB)
    for name, value in s["sdkPrebuilt"].items():
        need(meta(value,256*MIB)==s["runtimeLibraries"][name], "SDK prebuilt mismatch")

def origin_check(origin, subject):
    exact(origin, {"kind","id","evidenceSha256"})
    group = subject["sourceGroups"] if origin["kind"]=="source" else subject["sdkComponents"] if origin["kind"]=="sdk" else {}
    need(type(origin["id"]) is str and origin["id"] in group and origin["evidenceSha256"]==digest(canonical(group[origin["id"]])), "unbound link input source/SDK")

def ar_inventory(f, size):
    """Ordinary GNU/BSD ar members, offsets distinguish duplicate member names."""
    need(f.read(8)==b"!<arch>\n", "not ordinary archive (thin denied)")
    offset=8; names=None; result={}; count=0
    while offset<size:
        count+=1;need(count<=100000 and size-offset>=60,"archive member bound")
        hdr=f.read(60);need(len(hdr)==60 and hdr[-2:]==b"`\n","archive header")
        label=hdr[:16].decode("ascii").rstrip()
        length=hdr[48:58].decode("ascii").strip();need(length.isdecimal(),"archive member size")
        length=int(length);start=offset+60;need(start+length+(length%2)<=size,"archive member extent")
        if label=="//":
            need(names is None and length<=8*MIB,"archive name table")
            names=f.read(length);need(len(names)==length,"archive name table truncated")
        elif label in ("/","/SYM64/","__.SYMDEF","__.SYMDEF SORTED"):
            read_hash(f,length)
        else:
            body=length
            if label.startswith("#1/"):
                n=label[3:];need(n.isdecimal() and 0<int(n)<=min(length,2048),"BSD ar name")
                n=int(n);label=f.read(n).rstrip(b"\x00").decode("ascii");body-=n
            elif label.startswith("/"):
                n=label[1:];need(n.isdecimal() and names is not None and int(n)<len(names),"GNU ar name index")
                n=int(n);need(n==0 or names[n-1:n]==b"\n","GNU ar name boundary")
                end=names.find(b"/\n",n);need(end>n,"GNU ar name end");label=names[n:end].decode("ascii")
            else:
                label=label.removesuffix("/")
            if label in ("__.SYMDEF","__.SYMDEF SORTED","__.SYMDEF_64","__.SYMDEF_64 SORTED"):
                read_hash(f,body)
            else:
                safe_name(label)
                result[offset]={"name":label,"bytes":body,"sha256":read_hash(f,body)}
        if length%2:need(f.read(1)==b"\n","archive pad")
        offset=start+length+(length%2)
    need(offset==size and bool(result),"archive closure")
    return result

def tar_preflight(f):
    # tarfile processes extension records before yielding a TarInfo. Bound
    # these raw blocks first so PAX/sparse/long-name metadata cannot induce
    # an unbounded allocation or hide a second logical archive.
    size=f.seek(0,os.SEEK_END);f.seek(0);need(0<size<=1024*MIB and size%512==0,"ordinary reproduce TAR size")
    offset=0;count=0;pending=None;logical_rows=[]
    while offset<size:
        f.seek(offset);header=f.read(512)
        need(len(header)==512,"truncated TAR header")
        if header==bytes(512):
            need(pending is None and offset+1024<=size and f.read(512)==bytes(512),"TAR end marker")
            while f.tell()<size:
                b=f.read(min(MIB,size-f.tell()));need(bool(b) and not any(b),"unexpected trailing TAR bytes")
            f.seek(0);return logical_rows
        count+=1;need(count<=60000,"TAR raw header bound")
        info=tarfile.TarInfo.frombuf(header,"utf-8","strict")
        length=info.size;end=offset+512+((length+511)//512)*512
        need(type(length) is int and 0<=length<=512*MIB and offset+512<=end<=size,"TAR raw member extent")
        if info.type==tarfile.GNUTYPE_LONGNAME:
            need(pending is None and info.name=="././@LongLink" and 1<length<=2049,"unexpected/big TAR long name")
            raw=f.read(length);need(raw.endswith(b"\x00") and b"\x00" not in raw[:-1],"TAR long name termination")
            pending=raw[:-1].decode("utf-8","strict");safe_name(pending.rstrip("/"))
        else:
            need(info.type in (tarfile.REGTYPE,tarfile.AREGTYPE,tarfile.DIRTYPE),"unsupported raw TAR metadata/member")
            logical=pending if pending is not None else info.name
            logical=logical.rstrip("/") if info.type==tarfile.DIRTYPE else logical
            safe_name(logical)
            need(info.type!=tarfile.DIRTYPE or length==0,"TAR directory bytes")
            logical_rows.append((logical,info.type,length))
            need(len(logical_rows)<=30000,"TAR logical member bound")
            pending=None
        pad=end-(offset+512+length)
        if pad:
            f.seek(offset+512+length);padding=f.read(pad)
            need(len(padding)==pad and not any(padding),"nonzero TAR member padding")
        offset=end
    raise ValueError("missing TAR end marker")

def reproduce(f, members, subject):
    raw_rows=tar_preflight(f);logical_rows=[]
    need(type(members) is dict and 3 <= len(members) <= 30000, "reproduce inventory bound")
    seen=set(); regular=set(); directories=set(); total=0
    with tarfile.open(fileobj=f, mode="r:") as archive:
        for item in archive:
            name=item.name;parts=safe_name(name)
            logical_rows.append((name,item.type,item.size))
            need(parts[0]=="reproduce" and name not in seen and len(seen)<30000,"duplicate/out-of-scope reproduce member")
            seen.add(name)
            if item.isdir():
                need(item.size==0,"directory payload");directories.add(name);continue
            need(item.type in (tarfile.REGTYPE,tarfile.AREGTYPE) and not item.issparse() and not item.linkname and name in members,"nonordinary/unexpected reproduce entry")
            regular.add(name);entry=members[name];exact(entry,{"meta","kind","origin","archiveMembers"})
            identrow=meta(entry["meta"],512*MIB,empty=False)
            need(item.size==identrow["bytes"],"reproduce input size")
            total+=item.size;need(total<=1024*MIB,"reproduce member aggregate")
            with archive.extractfile(item) as data:
                need(read_hash(data,item.size)==identrow["sha256"],"reproduce input hash")
                data.seek(0)
                kind=entry["kind"]
                if name in ("reproduce/response.txt","reproduce/version.txt"):
                    need(kind=="linker-metadata" and entry["origin"] is None and entry["archiveMembers"]==[],"reproduce metadata role")
                else:
                    need(kind in ("archive","object","shared","linker-script"),"reproduce input kind")
                    origin_check(entry["origin"],subject)
                    if kind=="archive":
                        actual=ar_inventory(data,item.size);rows=entry["archiveMembers"]
                        need(type(rows) is list and len(rows)==len(actual),"archive member census")
                        offsets=set()
                        for r in rows:
                            exact(r,{"offset","name","bytes","sha256","disposition"})
                            off=r["offset"];need(type(off) is int and off in actual and off not in offsets,"archive member offset")
                            need({"name":r["name"],"bytes":r["bytes"],"sha256":r["sha256"]}==actual[off] and type(r["bytes"]) is int and r["disposition"] in ("selected","discarded","whole-archive"),"archive member bytes/disposition")
                            offsets.add(off)
                    else:
                        need(entry["archiveMembers"]==[],"nonarchive member attribution")
                        magic=data.read(4)
                        if kind=="linker-script":
                            need(item.size<=MIB,"linker-script cap")
                            data.seek(0);text=data.read(item.size).decode("utf-8","strict")
                            need(not any(ord(c)<32 and c not in "\t\r\n" for c in text),"linker-script not text")
                        else:
                            need((kind=="shared" and magic==b"\x7fELF") or (kind=="object" and magic in (b"\x7fELF",b"BC\xc0\xde",b"\xde\xc0\x17\x0b")),"unexpected raw linker input type")
    need(raw_rows==logical_rows,"raw/decoded TAR census mismatch")
    need(regular==set(members) and {"reproduce/response.txt","reproduce/version.txt"}<=regular,"missing reproduce members")
    for name in seen:
        parts=name.split("/")
        need(not any("/".join(parts[:i]) in regular for i in range(1,len(parts))),"reproduce file parent alias")
    need(len({name.casefold() for name in seen})==len(seen),"reproduce name alias")
    return digest(canonical(members))

def validate(raw, root, *, expected_subject):
    """Verify closed schema + actual stored bytes, NOT the asserted execution/rights.

    expected_subject is the independently reviewed candidate identity, never
    derived from raw. A future native owner must prove actual capture/selection,
    exact response relocation, process, SDK provenance and retention separately.
    """
    subject_check(expected_subject);r=strict_json(raw)
    exact(r,{"schema","subject","links","sdkPrebuilt","claims"})
    need(r["schema"]=="android-link-evidence-observation-v1" and canonical(r["subject"])==canonical(expected_subject),"wrong candidate/source/tool/profile identity")
    need(canonical(r["claims"])==canonical(NEGATIVE),"unsupported actual/release claims")
    root=Path(root)
    need(root.is_absolute() and (os.name!="nt" or re.fullmatch(r"[A-Za-z]:",root.drive)) and root.resolve(strict=True)==root,"ordinary local evidence root")
    for p in (root,*root.parents):plain(p,True)
    exact(r["links"],LINKS);exact(r["sdkPrebuilt"],SDK);tree_scope(root);total=0
    for name,row in sorted(r["links"].items()):
        exact(row,{"files","reproduceMembers","relink","strip"})
        files=row["files"];exact(files,CAPS)
        exact(row["relink"],{"linkerSha256","originalResponseSha256","inputInventorySha256","relinkResponseSha256","relocationSha256"})
        exact(row["strip"],{"toolSha256","inputSha256","outputSha256","argvSha256"})
        for leaf,cap in CAPS.items():
            total+=meta(files[leaf],cap)["bytes"];need(total<=TOTAL_CAP,"evidence aggregate cap")
            with held(root,"links/"+name+"/"+leaf,files[leaf],cap) as f:
                if leaf=="reproduce.tar":inventory=reproduce(f,row["reproduceMembers"],expected_subject)
                elif leaf.endswith(".so"):binary_shape(f,name)
        need(files["before-strip.so"]==files["relink.so"],"raw clean relink bytes differ")
        need(files["after-strip.so"]==expected_subject["runtimeLibraries"][name],"shipped binary identity differs")
        need(row["relink"]=={"linkerSha256":expected_subject["tools"]["ld.lld"]["sha256"],
             "originalResponseSha256":row["reproduceMembers"]["reproduce/response.txt"]["meta"]["sha256"],
             "inputInventorySha256":inventory,"relinkResponseSha256":files["relink-response.txt"]["sha256"],
             "relocationSha256":files["relocation.json"]["sha256"]},"relink identity differs")
        need(row["strip"]=={"toolSha256":expected_subject["tools"]["llvm-strip"]["sha256"],
             "inputSha256":files["before-strip.so"]["sha256"],"outputSha256":files["after-strip.so"]["sha256"],
             "argvSha256":files["strip-argv.json"]["sha256"]},"strip identity differs")
    for name,row in sorted(r["sdkPrebuilt"].items()):
        exact(row,{"component","binary"})
        need(row["component"]=="libcxx" and row["binary"]==expected_subject["sdkPrebuilt"][name],"SDK prebuilt attribution/bytes")
        total+=meta(row["binary"],256*MIB)["bytes"];need(total<=TOTAL_CAP,"evidence aggregate cap")
        with held(root,"sdk/"+name,row["binary"],256*MIB) as f:binary_shape(f,name)
    return {"schema":"android-link-evidence-structure-v1","linkedRoles":len(LINKS),"sdkPrebuiltRoles":len(SDK),
            "receiptSha256":digest(raw),"storedBytesAndStructureVerified":True,"selectionLabelsIndependentlyVerified":False,
            "responseRelocationIndependentlyVerified":False,**NEGATIVE}