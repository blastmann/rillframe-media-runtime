"""Ordinary compiler-runtime license texts and same-image linked material probe.

Exact version matches are not an OCI build-source/relink or legal conclusion.
"""
from pathlib import PurePosixPath
import re

GCC_COMMIT="78d4ac73dd391005b895a6148cd9831e28e1208b"
# The pinned cross profile starts with MinGW 14. The reviewed 10-mingw
# recipe installs headers, CRT and winpthreads from this exact overlay.
BASE_MINGW_COMMIT="9b3dd0125792fe94d16cacdc596dbd42fca1b369"
MINGW_COMMIT="fa932e4a585d459b0bb63ffae29fd74b8a67a24a"
GCC_REPO="https://github.com/gcc-mirror/gcc"
MINGW_REPO="https://github.com/mingw-w64/mingw-w64"
GCC_VERSION="16.2.0"
BASE_MINGW_VERSION="14.0.0"
MINGW_VERSION="15.0.0"
TARGET="x86_64-w64-mingw32"
ROOT="toolchain-notices/"
PROBE=ROOT+"same-image.json"
PINS={
    "gcc/COPYING3":(GCC_REPO,GCC_COMMIT,"COPYING3","94a9ed024d3859793618152ea559a168bbcbb5e2"),
    "gcc/COPYING3.LIB":(GCC_REPO,GCC_COMMIT,"COPYING3.LIB","fc8a5de7edf437cdc98a216370faf7c757279bcb"),
    "gcc/COPYING.RUNTIME":(GCC_REPO,GCC_COMMIT,"COPYING.RUNTIME","e1b3c69c179dfaff5744ea4bf853e6b0d90c9ef9"),
    "mingw/AUTHORS":(MINGW_REPO,MINGW_COMMIT,"AUTHORS","4b40f2beb3cac255a09ff12616c22aa89aa9d80f"),
    "mingw/COPYING":(MINGW_REPO,MINGW_COMMIT,"COPYING","28fa9514c036c2ae6a545fc9fe75c37baecf596d"),
    "mingw/COPYING.MinGW-w64-runtime.txt":(MINGW_REPO,MINGW_COMMIT,"COPYING.MinGW-w64-runtime/COPYING.MinGW-w64-runtime.txt","776d5f1034240f6dae0ce59d592f9c6f4ad29e7d"),
    "mingw/COPYING.MinGW-w64.txt":(MINGW_REPO,MINGW_COMMIT,"COPYING.MinGW-w64/COPYING.MinGW-w64.txt","decbf46bde9d87a0c2250fe33ece1b7e0724ee6e"),
}

# Fixed output: five identity lines and one digest/size per actual linked input.
# Paths are used only in an argv passed into the exact fresh image and never
# exported in the receipt. Resolve and confine each before hashing.
SCRIPT=r"""
set -euo pipefail
echo "$("$CC" -dumpfullversion -dumpversion)"
echo "$("$CC" -dumpmachine)"
printf '#include <_mingw.h>\n' | "$CC" -dM -E - | grep -E '^#define __MINGW64_VERSION_(MAJOR|MINOR|BUGFIX) [0-9]+$' | sort
for p; do
    test "$(realpath -e -- "$p")" = "$p"
    case "$p" in /opt/ct-ng/*) ;; *) exit 1;; esac
    test -f "$p"
    printf '%s %s\n' "$(stat -c %s -- "$p")" "$(sha256sum -- "$p" | cut -d ' ' -f 1)"
done
"""

def need(ok, reason):
    if not ok:raise ValueError(reason)

def linked_rows(material):
    rows=sorted((r for r in material["materials"] if r["domain"]=="cross_toolchain"),key=lambda r:r["path"])
    need(0<len(rows)<=256 and len({r["path"] for r in rows})==len(rows),"toolchain observed input count")
    for row in rows:
        path=PurePosixPath(row["path"])
        need(path.is_absolute() and path.is_relative_to("/opt/ct-ng") and ".." not in path.parts
             and re.fullmatch(r"/opt/ct-ng/[A-Za-z0-9_.+/-]+",row["path"])
             and re.fullmatch("[0-9a-f]{64}",row["sha256"]) and type(row["bytes"]) is int and row["bytes"]>0,
             "toolchain input identity")
    return rows

def verify_probe(raw,material):
    rows=linked_rows(material)
    need(len(raw)<=128*1024,"toolchain probe cap")
    lines=raw.decode("ascii").splitlines()
    expected=[GCC_VERSION,TARGET,"#define __MINGW64_VERSION_BUGFIX 0","#define __MINGW64_VERSION_MAJOR 15","#define __MINGW64_VERSION_MINOR 0"]
    need(lines[:5]==expected and len(lines)==5+len(rows),"toolchain release version/target mismatch")
    selected=[]
    for line,row in zip(lines[5:],rows):
        need(line==f'{row["bytes"]} {row["sha256"]}',"same-image linked runtime/toolchain input mismatch")
        selected.append({"name":PurePosixPath(row["path"]).name,"bytes":row["bytes"],"sha256":row["sha256"],
                         "selected_member_records":row["selected_member_records"],"load_records":row["load_records"]})
    names={row["name"] for row in selected}
    need({"libgcc.a","libmingw32.a","libmingwex.a"}<=names,"expected GCC/MinGW linked runtime inputs missing")
    return {"schema":"windows-toolchain-version-notice-v1","gcc_version":GCC_VERSION,"target":TARGET,
            "mingw_version":MINGW_VERSION,"linked_toolchain_inputs":selected,
            "public_release_source_locators":[{"name":"GCC","source":GCC_REPO+"/tree/"+GCC_COMMIT},
             {"name":"MinGW-w64 overlay","source":MINGW_REPO+"/tree/"+MINGW_COMMIT},
             {"name":"MinGW-w64 base profile","source":MINGW_REPO+"/tree/"+BASE_MINGW_COMMIT}],
            "mingw_base_profile_version":BASE_MINGW_VERSION,
            "exact_base_build_source_verified":False,"runtime_exception_eligibility_verified":False,
            "complete_corresponding_source_verified":False,"release_authorized":False}

def notice_rows(root):
    import hashlib
    output={}
    for name,(repo,commit,path,oid) in PINS.items():
        raw=(root/name).read_bytes()
        need(0<len(raw)<=128*1024 and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==oid,
             "exact public toolchain license text changed")
        output[name]={"source":repo+"/blob/"+commit+"/"+path,"git_blob":oid,"sha256":hashlib.sha256(raw).hexdigest(),"bytes":len(raw)}
        if repo==MINGW_REPO:
            # Both exact upstream trees contain these identical notice blobs.
            output[name]["base_profile_source"]=repo+"/blob/"+BASE_MINGW_COMMIT+"/"+path
    return output
