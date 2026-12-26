"""Exact libiconv recipe suffix and bounded FFBuild postprocess projection."""
import hashlib
import os
from pathlib import Path
import re
import stat
import shutil
import archive_compare
import fresh_ffbuild_source_stage as stage

RECIPE_SHA="33d34303613a27ddced7d130f668de5b75d566768bd87738571311d6119ecebf"
UPSTREAM_SHA="99de8aa4f18cd7d8fb90b36ddd040ae6b383b3814a87b693d884e99f12150fc5"
UPSTREAM_BLOB="f1c42bb24252b0ed75576fefec49302c64258cd7"
BLOCK_SHA="dc60156df100514e3a49a33b6475a5c8a63047868cec3bfe55acafddb8e170d4"
FLAGS={
"CFLAGS":"-static-libgcc -static-libstdc++ -I/opt/ffbuild/include -O2 -pipe -D_FORTIFY_SOURCE=2 -fstack-protector-strong",
"CPPFLAGS":"",
"LDFLAGS":"-static-libgcc -static-libstdc++ -L/opt/ffbuild/lib -O2 -pipe -fstack-protector-strong",
}
# Public pinned OCI config observed directly by exact digest. None explicitly
# represents an absent variable, not an arbitrary/unknown value.
IMAGE_MANIFEST_SHA="dab52ef55a953011d2b476462d16ca5948f982fad4f9c4cca2662b441ee6bedf"
IMAGE_CONFIG_SHA="8618bd6ba164ac73f566c1dd08914802943498e20ad1f5cdb33f489891e41f42"
FLAG_BLOCK_SHA="dacc4b6e25625b1aab1a0a340a89134e529a864d582f32eced6132010bc6152e"
STAGE_FLAG="-fno-semantic-interposition"
IMAGE_FLAG_SELECTION={"CFLAGS":FLAGS["CFLAGS"],"CXXFLAGS":FLAGS["CFLAGS"],"LDFLAGS":FLAGS["LDFLAGS"],
                      "CPPFLAGS":None,"STAGE_CFLAGS":STAGE_FLAG,"STAGE_CXXFLAGS":STAGE_FLAG,"STAGE_LDFLAGS":None}
FLAG_NAMES=("CFLAGS","CXXFLAGS","LDFLAGS")
PREFIX="x86_64-w64-mingw32-"
KNOWN_TOOLS={
"gcc":"66ee9def97a7fcda08fe174242c1545163345f518e8d50cc3647807f426f6732",
"ar":"3748831c91c09df4b8767396647aeafc4e30532eb8bc4e791008e3706418435c",
"ranlib":"d3309380f77351873ceed908cede3b8a1f8ab20c44a67c9fd5d071efc61576d0",
"objdump":"5f612c16e1d6522308c3ba8b534969e2b55d6d287dda6862b783497146fe35be",
"strip":"c30f80db57f113f8eff01c6c1d4d3cb1652769a319ff1c5964d84e81f460c552",
}
ARCHIVES=("libcharset.a","libiconv.a")
TARGET_TOOLS=("gcc","g++","ar","ranlib","strip","objdump","ld","nm")
IMAGE_FIELDS={"TARGET":"win64","FFBUILD_PREFIX":"/opt/ffbuild","FFBUILD_TOOLCHAIN":"x86_64-w64-mingw32","FFBUILD_CROSS_PREFIX":PREFIX,
              "VARIANT":"lgpl","ADDINS_STR":""}

def project_flags(image_env,upstream):
    # Authenticate exact original run_stage.sh then reproduce only its six
    # export/append lines (4-9). No source/download/cache/cleanup logic runs.
    postprocess_projection(upstream)
    block=b"".join(upstream.splitlines(keepends=True)[3:9])
    need(len(block)==300 and sha(block)==FLAG_BLOCK_SHA,"stage flag projection mismatch")
    for k,v in IMAGE_FLAG_SELECTION.items():
        need((k not in image_env if v is None else image_env.get(k)==v),"pinned image flag mismatch: "+k)
    for k,v in IMAGE_FIELDS.items():need(image_env.get(k)==v,"pinned image field mismatch: "+k)
    raw={k:image_env[k] for k in FLAG_NAMES}
    stage_flags={"STAGE_"+k:image_env.get("STAGE_"+k) for k in FLAG_NAMES}
    effective={k:raw[k]+(" "+stage_flags["STAGE_"+k] if stage_flags["STAGE_"+k] else "") for k in FLAG_NAMES}
    return {"image_manifest_sha256":IMAGE_MANIFEST_SHA,"image_config_sha256":IMAGE_CONFIG_SHA,
            "upstream_utility_sha256":UPSTREAM_SHA,"stage_flag_projection_sha256":FLAG_BLOCK_SHA,
            "raw_flags":raw,"stage_flags":stage_flags,"effective_flags":effective,"image_cppflags":None,
            "historical_environment_verified":False}

def fixed_target_env(flag_receipt):
    raw=flag_receipt["raw_flags"];stage_flags=flag_receipt["stage_flags"]
    return {**IMAGE_FIELDS,
         "FFBUILD_DESTDIR":"/work/install","FFBUILD_DESTPREFIX":"/work/install/opt/ffbuild",
         "CC":PREFIX+"gcc","CXX":PREFIX+"g++","AR":PREFIX+"ar","RANLIB":PREFIX+"ranlib","STRIP":PREFIX+"strip",
         "LD":PREFIX+"ld","NM":PREFIX+"nm",**flag_receipt["effective_flags"],
         **{"RAW_"+k:v for k,v in raw.items()},**{k:v for k,v in stage_flags.items() if v is not None}}

def need(ok,msg):stage.need(ok,msg)
def sha(b):return hashlib.sha256(b).hexdigest()

def recipe_suffix(raw):
    need(type(raw) is bytes and len(raw)==1352 and sha(raw)==RECIPE_SHA,"exact original recipe mismatch")
    marker=b"    (unset CC CFLAGS GMAKE && ./autogen.sh)\n\n"
    end=b"\n}\n\nffbuild_configure()"
    need(raw.count(marker)==1 and raw.count(end)==1,"exact original segment boundary mismatch")
    segment=raw.split(marker,1)[1].split(end,1)[0]
    need(segment.startswith(b"    local myconf=(\n") and segment.endswith(b'    make install DESTDIR="$FFBUILD_DESTDIR"'),"unexpected target recipe suffix")
    # Original suffix bytes remain intact; the shell function wrapper only
    # supplies the required local array context after separately replayed autogen.
    wrapper=b"#!/bin/bash\nset -ex\nffbuild_target_segment() {\n"+segment+b"\n}\nffbuild_target_segment\n"
    return segment,wrapper

def postprocess_projection(raw):
    need(len(raw)==2201 and sha(raw)==UPSTREAM_SHA and hashlib.sha1(b"blob 2201\0"+raw).hexdigest()==UPSTREAM_BLOB,"exact FFBuild utility mismatch")
    block=b"".join(raw.splitlines(keepends=True)[28:58])
    need(len(block)==1195 and sha(block)==BLOCK_SHA,"postprocess projection mismatch")
    return block

def target_context(r,source,install,image_env,upstream):
    # Apply exact known stage flags only after the original standalone
    # bootstrap proof has passed. The bootstrap Runner environment is unchanged.
    projection=project_flags(image_env,upstream)
    env=fixed_target_env(projection)
    need(str(install)==env["FFBUILD_DESTDIR"],"unexpected install root")
    need("CPPFLAGS" not in r.env and "STAGE_LDFLAGS" not in r.env,"unexpected inherited absent flag")
    r.env.update(env);r.env["PATH"]="/opt/ct-ng/bin:"+r.env["PATH"]
    records=[]
    for tool in TARGET_TOOLS:
        p=shutil.which(PREFIX+tool,path=r.env["PATH"])
        need(p is not None,"missing target tool "+tool)
        path=Path(p).resolve(strict=True);need(path.is_file() and path.parent==Path("/opt/ct-ng/bin"),"unexpected target tool location")
        digest=stage.sha_file(path)
        if tool in KNOWN_TOOLS:need(digest==KNOWN_TOOLS[tool],"cross tool hash mismatch: "+tool)
        version=r.run([str(path),"--version"],source,cap=64*1024).decode().splitlines()[0]
        records.append({"name":PREFIX+tool,"path":str(path),"sha256":digest,"version":version})
    need(r.run([PREFIX+"gcc","-dumpmachine"],source).strip()==b"x86_64-w64-mingw32","target compiler mismatch")
    result={"selected_target_environment":env,"target_tool_records":records,"flag_projection":projection,"historical_environment_verified":False}
    validate_target_context(result,upstream)
    return result


def bounded_text(value,limit,allow_empty=False):
    return type(value) is str and (bool(value) or allow_empty) and len(value.encode("utf-8"))<=limit and all(32<=ord(c)<127 for c in value)


def tool_record(rec,name,path_pattern):
    need(type(rec) is dict and set(rec)=={"name","path","sha256","version"},"exact tool record fields")
    need(rec["name"]==name and type(rec["path"]) is str and re.fullmatch(path_pattern,rec["path"]),"tool identity/path mismatch")
    need(type(rec["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",rec["sha256"]) and bounded_text(rec["version"],512),"tool digest/version mismatch")


def validate_target_context(ctx,upstream):
    need(type(ctx) is dict and set(ctx)=={"selected_target_environment","target_tool_records","flag_projection","historical_environment_verified"}
         and ctx["historical_environment_verified"] is False,"exact target context fields")
    expected_image={**IMAGE_FIELDS,**{k:v for k,v in IMAGE_FLAG_SELECTION.items() if v is not None}}
    projection=project_flags(expected_image,upstream)
    need(ctx["flag_projection"]==projection,"stage flag receipt mismatch")
    env=ctx["selected_target_environment"];expected=fixed_target_env(projection)
    need(type(env) is dict and set(env)==set(expected),"exact target environment fields")
    need(all(type(env[k]) is str and env[k]==v for k,v in expected.items()),"target environment mismatch")
    rows=ctx["target_tool_records"]
    need(type(rows) is list and len(rows)==len(TARGET_TOOLS),"exact target tool count")
    for tool,rec in zip(TARGET_TOOLS,rows):
        name=PREFIX+tool
        # LD may resolve to ld.bfd; verify one local resolved cross-tool path.
        path=re.escape("/opt/ct-ng/bin/"+name)+(r"(?:\.bfd)?" if tool=="ld" else "")
        tool_record(rec,name,path)
        if tool in KNOWN_TOOLS:need(rec["sha256"]==KNOWN_TOOLS[tool],"target tool hash mismatch")
    return ctx


def validate_groff(rec):
    need(type(rec) is dict and set(rec)=={"name","path","sha256","version","prior_inventory_omitted"}
         and rec["prior_inventory_omitted"] is True,"exact extra generator record")
    tool_record({k:v for k,v in rec.items() if k!="prior_inventory_omitted"},"groff",r"/usr/bin/groff")
    need(rec["version"].startswith("GNU groff version "),"expected GNU groff version")
    return rec


def validate_install(root):
    stage.no_symlink_chain(root)
    eligible=[];total=count=0
    def fail(exc):raise exc
    for parent,dirs,files in os.walk(root,followlinks=False,onerror=fail):
        need(count+len(dirs)+len(files)<=1024,"install discovery bound")
        for name in dirs+files:
            p=Path(parent)/name;s=p.lstat();count+=1
            need(stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode) and s.st_nlink==1,"unexpected install symlink/special/hardlink")
            if stat.S_ISREG(s.st_mode):
                total+=s.st_size;need(total<=32*1024**2,"install byte bound")
                need(not name.endswith(".a.strip"),"preexisting strip temporary")
                need(not name.endswith(".dll.a"),"unexpected import archive")
                if name.endswith(".a"):
                    eligible.append(p.relative_to(root).as_posix())
    need(sorted(eligible)==["opt/ffbuild/lib/"+name for name in ARCHIVES],"unexpected eligible install archives")
    need(all(0<(root/"opt/ffbuild/lib"/n).stat().st_size<=8*1024**2 for n in ARCHIVES),"installed archive size bound")

def archive_metadata(r,path,source):
    names=r.run([PREFIX+"ar","t",str(path)],source,cap=128*1024).decode("utf-8",errors="strict").splitlines()
    need(0<len(names)<=1024 and all(n and "/" not in n and "\\" not in n for n in names),"archive member list malformed")
    arch=r.run([PREFIX+"objdump","-f",str(path)],source,cap=1024*1024).decode("utf-8",errors="strict")
    formats=re.findall(r"file format ([^\r\n]+)",arch)
    need(formats==["pe-x86-64"]*len(names),"archive COFF architecture mismatch")
    need(0<path.stat().st_size<=8*1024**2,"archive bound")
    raw=path.read_bytes();digest=sha(raw)
    parsed=archive_compare.parse_archive(raw,digest)
    need([m["name"] for m in parsed["members"]]==names,"strict archive parser mismatch")
    return {"bytes":len(raw),"sha256":digest,"ordered_members":names,"coff_amd64_count":len(names)}


# Observation-only wrappers around the exact original outer script block.
# They leave tool exit codes intact and never replace a tool or its input.
# The original block decides to replace only if strip and ranlib succeeded
# and the temporary file shrank; the trace binds those actual bytes.
TRACE_WRAPPER = b"""#!/bin/bash
set -ex
trace=/work/scratch/postprocess-trace.tsv
test ! -e "$trace"
: > "$trace"
function rf_observe_tool() {
    local kind="$1"; shift
    local p name before after before_bytes after_bytes rc=0
    if [[ "$kind" == strip ]]; then
        [[ $# == 3 && "$1" == --strip-unneeded && "$2" == --strip-debug ]] || return 125
        p="$3"
    else
        [[ "$kind" == ranlib && $# == 1 ]] || return 125
        p="$1"
    fi
    case "$p" in
      /work/install/opt/ffbuild/lib/libiconv.a.strip) name=libiconv.a ;;
      /work/install/opt/ffbuild/lib/libcharset.a.strip) name=libcharset.a ;;
      *) return 125 ;;
    esac
    [[ -f "$p" && ! -L "$p" ]] || return 125
    before=$(sha256sum -- "$p") || return 125
    before=${before%% *}
    before_bytes=$(stat -c %s -- "$p") || return 125
    command "/opt/ct-ng/bin/x86_64-w64-mingw32-$kind" "$@" || rc=$?
    [[ -f "$p" && ! -L "$p" ]] || return 125
    after=$(sha256sum -- "$p") || return 125
    after=${after%% *}
    after_bytes=$(stat -c %s -- "$p") || return 125
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$kind" "$rc" "$before_bytes" "$before" "$after_bytes" "$after" >> "$trace" || return 125
    return "$rc"
}
function x86_64-w64-mingw32-strip() {
    if [[ $# == 1 && "$1" == --version ]]; then
        command /opt/ct-ng/bin/x86_64-w64-mingw32-strip "$@"
    else
        rf_observe_tool strip "$@"
    fi
}
function x86_64-w64-mingw32-ranlib() {
    rf_observe_tool ranlib "$@"
}
"""

def observed_projection(raw):
    return TRACE_WRAPPER+postprocess_projection(raw)

def parse_trace(raw):
    need(type(raw) is bytes and 0<len(raw)<=8192 and raw.endswith(b"\n"),"postprocess trace cap")
    rows=[]
    for line in raw.decode("ascii").splitlines():
        fields=line.split("\t")
        need(len(fields)==7,"postprocess trace fields")
        n,kind,rc,bs,bh,asize,ah=fields
        need(n in ARCHIVES and kind in ("strip","ranlib") and re.fullmatch("(0|[1-9][0-9]{0,2})",rc)
             and int(rc)<=255 and re.fullmatch("[1-9][0-9]{0,7}",bs) and re.fullmatch("[1-9][0-9]{0,7}",asize)
             and int(bs)<=8*1024**2 and int(asize)<=8*1024**2 and re.fullmatch("[0-9a-f]{64}",bh)
             and re.fullmatch("[0-9a-f]{64}",ah),"postprocess trace identity")
        rows.append({"archive":n,"tool":kind,"exit_code":int(rc),
                     "before":{"bytes":int(bs),"sha256":bh},"after":{"bytes":int(asize),"sha256":ah}})
    need(2<=len(rows)<=4,"postprocess trace count")
    return rows

def trace_material(rows):
    need(type(rows) is list and 2<=len(rows)<=4,"postprocess record count")
    raw=b""
    for r in rows:
        need(type(r) is dict and set(r)=={"archive","tool","exit_code","before","after"} and type(r["exit_code"]) is int,"tool record fields")
        for k in ("before","after"):
            need(type(r[k]) is dict and set(r[k])=={"bytes","sha256"} and type(r[k]["bytes"]) is int,"tool record hash fields")
        raw+=("\t".join([r["archive"],r["tool"],str(r["exit_code"]),str(r["before"]["bytes"]),r["before"]["sha256"],
                         str(r["after"]["bytes"]),r["after"]["sha256"]])+"\n").encode("ascii")
    need(parse_trace(raw)==rows,"noncanonical tool record")
    return raw

def postprocess_observations(rows,archives):
    trace_material(rows)
    need(set(archives)==set(ARCHIVES),"archive observation set")
    result={}
    order=[r["archive"] for i,r in enumerate(rows) if i==0 or r["archive"]!=rows[i-1]["archive"]]
    need(len(order)==2 and set(order)==set(ARCHIVES),"noncontiguous archive tool trace")
    # Original find order is not assumed. Within each archive, only the
    # exact strip -> optional ranlib chain and original bytes may be kept.
    for n in ARCHIVES:
        pair=[r for r in rows if r["archive"]==n]
        raw={k:archives[n]["raw"][k] for k in ("bytes","sha256")}
        post={k:archives[n]["postprocess"][k] for k in ("bytes","sha256")}
        need(pair and pair[0]["tool"]=="strip" and pair[0]["before"]==raw,"strip input does not match raw archive")
        first=pair[0]
        if first["exit_code"]!=0:
            need(len(pair)==1 and post==raw,"strip failure fallback mismatch")
            status="STRIP_FAILED_RAW_KEPT"
        else:
            need(len(pair)==2 and pair[1]["tool"]=="ranlib" and pair[1]["before"]==first["after"],"ranlib input chain mismatch")
            last=pair[1]
            if last["exit_code"]!=0:
                need(post==raw,"ranlib failure fallback mismatch");status="RANLIB_FAILED_RAW_KEPT"
            elif last["after"]["bytes"]<raw["bytes"]:
                need(post==last["after"],"shrunken output does not match actual ranlib output")
                status="STRIP_RANLIB_SUCCEEDED_SHRUNK_OUTPUT_OBSERVED"
            else:
                need(post==raw,"nonshrinking fallback mismatch")
                status="STRIP_RANLIB_SUCCEEDED_RAW_KEPT"
        result[n]={"status":status,"strip_exit_code":first["exit_code"],
                   "ranlib_exit_code":pair[1]["exit_code"] if len(pair)==2 else None,
                   "raw_post_link_semantic_equivalence_verified":False,"postprocess_promotion_authorized":False}
    return result
