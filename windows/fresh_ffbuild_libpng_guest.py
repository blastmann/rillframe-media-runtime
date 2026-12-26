"""Fresh same-run libpng recipe in isolated guest; no target execution/release."""
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import time

import archive_compare
import link_evidence
from collections import Counter
import fresh_ffbuild_source_stage as stage
import fresh_ffbuild_source_consumer as intake
import fresh_ffbuild_prefix_bundle as prefix
import fresh_ffbuild_iconv_guest as existing_guest
import fresh_ffbuild_iconv_recipe as target_recipe

RECIPE_SHA="7535392dee42f8f6fa68031a349598681a8277c34c93f85772bee5ad44f7d5b9"
VERSION="1.8.0.git"
INSTALL=Path("/work/install/opt/ffbuild")
PNG_ARCHIVE="/work/install/opt/ffbuild/lib/libpng18.a"
Z_ARCHIVE="/opt/ffbuild/lib/libz.a"
CANONICAL={"include/libpng18/png.h":"png.h","include/libpng18/pngconf.h":"pngconf.h",
           "include/libpng18/pnglibconf.h":"pnglibconf.h","lib/libpng18.a":"raw-libpng18.a",
           "lib/pkgconfig/libpng18.pc":"libpng18.pc"}
ALIASES={"include/png.h":"libpng18/png.h","include/pngconf.h":"libpng18/pngconf.h","include/pnglibconf.h":"libpng18/pnglibconf.h",
         "lib/libpng.a":"libpng18.a","lib/libpng.la":"libpng18.la","lib/pkgconfig/libpng.pc":"libpng18.pc","bin/libpng-config":"libpng18-config"}
OUTPUT_LIMITS={"png.h":512*1024,"pngconf.h":512*1024,"pnglibconf.h":512*1024,"raw-libpng18.a":8*1024**2,
               "libpng18.pc":64*1024,"probe-link.map":4*1024**2,"probe-link.trace":256*1024,
               "component-guest.json":256*1024}
TOOL_NAMES=("autoreconf","autoconf","autoheader","automake","aclocal","libtoolize","make","m4","perl","bash","pkg-config")
PROBE=b"""#include <png.h>
#include <zlib.h>
int main(void) {
  png_structp p = png_create_read_struct(PNG_LIBPNG_VER_STRING, 0, 0, 0);
  if (p) png_destroy_read_struct(&p, 0, 0);
  return zlibVersion() ? 0 : 1;
}
"""
NEGATIVE=("source_assembly_verified","all_required_inputs_verified","actual_complete_toolchain_source_verified",
          "actual_link_closure_verified","notice_completeness_verified","relink_verified","release_authorized",
          "development_prefix_promotion_authorized","target_execution_performed","opaque_ffbuild_inputs_replaced")
def need(ok,msg):stage.need(ok,msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(o):return stage.manifest.canonical_json(o)
def material(b):return {"bytes":len(b),"sha256":sha(b)}

def read(path,cap):
    s=path.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=cap,"bounded guest regular evidence")
    witness=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        need(witness(os.fstat(fd))==witness(s),"guest evidence replaced")
        with os.fdopen(fd,"rb",closefd=False) as f:b=f.read(cap+1)
        need(len(b)==s.st_size and witness(os.fstat(fd))==witness(path.lstat())==witness(s),"guest evidence changed")
        return b
    finally:os.close(fd)

def prefix_mount(raw,root,expected,*,base=False):
    need(type(raw) is str and len(raw)<=4*1024**2,"mount table cap")
    rows=[]
    for line in raw.splitlines():
        f=line.split();need(len(f)>=10,"invalid mount table row")
        if f[4]=="/opt/ffbuild":
            need("ro" in f[5].split(",") and f[0].isdigit() and 0<int(f[0])<2**31,"prefix mount not readonly")
            rows.append(int(f[0]))
        elif f[4].startswith("/opt/ffbuild/"):raise ValueError("nested prefix mount")
    need(len(rows)==1,"exact dependency mount absent")
    witness=prefix.verify_materialized(root,expected)
    need((expected["schema"],expected["components"])==(("fresh-ffbuild-merged-base-prefix-v1",["libiconv","zlib"]) if base else ("fresh-ffbuild-zlib-dependency-prefix-v1",["zlib"])),"nonempty exact component dependency required")
    return {"mount_id":rows[0],"mount_target":"/opt/ffbuild","guest_readonly_mount_observed":True,"prefix_witness":witness}

def mount_observation(expected):
    with Path("/proc/self/mountinfo").open("r",encoding="utf-8") as f:raw=f.read(4*1024**2+1)
    return prefix_mount(raw,Path("/opt/ffbuild"),expected)

def dependency_identity(d,p,digest,stage_digest,stage_revision):
    need(type(p) is dict and set(p)=={"schema","identity","components","files","readonly_mount_verified","downstream_component_link_proof_verified","release_authorized"} and
         p["schema"]=="fresh-ffbuild-zlib-dependency-prefix-v1" and p["components"]==["zlib"] and
         all(p[k] is False for k in ("readonly_mount_verified","downstream_component_link_proof_verified","release_authorized")),"exact dependency manifest fields")
    fields={"schema","zlib_artifact_id","zlib_artifact_sha256","zlib_candidate_receipt_sha256","zlib_development_prefix_sha256",
            "source_group","source_artifact_id","source_artifact_sha256","stage_manifest_sha256","raw_zlib_archive_sha256",
            "same_run_dependency_intake_verified","actual_libpng_mount_verified","libpng_build_performed","actual_link_closure_verified",
            "release_authorized","materialized_prefix_manifest_sha256"}
    need(type(d) is dict and set(d)==fields and d["actual_link_closure_verified"] is False,"exact dependency intake fields")
    i=p["identity"];prefix.identity(i)
    need(sha(canonical(p))==digest and i["stage_manifest_sha256"]==stage_digest and i["producer_revision"]==stage_revision,"dependency prefix identity")
    need(d["schema"]=="fresh-libpng-zlib-dependency-intake-v1" and d["source_group"] in (stage.LIBPNG_GROUP,stage.FOUNDATION_GROUP) and
         d["same_run_dependency_intake_verified"] is True and d["actual_libpng_mount_verified"] is False and
         d["libpng_build_performed"] is False and d["release_authorized"] is False and
         d["source_artifact_id"]==i["source_artifact_id"] and d["source_artifact_sha256"]==i["source_artifact_sha256"] and
         d["stage_manifest_sha256"]==stage_digest and d["materialized_prefix_manifest_sha256"]==digest and
         d["raw_zlib_archive_sha256"]==p["files"]["lib/libz.a"]["sha256"],"dependency intake witness")
    for key in ("zlib_artifact_sha256","zlib_candidate_receipt_sha256","zlib_development_prefix_sha256"):
        need(type(d[key]) is str and re.fullmatch("[0-9a-f]{64}",d[key]),"dependency artifact digest")
    need(type(d["zlib_artifact_id"]) is int and d["zlib_artifact_id"]>0,"dependency artifact identity")
    return i

def selected_entries(m,*,component="libpng"):
    need(component in ("libpng","xz","libxml2"),"fixed copied source component")
    return [e for e in m["entries"] if e["path"] in ("sources","recipes","tools","sources/"+component,"recipes/25-"+component+".sh")
            or e["path"].startswith(("sources/"+component+"/","tools/"))]

def copied_source(staged,m,work,*,component="libpng"):
    need(component in ("libpng","xz","libxml2"),"fixed copied source component")
    root=work/"copy-stage";root.mkdir()
    for role in ("sources","recipes","tools"):(root/role).mkdir()
    shutil.copytree(staged/("sources/"+component),root/("sources/"+component),symlinks=True)
    shutil.copy2(staged/("recipes/25-"+component+".sh"),root/("recipes/25-"+component+".sh"))
    for n in (staged/"tools").iterdir():shutil.copy2(n,root/"tools"/n.name)
    observed=stage.manifest.capture(str(root),m["recipe_revision"])
    expected=canonical(stage.manifest.manifest_from_entries(m["recipe_revision"],selected_entries(m,component=component)))
    need(observed==expected,"complete copied libpng source/recipe/tool mismatch")
    return root,{"sha256":sha(observed),"entries":len(selected_entries(m,component=component)),"complete_copy_verified":True}

def generator_version(raw,name):
    need(name in TOOL_NAMES+("autopoint","gettext","msgfmt"),"unknown generator tool")
    error="generator version "+name
    need(type(raw) is bytes and 0<len(raw)<=64*1024,error)
    # Perl --version begins with a blank line. The already-proven iconv
    # inventory selects the first nonempty line too. Preserve strict
    # printable ASCII and length; do not silently skip invalid content.
    try:text=raw.decode("utf-8","strict")
    except UnicodeError:raise ValueError(error) from None
    version=next((line.removesuffix("\r").strip(" \t") for line in text.split("\n")
                  if line.removesuffix("\r").strip(" \t")),"")
    need(target_recipe.bounded_text(version,512),error)
    return version


def tools(r,source):
    values=[]
    for n in TOOL_NAMES:
        p=Path(shutil.which(n,path=r.env["PATH"]) or "/nonexistent").resolve(strict=True)
        need(p.is_file() and os.access(p,os.X_OK) and str(p).startswith(("/usr/bin/","/bin/","/usr/local/bin/","/opt/ct-ng/bin/")),"missing or invalid generator tool")
        version=generator_version(r.run([str(p),"--version"],source,cap=64*1024),n)
        values.append({"name":n,"path":str(p),"sha256":stage.sha_file(p),"version":version})
    return values

def pkg_probe(r,source,tool):
    p=tool["path"]
    version=r.run([p,"--modversion","zlib"],source,cap=4096).strip().decode()
    pcdir=r.run([p,"--variable=pcfiledir","zlib"],source,cap=4096).strip().decode()
    flags=r.run([p,"--cflags","--libs","zlib"],source,cap=4096).decode().split()
    expected={"-I/opt/ffbuild/include","-L/opt/ffbuild/lib","-lz"}
    need(version=="1.4.0.1-motley" and pcdir=="/opt/ffbuild/lib/pkgconfig" and set(flags)==expected and len(flags)<=5,"authenticated zlib pkg-config discovery mismatch")
    return {"version":version,"pcfiledir":pcdir,"flags":flags,"tool":tool}

def install_capture(root,out):
    prefix.own_dir(root);seen=set();aliases={};observed={};excluded=0;count=0
    def fail(exc):raise exc
    for parent,dirs,files in os.walk(root,followlinks=False,onerror=fail):
        count+=len(dirs)+len(files);need(count<=4096,"libpng install inventory cap")
        base=Path(parent)
        for n in dirs:need(stat.S_ISDIR((base/n).lstat().st_mode),"unexpected install directory link")
        for n in files:
            p=base/n;rel=prefix.path_name(p.relative_to(root).as_posix());info=p.lstat();need(rel not in seen,"duplicate install row");seen.add(rel)
            if stat.S_ISLNK(info.st_mode):
                need(rel in ALIASES and info.st_nlink==1 and os.readlink(p)==ALIASES[rel],"unexpected libpng install alias")
                target=p.parent/ALIASES[rel]
                need(stat.S_ISREG(target.lstat().st_mode) and not target.is_symlink(),"libpng alias target not regular")
                aliases[rel]=ALIASES[rel];continue
            need(stat.S_ISREG(info.st_mode) and info.st_nlink==1,"unexpected libpng install file")
            if rel in CANONICAL:
                b=prefix.read_regular(p)
                (out/CANONICAL[rel]).write_bytes(b);observed[rel]=material(b)
            else:
                need(not (rel.startswith("include/") or rel.startswith("lib/pkgconfig/") or rel.startswith("lib/") and rel.endswith(".a")),"unreviewed libpng development path")
                excluded+=1
    need(set(observed)==set(CANONICAL),"missing canonical libpng development output")
    pc=(out/"libpng18.pc").read_bytes();prefix.pc_metadata(pc,component="libpng")
    for line in ("Name: libpng","Version: "+VERSION,"Requires.private: zlib >= 1.2.8","Libs: -L${libdir} -lpng18"):
        need(line in pc.decode("utf-8","strict").splitlines(),"pinned libpng pkg-config template field")
    archive=(out/"raw-libpng18.a").read_bytes();parsed=archive_compare.parse_archive(archive,sha(archive))
    return {"canonical_files":observed,"observed_relative_aliases":aliases,"excluded_install_entries":excluded,
            "ordinary_amd64_archive_members":len(parsed["members"]),"alias_promotion_authorized":False}

def bind_probe_inputs(exported_png,linked_png,linked_zlib,zlib_sha):
    need(exported_png==linked_png and sha(linked_zlib)==zlib_sha,"probe input archive bytes mismatch")
    return {"libpng18.a":sha(linked_png),"libz.a":sha(linked_zlib)}

def link_map(raw,png_raw,zlib_raw):
    need(type(raw) is bytes and 0<len(raw)<=4*1024**2,"probe map cap")
    # Existing producer parser recognizes the exact GNU bfd causal archive
    # member section, including 30-column wrapped causes, and LOAD only
    # after the actual memory map header. No cause/discarded-section matches.
    text=raw.decode("utf-8","strict")
    lines=[line.strip() for line in text.splitlines()]
    need(lines.count(link_evidence.ARCHIVE_HEADER)==1 and lines.count("Linker script and memory map")==1,"exact GNU probe map headers")
    memory=lines.index("Linker script and memory map")
    need("Cross Reference Table" not in lines and not any(line in link_evidence.END_HEADERS or line==link_evidence.ARCHIVE_HEADER for line in lines[memory+1:]),"unexpected probe post-memory-map section")
    members,loads=link_evidence.parse_map(raw)
    need(len(members)+len(loads)<=1024,"probe map count cap")
    parsed={PNG_ARCHIVE:archive_compare.parse_archive(png_raw,sha(png_raw)),
            Z_ARCHIVE:archive_compare.parse_archive(zlib_raw,sha(zlib_raw))}
    selected={PNG_ARCHIVE:[],Z_ARCHIVE:[]}
    counts={p:Counter(m["name"] for m in a["members"]) for p,a in parsed.items()}
    def system_path(p):
        return p.startswith("/") and posixpath.normpath(p).startswith("/opt/ct-ng/")
    for p,name in members:
        if p in selected:
            need(counts[p][name]==1,"probe selected member absent or ambiguous in raw archive")
            selected[p].append(name)
        else:need(system_path(p),"unexpected selected probe archive outside declared inputs")
    synthetic=0
    for p in loads:
        if p=="dll stuff":synthetic+=1;continue
        # Component paths must match *exact* text, not normalized aliases.
        need(p in (PNG_ARCHIVE,Z_ARCHIVE,"/work/probe.o") or system_path(p),"unexpected probe LOAD outside declared component/toolchain inputs")
    need(PNG_ARCHIVE in loads and Z_ARCHIVE in loads and bool(selected[PNG_ARCHIVE]) and bool(selected[Z_ARCHIVE]) and synthetic<=1,"probe selected component members absent")
    return {"sha256":sha(raw),"load_count":len(loads)-synthetic,"libpng_selected_members":selected[PNG_ARCHIVE],"zlib_selected_members":selected[Z_ARCHIVE],
            "input_archive_sha256":{"libpng18.a":sha(png_raw),"libz.a":sha(zlib_raw)},
            "unresolved_synthetic_load_count":synthetic,"both_explicit_component_archives_loaded":True,
            "both_components_selected_members_observed":True,"complete_link_closure_verified":False}

PHASES=("preflight","source_verify","dependency_verify","copy_source","target_context","pkgconfig",
        "original_recipe","capture_install","probe_compile","probe_link","probe_map","final_verify","finalize")
REASONS={"dependency prefix identity":"dependency_identity","dependency intake witness":"dependency_receipt",
         "complete copied libpng source/recipe/tool mismatch":"copy_manifest","authenticated zlib pkg-config discovery mismatch":"zlib_pkgconfig",
         "missing or invalid generator tool":"generator_tool","pinned libpng pkg-config template field":"libpng_pkgconfig",
         "unexpected libpng install alias":"install_alias","unreviewed libpng development path":"install_path",
         "missing canonical libpng development output":"install_output_missing","unexpected probe LOAD outside declared component/toolchain inputs":"probe_load",
         "probe selected component members absent":"probe_member_missing","probe selected member absent or ambiguous in raw archive":"probe_member_raw_mismatch",
         "probe input archive bytes mismatch":"probe_input_bytes_mismatch","probe input archive bytes changed":"probe_input_bytes_changed","probe target PE format":"probe_pe",
         "zlib dependency prefix changed":"dependency_changed","immutable source stage changed":"source_changed"}
REASONS.update({"generator version "+name:"generator_version_"+name.replace("-","_") for name in TOOL_NAMES})
current_phase="preflight"
def phase(value):
    global current_phase
    need(value in PHASES,"fixed libpng phase")
    current_phase=value;print("RF_FRESH_LIBPNG_PHASE "+value,file=sys.stderr,flush=True)
def reason(exc):
    if type(exc) is ValueError and len(exc.args)==1 and type(exc.args[0]) is str and exc.args[0] in REASONS:return REASONS[exc.args[0]]
    return existing_guest.diag.reason(exc)

def recipe_step(raw):
    # Original bash -x on controlled recipe subprocess only; emit a fixed
    # category, never a command line, raw trace, path or exception payload.
    step="NOT_OBSERVED"
    for line in raw.splitlines():
        if line==b"+ ./autogen.sh":step="AUTOGEN"
        elif line.startswith(b"+ ./configure "):step="CONFIGURE"
        elif re.fullmatch(rb"\+ make -j[0-9]+",line):step="MAKE"
        elif line.startswith(b"+ make install DESTDIR="):step="INSTALL"
    return step

def run():
    phase("preflight")
    need(len(sys.argv)==3 and all(re.fullmatch("[0-9a-f]{64}",x) for x in sys.argv[1:]),"fixed guest arguments")
    # Same hard host profile as earlier component guests, plus prefix mount
    # separately checked. No target executable is run.
    existing_guest.verify_boundary()
    digest,prefix_digest=sys.argv[1:];ev=Path("/evidence");st=Path("/stage");work=Path("/work");out=Path("/out")
    phase("source_verify")
    raw=read(ev/"staged.json",32*1024**2);m=stage.manifest.parse_manifest(raw,digest)
    witness=canonical(stage.manifest.verify(str(st),str(ev/"staged.json"),digest))
    need(witness==read(ev/"host-stage-verification.json",64*1024),"stage verification mismatch")
    phase("dependency_verify")
    zmanifest=intake.load(read(ev/"zlib-prefix.json",128*1024));dep=intake.load(read(ev/"zlib-dependency.json",64*1024))
    identity=dependency_identity(dep,zmanifest,prefix_digest,digest,m["recipe_revision"])
    before=mount_observation(zmanifest)
    phase("copy_source")
    copy,copy_witness=copied_source(st,m,work);source=copy/"sources/libpng"
    scratch=work/"scratch";scratch.mkdir();r=existing_guest.GuestRunner(scratch,out)
    phase("target_context")
    upstream=read(Path("/runner/windows/fresh_ffbuild_iconv_run_stage.sh.txt"),2201)
    context=target_recipe.target_context(r,source,work/"install",os.environ,upstream)
    r.env.update(PKG_CONFIG_LIBDIR="/opt/ffbuild/lib/pkgconfig",PKG_CONFIG_PATH="",PKG_CONFIG_SYSROOT_DIR="")
    phase("pkgconfig")
    inv=tools(r,source);pkg=next(t for t in inv if t["name"]=="pkg-config")
    discovery=pkg_probe(r,source,pkg)
    phase("original_recipe")
    recipe=copy/"recipes/25-libpng.sh";need(sha(read(recipe,726))==RECIPE_SHA,"exact original libpng recipe changed")
    log=scratch/"recipe.log"
    # Original function, no modified commands/configure options. No nounset
    # because upstream script uses absent CPPFLAGS as empty.
    try:r.run(["/bin/bash","-ex","-c",'source "$1"; ffbuild_dockerbuild',"_",str(recipe)],source,target=log,cap=8*1024**2)
    except Exception:
        try:step=recipe_step(read(scratch/"cmd.stderr",1024**2))
        except Exception:step="NOT_OBSERVED"
        print("RF_FRESH_LIBPNG_RECIPE_STEP "+step,file=sys.stderr,flush=True)
        raise
    recipe_log={"stdout":material(log.read_bytes()),"stderr":material((scratch/"cmd.stderr").read_bytes()),"exit_code":0}
    phase("capture_install")
    installed=install_capture(INSTALL,out)
    phase("probe_compile")
    (work/"probe.c").write_bytes(PROBE)
    cc=target_recipe.PREFIX+"gcc"
    r.run([cc,"-O2","-I"+str(INSTALL/"include/libpng18"),"-I/opt/ffbuild/include","-c",str(work/"probe.c"),"-o",str(work/"probe.o")],source)
    phase("probe_link")
    # Tie the actual mutable install archive passed to ld to the raw
    # exported observation immediately before and after the target link.
    png_raw=prefix.read_regular(Path(PNG_ARCHIVE));zlib_raw=prefix.read_regular(Path(Z_ARCHIVE))
    bind_probe_inputs(read(out/"raw-libpng18.a",8*1024**2),png_raw,zlib_raw,zmanifest["files"]["lib/libz.a"]["sha256"])
    trace=out/"probe-link.trace"
    r.run([cc,str(work/"probe.o"),PNG_ARCHIVE,Z_ARCHIVE,"-lm","-Wl,-Map,/out/probe-link.map","-Wl,--trace","-o",str(work/"probe.exe")],source,target=trace,cap=256*1024)
    phase("probe_map")
    need(prefix.read_regular(Path(PNG_ARCHIVE))==png_raw and prefix.read_regular(Path(Z_ARCHIVE))==zlib_raw and
         read(out/"raw-libpng18.a",8*1024**2)==png_raw,"probe input archive bytes changed")
    probe_map=link_map(read(out/"probe-link.map",4*1024**2),png_raw,zlib_raw)
    objdump=r.run([target_recipe.PREFIX+"objdump","-f",str(work/"probe.exe")],source,cap=64*1024).decode("utf-8","strict")
    need(re.findall(r"file format ([^\r\n]+)",objdump)==["pei-x86-64"],"probe target PE format")
    phase("final_verify")
    need(mount_observation(zmanifest)==before,"zlib dependency prefix changed")
    need(canonical(stage.manifest.verify(str(st),str(ev/"staged.json"),digest))==witness,"immutable source stage changed")
    phase("finalize")
    receipt={"schema":"fresh-libpng-component-guest-v1","identity":identity,"stage_manifest_sha256":digest,
             "source_stage_unchanged":True,"zlib_dependency":dep,"prefix_mount":before,"prefix_unchanged":True,
             "copied_source":copy_witness,"original_recipe_sha256":RECIPE_SHA,"original_recipe_log":recipe_log,
             "target_context":context,"generator_tools":inv,"zlib_pkgconfig_discovery":discovery,
             "installed_development_observation":installed,"probe_source_sha256":sha(PROBE),"probe_link_map":probe_map,
             "probe_link_trace":material(read(trace,256*1024)),"probe_pe_sha256":stage.sha_file(work/"probe.exe"),
             "probe_pe_format":"pei-x86-64","actual_target_recipe_executed":True,"component_build_observed":True,
             "target_link_probe_observed":True,"probe_input_bytes_unchanged":True,"original_ffbuild_prefix_masked_for_libpng":True,
             **{k:False for k in NEGATIVE}}
    need({p.name for p in out.iterdir()}==set(OUTPUT_LIMITS)-{"component-guest.json"},"unexpected output set")
    receipt["files"]={n:material(read(out/n,OUTPUT_LIMITS[n])) for n in sorted(OUTPUT_LIMITS) if n!="component-guest.json"}
    (out/"component-guest.json").write_bytes(canonical(receipt))
    need(sum((out/n).stat().st_size for n in OUTPUT_LIMITS)<=32*1024**2,"guest output cap")
    subprocess.run(["tar","--format=ustar","-C",str(out),"-cf","-",*sorted(OUTPUT_LIMITS)],check=True,timeout=30,env=r.env)
if __name__=="__main__":
    try:run()
    except Exception as exc:
        print("RF_FRESH_LIBPNG_REFUSED "+current_phase+" "+reason(exc),file=sys.stderr,flush=True)
        raise SystemExit("fresh_libpng_guest_refused")
