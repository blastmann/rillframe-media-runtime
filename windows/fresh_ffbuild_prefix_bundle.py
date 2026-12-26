"""Development-prefix bundle prototype; disconnected, no release or execution."""
from __future__ import annotations
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import time
import archive_compare
import fresh_ffbuild_source_stage as stage

# These are proposed explicit component profiles, not an observed current
# install inventory. Extra development paths or absent required paths fail.
BASE_COMPONENTS={"zlib","libiconv"}
FOUNDATION_COMPONENTS=BASE_COMPONENTS|{"libpng","xz"}
XZ_HEADERS=("base","bcj","block","check","container","delta","filter","hardware","index","index_hash","lzma12","stream_flags","version","vli")
XZ_DEVELOPMENT={"include/lzma.h","lib/liblzma.a","lib/pkgconfig/liblzma.pc"}|{"include/lzma/"+name+".h" for name in XZ_HEADERS}
PROFILES={
    "zlib":({"include/zlib.h","include/zconf.h","lib/libz.a","lib/pkgconfig/zlib.pc"},set(),{"lib/libz.a"}),
    # Pinned upstream Makefile.in/charset Makefile.in install these three
    # headers. No pkg-config template or installation target exists in the
    # exact libiconv 1.19.1 / libcharset 1.5 tree; do not synthesize .pc.
    "libiconv":({"include/iconv.h","include/libcharset.h","include/localcharset.h","lib/libiconv.a","lib/libcharset.a"},
                set(),
                {"lib/libiconv.a","lib/libcharset.a"}),
    "libpng":({"include/libpng18/png.h","include/libpng18/pngconf.h","include/libpng18/pnglibconf.h","lib/libpng18.a","lib/pkgconfig/libpng18.pc"},set(),{"lib/libpng18.a"}),
    "xz":(XZ_DEVELOPMENT,set(),{"lib/liblzma.a"}),
    # Proposed exact leaf-B development contract; unknown paths refuse.
    "ogg":({"include/ogg/ogg.h","include/ogg/os_types.h","include/ogg/config_types.h","lib/libogg.a","lib/pkgconfig/ogg.pc"},set(),{"lib/libogg.a"}),
    "gmp":({"include/gmp.h","lib/libgmp.a","lib/pkgconfig/gmp.pc"},set(),{"lib/libgmp.a"}),
    "libsamplerate":({"include/samplerate.h","lib/libsamplerate.a","lib/pkgconfig/samplerate.pc"},set(),{"lib/libsamplerate.a"}),
    # Exact original pinned install declarations, not observed target builds.
    "brotli":({"include/brotli/"+n+".h" for n in ("decode","encode","port","shared_dictionary","types")}|{"lib/libbrotli"+n+".a" for n in ("common","dec","enc")}|{"lib/pkgconfig/libbrotli"+n+".pc" for n in ("common","dec","enc")},set(),{"lib/libbrotli"+n+".a" for n in ("common","dec","enc")}),
    "zstd":({"include/"+n+".h" for n in ("zstd","zdict","zstd_errors")}|{"lib/libzstd.a","lib/pkgconfig/libzstd.pc"},set(),{"lib/libzstd.a"}),
    "fribidi":({"include/fribidi/fribidi"+n+".h" for n in ("","-arabic","-begindecls","-bidi","-bidi-types","-bidi-types-list","-char-sets","-char-sets-list","-common","-deprecated","-enddecls","-flags","-joining","-joining-types","-joining-types-list","-mirroring","-brackets","-shape","-types","-unicode","-config","-unicode-version")}|{"lib/libfribidi.a","lib/pkgconfig/fribidi.pc"},set(),{"lib/libfribidi.a"}),
    "libunibreak":({"include/"+n+".h" for n in ("unibreakbase","unibreakdef","linebreak","graphemebreak","wordbreak")}|{"lib/libunibreak.a","lib/pkgconfig/libunibreak.pc"},set(),{"lib/libunibreak.a"}),

    # Leaf-C original install declarations; both explicitly enabled LCMS
    # plugins mandatory, never silently reduce this to the core-only profile.
    "lcms2":({"include/"+n+".h" for n in ("lcms2","lcms2_plugin","lcms2_fast_float","lcms2_threaded")}|{"lib/"+n+".a" for n in ("liblcms2","liblcms2_fast_float","liblcms2_threaded")}|{"lib/pkgconfig/lcms2.pc"},set(),{"lib/liblcms2.a","lib/liblcms2_fast_float.a","lib/liblcms2_threaded.a"}),
    "libxml2":({"include/libxml2/libxml/"+n+".h" for n in ('SAX', 'entities', 'encoding', 'parser', 'parserInternals', 'xmlerror', 'HTMLparser', 'HTMLtree', 'debugXML', 'tree', 'list', 'hash', 'xpath', 'xpathInternals', 'xpointer', 'xinclude', 'xmlIO', 'xmlmemory', 'nanohttp', 'nanoftp', 'uri', 'valid', 'xlink', 'catalog', 'threads', 'globals', 'c14n', 'xmlautomata', 'xmlregexp', 'xmlmodule', 'xmlschemas', 'schemasInternals', 'xmlschemastypes', 'xmlstring', 'xmlunicode', 'xmlreader', 'relaxng', 'dict', 'SAX2', 'xmlexports', 'xmlwriter', 'chvalid', 'pattern', 'xmlsave', 'schematron', 'xmlversion')}|{"lib/libxml2.a","lib/pkgconfig/libxml-2.0.pc"},set(),{"lib/libxml2.a"}),

}
MAX_FILES=256
MAX_FILE=8*1024**2
MAX_PAYLOAD=16*1024**2
MAX_STREAM=18*1024**2
MAX_JSON=128*1024
MAX_SCAN=4096
FALSE_FIELDS=("complete_runtime_prefix_verified","source_assembly_verified","all_required_inputs_verified",
              "actual_link_closure_verified","notice_completeness_verified","relink_verified",
              "postprocess_promotion_authorized","release_authorized")

def need(ok,msg):stage.need(ok,msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(o):return stage.manifest.canonical_json(o)
def record(b):return {"bytes":len(b),"sha256":sha(b),"mode":0o644}

def identity(x):
    fields={"producer_revision","producer_ref","candidate_version","run_id","run_attempt",
            "source_stage_artifact_name","source_artifact_id","source_artifact_sha256","stage_manifest_sha256"}
    need(type(x) is dict and set(x)==fields,"prefix identity shape")
    need(x["producer_ref"]==stage.PRODUCER_REF and type(x["producer_revision"]) is str and re.fullmatch("[0-9a-f]{40}",x["producer_revision"]) and
         type(x["candidate_version"]) is str and stage.VERSION.fullmatch(x["candidate_version"]),"prefix candidate identity")
    need(type(x["run_attempt"]) is int and x["run_attempt"]==1 and
         all(type(x[k]) is int and 0<x[k]<10**18 for k in ("run_id","source_artifact_id")),"prefix run/artifact identity")
    need(x["source_stage_artifact_name"]==f'rillframe-media-windows-source-stage-{x["candidate_version"]}-{x["producer_revision"]}',"source artifact name")
    need(all(type(x[k]) is str and re.fullmatch("[0-9a-f]{64}",x[k]) for k in ("source_artifact_sha256","stage_manifest_sha256")),"prefix source digest")

def path_name(s):
    need(type(s) is str and len(s)<=160 and all(re.fullmatch("[A-Za-z0-9_+.-]{1,80}",p) and p not in (".","..") and not p.endswith(".") for p in s.split("/")),"prefix relative path")
    return s

def profile(component,files):
    need(component in PROFILES and type(files) is dict,"exact prefix component profile")
    required,optional,archives=PROFILES[component];names=set(files)
    need(required<=names<=required|optional and len(names)<=MAX_FILES,"unexpected or missing exact prefix paths")
    need(len({n.casefold() for n in names})==len(names),"case-folded prefix collision")
    for n in names:path_name(n)
    return archives

# Exact pinned zlib source zlib.pc.in (Git blob f247bd7f8471c7fc3b24078c10fb94d69282b1fd,
# SHA256 b40b72f1726380f0575283b6a4a4bec781d4d3d994638b490a10b3156a10f508).
# configure extracts VER from pinned zlib.h and substitutes variables; the
# official recipe selects --prefix=/opt/ffbuild --static. License is a
# literal non-executing field in that template, not a new generic field.
ZLIB_PC_FIELDS={"Name":"zlib","Description":"zlib compression library","Version":"1.4.0.1-motley",
                "License":"Zlib","Requires":"","Libs":"-L${libdir} -L${sharedlibdir} -lz","Cflags":"-I${includedir}"}
ZLIB_PC_RESOLVED={"prefix":"/opt/ffbuild","exec_prefix":"/opt/ffbuild","libdir":"/opt/ffbuild/lib",
                  "sharedlibdir":"/opt/ffbuild/lib","includedir":"/opt/ffbuild/include"}

def pc_metadata(raw,*,component=None,pc_path=None):
    """Metadata-only strict prefix profile. No shell, tool or link execution."""
    need(0<len(raw)<=64*1024 and bytes([0]) not in raw,"pkg-config bound")
    text=raw.decode("utf-8","strict")
    need(all(c in chr(10)+chr(9)+chr(13) or 32<=ord(c)<127 for c in text),"pkg-config characters")
    need(not any(x in text for x in ("$(",chr(96),chr(92),"-Wl,-rpath")),"unsafe pkg-config metadata")
    variables={};fields={};valid_vars={"prefix","exec_prefix","libdir","sharedlibdir","includedir"}
    valid_fields={"Name","Description","Version","URL","Requires","Requires.private","Conflicts","Libs","Libs.private","Cflags"}
    if component=="zlib":valid_fields=set(ZLIB_PC_FIELDS)
    if component=="zstd":valid_fields.add("License")
    if component=="libxml2":valid_vars.add("modules")
    if component=="xz":valid_fields={"Name","Description","License","URL","Version","Cflags","Cflags.private","Libs","Libs.private"}
    for line in text.splitlines():
        line=line.strip()
        if not line or line.startswith("#"):continue
        var=re.fullmatch(r"([a-z_]+)\s*=\s*(.*)",line)
        field=re.fullmatch(r"([A-Za-z.]+):\s*(.*)",line)
        if var:
            k,v=var.groups();need(k in valid_vars and k not in variables,"unknown or duplicate pkg-config variable");variables[k]=v
        else:
            need(field is not None,"invalid pkg-config field")
            k,v=field.groups();need(k in valid_fields and k not in fields,"unknown or duplicate pkg-config field");fields[k]=v
    need(variables.get("prefix")=="/opt/ffbuild" and all(fields.get(k) for k in ("Name","Version","Libs")),"incomplete pkg-config profile")
    def expand(value,seen=frozenset()):
        ref=re.fullmatch(r"\$\{([a-z_]+)\}(/.*)?",value)
        if ref:
            n=ref[1];need(n in variables and n not in seen,"unresolved or cyclic pkg-config variable")
            value=expand(variables[n],seen|{n})+(ref[2] or "")
        need(value=="/opt/ffbuild" or value.startswith("/opt/ffbuild/"),"pkg-config path outside prefix")
        if value!="/opt/ffbuild":
            path_name(value[len("/opt/ffbuild/"):])
        return value
    # Pinned XML template has one non-path variable: actual configure
    # WITH_MODULES, enabled by default for MinGW in the exact recipe.
    if component=="libxml2":
        need(variables.pop("modules",None)=="1","pinned libxml2 modules metadata")
    resolved={k:expand(v) for k,v in variables.items()}
    if component=="zlib":
        need(fields==ZLIB_PC_FIELDS and resolved==ZLIB_PC_RESOLVED,"pinned zlib pkg-config template mismatch")
    if component=="xz":
        expected={"Name":"liblzma","Description":"General purpose data compression library","License":"0BSD","URL":"https://tukaani.org/xz/",
                  "Version":"5.8.5","Cflags":"-I${includedir}","Cflags.private":"-DLZMA_API_STATIC","Libs":"-L${libdir} -llzma"}
        need(set(fields)==set(expected)|{"Libs.private"} and all(fields[k]==v for k,v in expected.items()),"pinned xz pkg-config template mismatch")
        need(resolved=={"prefix":"/opt/ffbuild","exec_prefix":"/opt/ffbuild","libdir":"/opt/ffbuild/lib","includedir":"/opt/ffbuild/include"},"pinned xz pkg-config variables")
        # Exact selected dependency spellings only. Unknown actual target
        # substitution refuses; never silently promote or widen this profile.
        flags=fields["Libs.private"].split()
        need(len(flags)<=4 and len(set(flags))==len(flags) and set(flags)<={"-pthread","-lpthread","-lwinpthread","-liconv","-lintl"},"unreviewed xz private flags")
    if component in ("ogg","gmp","libsamplerate"):
        # Independent exact upstream template pins and version definitions:
        # Ogg ogg.pc.in 9e84375d9f6565e96a20a581dab2faa10fb73605
        # SHA256 17045c2e6b9cb04d011b15147495f5672fdcc33f9a440f2fa479f54766391159,
        # configure.ac AC_INIT([libogg],[1.3.6]).
        # GMP gmp.pc.in bf1c799adc4b71be9f276db64af3b3211cf83803
        # SHA256 c4e20fe79bee1aa3c70e22213249da1140006388ab305a84b44a6e9b24edb497,
        # configure.ac package GNU MP; pinned gmp-h.in __GNU_MP_VERSION 6/3/0.
        # libsamplerate samplerate.pc.in 8748daef2c9157363fbf1eb87709cfb9f83dc0b9
        # SHA256 05ec5da75de1971ac36518b0612db9578926406d762333fd00623e7b10fb78d4,
        # CMakeLists.txt project version 0.2.2.
        common={"Cflags":"-I"+chr(36)+"{includedir}"}
        expected={
            "ogg":{**common,"Name":"ogg","Description":"ogg is a library for manipulating ogg bitstreams",
                   "Version":"1.3.6","Requires":"","Conflicts":"","Libs":"-L"+chr(36)+"{libdir} -logg"},
            "gmp":{**common,"Name":"GNU MP","Description":"GNU Multiple Precision Arithmetic Library",
                   "URL":"https://gmplib.org","Version":"6.3.0","Libs":"-L"+chr(36)+"{libdir} -lgmp"},
            "libsamplerate":{**common,"Name":"samplerate","Description":"An audio Sample Rate Conversion library",
                             "Requires":"","Version":"0.2.2","Libs":"-L"+chr(36)+"{libdir} -lsamplerate"},
        }[component]
        if component=="libsamplerate":
            need(set(fields)==set(expected)|{"Libs.private"} and all(fields[k]==v for k,v in expected.items()),"pinned leaf pkg-config template mismatch")
            need(fields["Libs.private"] in ("","-lm"),"unreviewed leaf private flags")
        else:
            need(fields==expected,"pinned leaf pkg-config template mismatch")
        need(resolved=={"prefix":"/opt/ffbuild","exec_prefix":"/opt/ffbuild","libdir":"/opt/ffbuild/lib","includedir":"/opt/ffbuild/include"},"leaf prefix variables")
    if component in ("brotli","zstd","fribidi","libunibreak"):
        # Pinned source metadata: Brotli templates b4861c23/419a608c/effa6ce7,
        # version.h 0d6fcc50; zstd template 2220a579 and lib/zstd.h 786b7e73;
        # FriBidi meson.build 022e9b07 and lib/meson.build 7f15e4dc;
        # libunibreak template 0681532b, configure.ac 99f1c3ce.
        base={"prefix":"/opt/ffbuild","libdir":"/opt/ffbuild/lib","includedir":"/opt/ffbuild/include"}
        need(resolved==base or resolved=={**base,"exec_prefix":"/opt/ffbuild"},"leaf A prefix variables")
        if component=="brotli":
            n=fields.get("Name")
            desc={"libbrotlicommon":"Brotli common dictionary library","libbrotlidec":"Brotli decoder library","libbrotlienc":"Brotli encoder library"}
            need(n in desc and (pc_path is None or pc_path=="lib/pkgconfig/"+n+".pc"),"pinned Brotli metadata identity")
            expected={"Name":n,"URL":"https://github.com/google/brotli","Description":desc[n],"Version":"1.2.0","Cflags":"-I"+chr(36)+"{includedir}"}
            libs="-L"+chr(36)+"{libdir} -l"+n.removeprefix("lib")
            if n=="libbrotlicommon":
                need(fields.get("Libs") in (libs,libs+" -lm"),"pinned Brotli common libraries")
                expected["Libs"]=fields["Libs"]
            else:
                expected.update({"Libs":libs,"Requires.private":"libbrotlicommon >= 1.2.0"})
            need(fields==expected and "exec_prefix" in resolved,"pinned Brotli metadata")
        elif component=="zstd":
            expected={"Name":"zstd","Description":"fast lossless compression algorithm library","URL":"https://facebook.github.io/zstd/","Version":"1.6.0","License":"BSD-3-Clause OR GPL-2.0-only"}
            libs="-L"+chr(36)+"{libdir} -lzstd";cflags="-I"+chr(36)+"{includedir}"
            # CMake template emits selected threading substitution, never unknown flags.
            need(fields.get("Libs")==libs and fields.get("Cflags")==cflags,"pinned zstd public flags")
            private=fields.get("Libs.private");need(private in ("","-pthread","-lpthread","-lwinpthread"),"unreviewed zstd private flags")
            expected.update({"Libs":fields["Libs"],"Cflags":fields["Cflags"],"Libs.private":private})
            need(fields==expected and "exec_prefix" in resolved,"pinned zstd metadata")
        elif component=="fribidi":
            expected={"Name":"GNU FriBidi","Description":"Unicode Bidirectional Algorithm Library","Version":"1.0.18","Libs":"-L"+chr(36)+"{libdir} -lfribidi"}
            # Original recipe inserts the first static define; Meson may already
            # have emitted the identical define in its static target metadata.
            inc="-I"+chr(36)+"{includedir}/fribidi";flag="-DFRIBIDI_LIB_STATIC"
            need(fields.get("Cflags") in (flag+" "+inc,flag+" "+inc+" "+flag,flag+" "+flag+" "+inc),"pinned FriBidi static flags")
            expected["Cflags"]=fields["Cflags"];need(fields==expected,"pinned FriBidi metadata")
        else:
            expected={"Name":"libunibreak","Description":"Library to implement Unicode algorithms for line and word breaking","Version":"8.0.1","Libs":"-L"+chr(36)+"{libdir} -lunibreak","Cflags":"-I"+chr(36)+"{includedir}"}
            need(fields==expected and "exec_prefix" in resolved,"pinned libunibreak metadata")
    if component=="lcms2":
        # meson.build c17e8073 and plugin install declarations 32e71e6d / dd0f96dc.
        # pkg.generate explicitly includes both plugins (their GPL notices remain
        # unresolved for distribution). Record actual order, no link assertion.
        need(resolved=={"prefix":"/opt/ffbuild","libdir":"/opt/ffbuild/lib","includedir":"/opt/ffbuild/include"},"pinned LCMS variables")
        expected={"Name":"lcms2","Description":"LCMS Color Management Library","Version":"2.20","Cflags":"-I"+chr(36)+"{includedir}"}
        need(set(fields) in (set(expected)|{"Libs"},set(expected)|{"Libs","Libs.private"}) and all(fields[k]==v for k,v in expected.items()),"pinned LCMS metadata")
        libs=fields["Libs"].split();system={"-lm","-pthread","-lpthread","-lwinpthread"}
        required={"-llcms2","-llcms2_fast_float","-llcms2_threaded"}
        need(libs and libs[0]=="-L"+chr(36)+"{libdir}" and required<=set(libs[1:])<=required|system and len(libs)==len(set(libs)),"pinned LCMS core and plugin flags")
        private=fields.get("Libs.private","").split()
        need(set(private)<=system and len(private)==len(set(private)),"unreviewed LCMS private flags")
    if component=="libxml2":
        # libxml-2.0.pc.in 07a75885; VERSION 75249069; configure.ac d5887018.
        # Original recipe does not select zlib (default OFF) or ICU.
        # No XZ/LZMA feature in pinned configure.ac. Presence of the same-run
        # base prefix is not evidence of selected dependency linkage.
        need(resolved=={"prefix":"/opt/ffbuild","exec_prefix":"/opt/ffbuild","libdir":"/opt/ffbuild/lib","includedir":"/opt/ffbuild/include"},"pinned libxml2 variables")
        expected={"Name":"libXML","Description":"libXML library version2.","Version":"2.16.0","Requires":"","Cflags":"-I"+chr(36)+"{includedir}/libxml2 -DLIBXML_STATIC"}
        need(set(fields)==set(expected)|{"Libs"} and all((" ".join(fields[k].split()) if k=="Cflags" else fields[k])==v for k,v in expected.items()),"pinned libxml2 static metadata")
        # Exact MinGW source checks require iconv and bcrypt; libm optional.
        # Unknown substitutions refuse instead of introducing opaque inputs.
        tokens=fields["Libs"].split()
        need(tokens[:2]==["-L"+chr(36)+"{libdir}","-lxml2"] and set(tokens[2:]) in ({"-liconv","-lbcrypt"},{"-liconv","-lbcrypt","-lm"}) and len(tokens)==len(set(tokens)),"pinned libxml2 static flags")
    for k in ("Libs","Libs.private","Cflags","Cflags.private"):
        for token in fields.get(k,"").split():
            if token.startswith(("-I","-L")):expand(token[2:])
            else:need(re.fullmatch(r"-l[A-Za-z0-9_+.-]+|-D[A-Za-z_][A-Za-z0-9_]*(?:=[A-Za-z0-9_.+-]+)?|-pthread|-mthreads",token),"unreviewed pkg-config compiler/link token")
    for k in ("Requires","Requires.private","Conflicts"):
        need(re.fullmatch(r"[A-Za-z0-9_.+<>=!, -]*",fields.get(k,"")) is not None,"unreviewed pkg-config dependency field")
    return True

def manifest(component,ident,files,raw_archive_digests,excluded):
    identity(ident);archives=profile(component,files)
    need(type(raw_archive_digests) is dict and set(raw_archive_digests)==archives,"exact raw archive bindings")
    need(type(excluded) is int and 0<=excluded<=MAX_SCAN,"excluded install entry count")
    total=0;rows={}
    for n,b in sorted(files.items()):
        need(type(b) is bytes and 0<len(b)<=MAX_FILE,"prefix file cap")
        if n in archives:
            need(raw_archive_digests[n]==sha(b),"raw archive digest differs from accepted component observation")
            archive_compare.parse_archive(b,raw_archive_digests[n])
        elif n.endswith(".pc"):pc_metadata(b,component=component,pc_path=n)
        else:need(n.endswith(".h") and bytes([0]) not in b,"prefix header payload")
        total+=len(b);need(total<=MAX_PAYLOAD,"prefix payload cap");rows[n]=record(b)
    return {"schema":"fresh-ffbuild-development-prefix-v1","component":component,"identity":ident,"archive_role":"raw_install",
            "files":rows,"raw_archive_digests":raw_archive_digests,"payload_bytes":total,"excluded_install_entry_count":excluded,
            "development_paths_only":True,**{k:False for k in FALSE_FIELDS}}

def pack(component,ident,files,raw_archive_digests,excluded):
    m=canonical(manifest(component,ident,files,raw_archive_digests,excluded));need(len(m)<=MAX_JSON,"prefix manifest bound")
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as tf:
        for n,b in [("manifest.json",m),*sorted(files.items())]:
            info=tarfile.TarInfo(n);info.size=len(b);info.mode=0o644;info.mtime=0;info.uid=0;info.gid=0
            tf.addfile(info,io.BytesIO(b))
    raw=out.getvalue();need(len(raw)<=MAX_STREAM,"prefix stream bound")
    return raw

def parse(raw,component,ident,raw_archive_digests):
    """Literal exact deterministic USTAR, no tar.extract and no extras."""
    identity(ident);need(component in PROFILES,"unknown prefix component")
    need(type(raw) is bytes and 1024<=len(raw)<=MAX_STREAM and len(raw)%512==0,"prefix stream bound")
    pos=0;files={};m=None;total=0
    while pos+512<=len(raw):
        header=raw[pos:pos+512];pos+=512
        if header==bytes(512):
            need(len(raw)-pos>=512 and not any(raw[pos:]),"prefix archive tail");break
        need(header[257:263]==b"ustar"+bytes(1) and header[263:265]==b"00" and header[156:157]==b"0" and not any(header[157:257]),"prefix archive type")
        info=tarfile.TarInfo.frombuf(header,"ascii","strict");n=path_name(info.name)
        need(n not in files and header[:100]==n.encode().ljust(100,bytes(1)) and not any(header[345:500]) and
             info.mode==0o644 and info.uid==0 and info.gid==0 and info.mtime==0 and not info.uname and not info.gname and
             re.fullmatch(rb"[0-7]{11}"+bytes(1),header[124:136]),"noncanonical prefix tar member")
        need(0<info.size<=(MAX_JSON if n=="manifest.json" else MAX_FILE) and (n=="manifest.json" if m is None else n!="manifest.json"),"prefix member order/size")
        end=pos+info.size;padded=(end+511)//512*512
        need(padded<=len(raw) and not any(raw[end:padded]),"prefix member padding")
        b=raw[pos:end];pos=padded
        if n=="manifest.json":
            m=json.loads(b,object_pairs_hook=stage.manifest.distinct_pairs,parse_constant=stage.manifest.bad_constant)
            need(canonical(m)==b,"noncanonical prefix manifest")
        else:
            need(n in PROFILES[component][0]|PROFILES[component][1],"unexpected prefix tar path")
            files[n]=b;total+=len(b);need(len(files)<=MAX_FILES and total<=MAX_PAYLOAD,"prefix total bound")
    else:raise ValueError("missing prefix tar ending")
    need(type(m) is dict and list(files)==sorted(files),"prefix tar path order")
    expected=manifest(component,ident,files,raw_archive_digests,m["excluded_install_entry_count"])
    need(canonical(expected)==canonical(m) and pack(component,ident,files,raw_archive_digests,m["excluded_install_entry_count"])==raw,"prefix manifest/bytes mismatch")
    return expected,files

def own_dir(p):
    need(p.is_absolute(),"absolute owned prefix path")
    for q in (p,*p.parents):need(stat.S_ISDIR(q.lstat().st_mode) and not q.is_symlink(),"prefix ancestor not a real directory")

def read_regular(p):
    # Use the existing held inode/no-follow Linux verifier, not pathname
    # reopen after validating the leaf.
    parts=stage.manifest.absolute_parts(str(p))
    deadline=time.monotonic()+60
    with stage.manifest.absolute_directory(parts[:-1],deadline) as (parent,validate_chain):
        named=os.stat(parts[-1],dir_fd=parent,follow_symlinks=False)
        need(stat.S_ISREG(named.st_mode) and named.st_nlink==1 and stat.S_IMODE(named.st_mode)==0o644 and 0<named.st_size<=MAX_FILE,"prefix file mode/type/size")
        fd=stage.manifest.named_open_file(parent,parts[-1],named,stage.manifest.mount_id(parent))
        try:
            remaining=named.st_size;data=bytearray()
            while remaining:
                stage.manifest.check_time(deadline)
                b=os.read(fd,min(remaining,1024**2));need(bool(b),"prefix file shrank");data.extend(b);remaining-=len(b)
            need(not os.read(fd,1) and stage.manifest.metadata(os.fstat(fd))==stage.manifest.metadata(named) and
                 stage.manifest.metadata(os.stat(parts[-1],dir_fd=parent,follow_symlinks=False))==stage.manifest.metadata(named),"prefix file changed")
        finally:os.close(fd)
        validate_chain()
        return bytes(data)

def capture(prefix,component):
    """Owned install prefix scan, before postprocess, development files only."""
    need(os.name=="posix" and component in PROFILES,"Linux fixed prefix profile")
    own_dir(prefix);required,optional,_=PROFILES[component];data={};excluded=0;total=0;count=0
    deadline=time.monotonic()+60
    def fail(err):raise err
    # XZ installs command and man-page symlinks by design; we do not
    # traverse or package any bin/share subtree. Strictly inspect only the
    # two declared development roots, never follow an excluded alias.
    roots=(prefix/"include",prefix/"lib") if component=="xz" else (prefix,)
    for root in roots:own_dir(root)
    from itertools import chain
    for parent,dirs,files in chain.from_iterable(os.walk(root,followlinks=False,onerror=fail) for root in roots):
        stage.manifest.check_time(deadline);count+=len(dirs)+len(files);need(count<=MAX_SCAN,"prefix scan entry cap")
        base=Path(parent);own_dir(base)
        for n in dirs:
            q=base/n;need(stat.S_ISDIR(q.lstat().st_mode) and not q.is_symlink(),"install directory link")
        for n in files:
            p=base/n;rel=path_name(p.relative_to(prefix).as_posix());s=p.lstat()
            # Exact legacy install-exec-hook alias from pinned src/Makefile.am
            # ec403beb. Validate but never follow/copy it or any other link.
            if component=="libunibreak" and rel=="lib/liblinebreak.a":
                need(stat.S_ISLNK(s.st_mode) and os.readlink(p)=="libunibreak.a","unreviewed libunibreak alias")
                excluded+=1;continue
            need(stat.S_ISREG(s.st_mode) and s.st_nlink==1,"unexpected linked/special install object")
            if rel in required|optional:
                b=read_regular(p);data[rel]=b;total+=len(b);need(total<=MAX_PAYLOAD,"prefix capture payload cap")
            else:
                need(not (rel.startswith("include/") or rel.startswith("lib/pkgconfig/") or rel.startswith("lib/") and rel.endswith(".a")),"unreviewed development path")
                excluded+=1
    profile(component,data)
    return data,excluded

def merge_base(validated,ident):
    """Merge only zlib+iconv raw development inputs from same exact stage."""
    return merge_components(validated,ident,BASE_COMPONENTS,"fresh-ffbuild-merged-base-prefix-v1")

def merge_foundation(validated,ident):
    return merge_components(validated,ident,FOUNDATION_COMPONENTS,"fresh-ffbuild-foundation-prefix-v1")

def merge_components(validated,ident,required,schema):
    identity(ident);combined={};components=set()
    for m,files in validated:
        c=m["component"];need(c not in components and m["identity"]==ident,"duplicate or cross-run prefix")
        expected=manifest(c,ident,files,m["raw_archive_digests"],m["excluded_install_entry_count"])
        need(canonical(expected)==canonical(m),"invalid prefix witness")
        for n,b in files.items():
            need(n.casefold() not in {p.casefold() for p in combined},"cross-component prefix path collision")
            combined[n]=b
        components.add(c)
    need(components==required and sum(map(len,combined.values()))<=MAX_PAYLOAD,"exact base prefix set or cap")
    return {"schema":schema,"identity":ident,"components":sorted(components),
            "files":{n:record(b) for n,b in sorted(combined.items())},"readonly_mount_verified":False,
            "downstream_component_link_proof_verified":False,"release_authorized":False},combined

def materialize_base(validated,ident,dest):
    """Fresh owned host path; caller must inspect actual RO bind separately."""
    need(os.name=="posix","Linux materialized prefix required")
    m,files=merge_base(validated,ident)
    _materialize(m,files,dest)
    return m

def materialize_zlib_dependency(validated,ident,dest):
    """Only independently accepted raw zlib prefix, never an opaque base."""
    need(os.name=="posix","Linux materialized prefix required")
    m,files=validated
    expected=manifest("zlib",ident,files,m["raw_archive_digests"],m["excluded_install_entry_count"])
    need(canonical(expected)==canonical(m),"invalid zlib dependency prefix witness")
    result={"schema":"fresh-ffbuild-zlib-dependency-prefix-v1","identity":ident,"components":["zlib"],
            "files":{n:record(b) for n,b in sorted(files.items())},"readonly_mount_verified":False,
            "downstream_component_link_proof_verified":False,"release_authorized":False}
    _materialize(result,files,dest)
    return result

def _materialize(m,files,dest):
    own_dir(dest.parent);need(not dest.exists() and not dest.is_symlink(),"fresh prefix root required")
    dest.mkdir(mode=0o755)
    for n,b in sorted(files.items()):
        p=dest/n;p.parent.mkdir(parents=True,exist_ok=True);own_dir(p.parent)
        with p.open("xb") as f:f.write(b)
        p.chmod(0o644)
    for parent,dirs,_ in os.walk(dest):
        Path(parent).chmod(0o755)
    verify_materialized(dest,m)

def verify_materialized_base(root,expected):
    need(expected.get("schema")=="fresh-ffbuild-merged-base-prefix-v1","base prefix schema")
    return verify_materialized(root,expected)

def verify_materialized(root,expected):
    """Host/guest rehash of one exact allowed prefix; not a mount proof."""
    need(os.name=="posix","Linux prefix verification required")
    own_dir(root)
    need(type(expected) is dict and expected.get("schema") in ("fresh-ffbuild-merged-base-prefix-v1","fresh-ffbuild-zlib-dependency-prefix-v1","fresh-ffbuild-foundation-prefix-v1") and
         expected.get("components")==(sorted(BASE_COMPONENTS) if expected["schema"]=="fresh-ffbuild-merged-base-prefix-v1" else sorted(FOUNDATION_COMPONENTS) if expected["schema"]=="fresh-ffbuild-foundation-prefix-v1" else ["zlib"]) and expected.get("readonly_mount_verified") is False and
         expected.get("downstream_component_link_proof_verified") is False and expected.get("release_authorized") is False,"invalid merged prefix witness")
    identity(expected["identity"])
    rows=expected["files"];need(type(rows) is dict and 0<len(rows)<=MAX_FILES,"merged file count")
    names=set(rows);allowed=set();required=set()
    for c in expected["components"]:
        req,opt,_=PROFILES[c];allowed|=req|opt;required|=req
    need(required<=names<=allowed,"unexpected or missing merged prefix path")
    dirs={str(p.parent) for n in names for p in [Path(path_name(n))] if str(p.parent)!="."}
    for n in list(dirs):
        dirs|={str(p) for p in Path(n).parents if str(p)!="."}
    seen=set();observed_dirs=set();total=0
    def fail(exc):raise exc
    for parent,subdirs,files in os.walk(root,followlinks=False,onerror=fail):
        need(len(seen)+len(observed_dirs)+len(subdirs)+len(files)<=MAX_SCAN,"merged verification entry bound")
        base=Path(parent);own_dir(base);need(stat.S_IMODE(base.lstat().st_mode)==0o755,"merged directory mode")
        for name in subdirs:
            p=base/name;need(stat.S_ISDIR(p.lstat().st_mode) and not p.is_symlink(),"merged directory link")
            rel=p.relative_to(root).as_posix();need(rel in dirs and rel not in observed_dirs,"merged directory set")
            observed_dirs.add(rel)
        for name in files:
            p=base/name;rel=p.relative_to(root).as_posix();need(rel in names and rel not in seen,"merged file set")
            raw=read_regular(p);need(record(raw)==rows[rel],"merged file hash/mode mismatch")
            seen.add(rel);total+=len(raw);need(total<=MAX_PAYLOAD,"merged verify byte bound")
    need(seen==names and observed_dirs==dirs,"incomplete merged prefix")
    return {"manifest_sha256":sha(canonical(expected)),"files_verified":len(seen),"payload_bytes_verified":total,
            "actual_readonly_mount_verified":False,"release_authorized":False}
