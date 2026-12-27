"""Same-run fresh component input staging; no build, reuse or release claims."""
from __future__ import annotations
import hashlib
import errno
import gzip
import tarfile
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
try:
    import resource
except ImportError:
    resource = None
import staged_source_manifest as manifest

REPOSITORY="blastmann/rillframe-media-runtime"
PRODUCER_REF="refs/heads/feat/windows-link-evidence-20261226"
VERSION=re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}\Z")
RUN=re.compile(r"[1-9][0-9]{0,17}\Z")
UPSTREAM_RECIPE_REVISION="a205323295fe2ab7b3b7c459c73cd5b025fdce48"
# This is the first forward source group, not a historical archive inventory.
PROFILE = (
    ("zlib", "https://github.com/madler/zlib.git", "https://github.com/madler/zlib.git",
     "3a4e51569cbdf19726935cd308e69d395d051935","ae63bca03b80a7bcaad0afb79200836811328fc6","sources/zlib"),
    ("libiconv", "https://git.savannah.gnu.org/git/libiconv.git", "https://https.git.savannah.gnu.org/git/libiconv.git",
     "71d2eed23e94264abb1fff81a2caedff0a6ce170", "74970974c10efbc151f418a920baac6603e05db3", "sources/iconv"),
    ("gnulib", "https://git.savannah.gnu.org/git/gnulib.git", "https://https.git.savannah.gnu.org/git/gnulib.git",
     "8682727b796eb810e023bcdbe9a92f3ae6089952", "a1939b311e2c67b58ec9259248ad777c3fc05ef1", "sources/iconv/gnulib"),
)
COMPONENTS=(
    {"component":"zlib","recipe":"scripts.d/20-zlib.sh","staged_recipe":"recipes/20-zlib.sh",
     "recipe_sha256":"6c5b86437a89edb3ee7399a441cc7c036d0a2108b9c94ed8cdf571a3d4ef3556",
     "sources":["zlib"],"planned_output_names":["libz.a"]},
    {"component":"libiconv","recipe":"scripts.d/20-libiconv.sh","staged_recipe":"recipes/20-libiconv.sh",
     "recipe_sha256":"33d34303613a27ddced7d130f668de5b75d566768bd87738571311d6119ecebf",
     "sources":["libiconv","gnulib"],"planned_output_names":["libcharset.a","libiconv.a"]},
)
FIXED_COMPONENT_FILES=("zlib_ffbuild_recipe.sh","libiconv_ffbuild_recipe.sh")
BASE_GROUP="base"
LIBPNG_GROUP="base-libpng"
XZ_GROUP="base-xz"
FOUNDATION_GROUP="foundation-v1"
# Verified original official GitHub exact commit/tree (nontruncated metadata,
# no gitlinks/symlinks; this is a fresh fetch pin, not a historical byte claim).
LIBPNG_SPEC=("libpng","https://github.com/glennrp/libpng.git","https://github.com/glennrp/libpng.git",
             "cd08bc1a156bbea2a981977936c7405d985a06f6","3137b85cd39507443a082b17cec1f0fa7ee13e13","sources/libpng")
LIBPNG_COMPONENT={"component":"libpng","recipe":"scripts.d/25-libpng.sh","staged_recipe":"recipes/25-libpng.sh",
                  "recipe_sha256":"7535392dee42f8f6fa68031a349598681a8277c34c93f85772bee5ad44f7d5b9",
                  "sources":["libpng"],"planned_output_names":["libpng18.a"],
                  "declared_source_version":"1.8.0.git","required_development_prefix":["zlib"]}

# Original fixed upstream commit and independently observed Git tree;
# exact 575 entries, no Gitlinks/symlinks. No historic source-byte claim.
XZ_SPEC=("xz","https://github.com/tukaani-project/xz.git","https://github.com/tukaani-project/xz.git",
         "59fe283691c0d18793e3aad43cdf45ea700a3972","da12aa5e66365d669f31b9b545895733a6ee626d","sources/xz")
XZ_COMPONENT={"component":"xz","recipe":"scripts.d/25-xz.sh","staged_recipe":"recipes/25-xz.sh",
              "recipe_sha256":"cefeb5a7d9525b4eec59a9648cc96939fe6bfa4648135b3ab53cb85b2c685245",
              "sources":["xz"],"planned_output_names":["liblzma.a"],
              "declared_source_version":"5.8.5","required_development_prefix":["libiconv","zlib"]}


# Fixed first leaf tranche; exact official nontruncated full Git trees, no
# gitlinks/symlinks. Source-only pins; not a verified build/install profile.
LEAF_B_GROUP="base-leaf-b"
LEAF_B_SPECS=(
    ("ogg","https://github.com/xiph/ogg.git","https://github.com/xiph/ogg.git",
     "06a5e0262cdc28aa4ae6797627a783b5010440f0","64942becdcbd17cf063a72027b89f71f94accbb8","sources/ogg"),
    ("gmp","https://github.com/BtbN/gmplib.git","https://github.com/BtbN/gmplib.git",
     "f9095918ead819c0a2340232891b5acac24b8085","9487f9bc0086cf7d05de22c322c74431b2a63ff5","sources/gmp"),
    ("libsamplerate","https://github.com/libsndfile/libsamplerate.git","https://github.com/libsndfile/libsamplerate.git",
     "0844c208f683527c08ea8a80acc13b398aa9c8bf","aaeafa8675eca452a6b38dfa1918290e0e495137","sources/libsamplerate"),
)
LEAF_B_COMPONENTS=(
    {"component":"ogg","recipe":"scripts.d/25-libogg.sh","staged_recipe":"recipes/25-libogg.sh",
     "recipe_sha256":"f72086b3d86824174bacb8ee4fd4f966c9e13fd8a8242821f429252c77b6e585",
     "sources":["ogg"],"planned_output_names":["libogg.a"]},
    {"component":"gmp","recipe":"scripts.d/25-gmp.sh","staged_recipe":"recipes/25-gmp.sh",
     "recipe_sha256":"9f984dc1f9e153d8ea10a6a163396f116cbad44e5b5048837a85c46502fbd9ec",
     "sources":["gmp"],"planned_output_names":["libgmp.a"]},
    {"component":"libsamplerate","recipe":"scripts.d/45-libsamplerate.sh","staged_recipe":"recipes/45-libsamplerate.sh",
     "recipe_sha256":"628de3f8d1f8f71a375bf743f103e5583802f946cf82a2d1474e125f6891dc1f",
     "sources":["libsamplerate"],"planned_output_names":["libsamplerate.a"]},
)
LEAF_B_RECIPE_FILES=("ogg_ffbuild_recipe.sh","gmp_ffbuild_recipe.sh","libsamplerate_ffbuild_recipe.sh")


# Fixed leaf A full trees, including exact in-tree symlinks. No build claims.
LEAF_A_GROUP="base-leaf-a"
LEAF_A_SPECS=(
    ("brotli","https://github.com/google/brotli.git","https://github.com/google/brotli.git",
     "eb91887887564007363be8e098a1809bae3967b0","b2d36507c2af5c52da038d01fe0f57033a5dd05b","sources/brotli"),
    ("zstd","https://github.com/facebook/zstd.git","https://github.com/facebook/zstd.git",
     "9943ea1f2693dc150750b9b90ab728544431091d","fb73124be58775f9a9e5a5070b8fdde99fc5170b","sources/zstd"),
    ("fribidi","https://github.com/fribidi/fribidi.git","https://github.com/fribidi/fribidi.git",
     "15393e4937aa95bcf865d92143735746aeb654fa","adeb99f1d2cca22790e151451aaa844db4214e5c","sources/fribidi"),
    ("libunibreak","https://github.com/adah1972/libunibreak.git","https://github.com/adah1972/libunibreak.git",
     "9266fa15190eb2017476e6315b5176143a8f80b3","e08db17a199760e3ef5469e4335a3d5447a7f428","sources/libunibreak"),
)
LEAF_A_COMPONENTS=(
    {"component":"brotli","recipe":"scripts.d/45-brotli.sh","staged_recipe":"recipes/45-brotli.sh",
     "recipe_sha256":"fc315a0ef8d04fb3f8d6354f8a2c8d7f9be7e13a6972d8646362876e143d31fe",
     "sources":["brotli"],"planned_output_names":["libbrotlicommon.a", "libbrotlidec.a", "libbrotlienc.a"]},
    {"component":"zstd","recipe":"scripts.d/45-zstd.sh","staged_recipe":"recipes/45-zstd.sh",
     "recipe_sha256":"14a97059bea7ec35056ace95c8bfa132dbe1f659641054b5c6a65d376847cbe1",
     "sources":["zstd"],"planned_output_names":["libzstd.a"]},
    {"component":"fribidi","recipe":"scripts.d/25-fribidi.sh","staged_recipe":"recipes/25-fribidi.sh",
     "recipe_sha256":"30c4aae070327a1b5804350d7995f18642013ee57c952fb6aee982acea51ce76",
     "sources":["fribidi"],"planned_output_names":["libfribidi.a"]},
    {"component":"libunibreak","recipe":"scripts.d/45-libunibreak.sh","staged_recipe":"recipes/45-libunibreak.sh",
     "recipe_sha256":"218c20661bb8b63b67b18bc442de2d113d634c72872ef470fae183a3aa13393b",
     "sources":["libunibreak"],"planned_output_names":["libunibreak.a"]},
)
LEAF_A_RECIPE_FILES=('brotli_ffbuild_recipe.sh', 'zstd_ffbuild_recipe.sh', 'fribidi_ffbuild_recipe.sh', 'libunibreak_ffbuild_recipe.sh')


# Fixed leaf-C full trees, no gitlinks/symlinks, no build/notice acceptance.
LEAF_C_GROUP="base-leaf-c"
LEAF_C_SPECS=(
    ("lcms2","https://github.com/mm2/Little-CMS.git","https://github.com/mm2/Little-CMS.git",
     "98220431139b5d71a9543fa8505e94846dc8fcdf","18034b97cbaf5179779daff2bb85e427fbcc3056","sources/lcms2"),
    ("libxml2","https://github.com/GNOME/libxml2.git","https://github.com/GNOME/libxml2.git",
     "83ef3a465137a5cbddd9a41a3f426ffb105d6510","be449448cad73bc1abb609c1224bc0695efbc2f7","sources/libxml2"),
)
LEAF_C_COMPONENTS=(
    {"component":"lcms2","recipe":"scripts.d/45-lcms2.sh","staged_recipe":"recipes/45-lcms2.sh",
     "recipe_sha256":"c3a5b26a209d943b8fcf42ef0dfd74f498ec449d96015864493450351d67ff1c",
     "sources":["lcms2"],"planned_output_names":["liblcms2.a", "liblcms2_fast_float.a", "liblcms2_threaded.a"]},
    {"component":"libxml2","recipe":"scripts.d/25-libxml2.sh","staged_recipe":"recipes/25-libxml2.sh",
     "recipe_sha256":"dbd43da03db0e67a1a0a6e4d7a567af142693f305cb84a1dae09eb4cbf77a021",
     "sources":["libxml2"],"planned_output_names":["libxml2.a"],"required_development_prefix":["libiconv","zlib"]},
)
LEAF_C_RECIPE_FILES=('lcms2_ffbuild_recipe.sh', 'libxml2_ffbuild_recipe.sh')


def source_profile(group=BASE_GROUP):
    # Fixed internal profile only: no caller-injected repository/recipe or
    # artifact-driven selection. Existing three-source group stays default.
    need(type(group) is str and group in (BASE_GROUP,LIBPNG_GROUP,XZ_GROUP,FOUNDATION_GROUP,LEAF_B_GROUP,LEAF_A_GROUP,LEAF_C_GROUP),"Unknown fixed source group")
    if group==BASE_GROUP:return PROFILE,COMPONENTS,FIXED_COMPONENT_FILES
    if group==LIBPNG_GROUP:return PROFILE+(LIBPNG_SPEC,),COMPONENTS+(LIBPNG_COMPONENT,),FIXED_COMPONENT_FILES+("libpng_ffbuild_recipe.sh",)
    if group==FOUNDATION_GROUP:return PROFILE+(LIBPNG_SPEC,XZ_SPEC),COMPONENTS+(LIBPNG_COMPONENT,XZ_COMPONENT),FIXED_COMPONENT_FILES+("libpng_ffbuild_recipe.sh","xz_ffbuild_recipe.sh")
    if group==XZ_GROUP:return PROFILE+(XZ_SPEC,),COMPONENTS+(XZ_COMPONENT,),FIXED_COMPONENT_FILES+("xz_ffbuild_recipe.sh",)
    if group==LEAF_C_GROUP:return PROFILE+LEAF_C_SPECS,COMPONENTS+LEAF_C_COMPONENTS,FIXED_COMPONENT_FILES+LEAF_C_RECIPE_FILES
    if group==LEAF_A_GROUP:return PROFILE+LEAF_A_SPECS,COMPONENTS+LEAF_A_COMPONENTS,FIXED_COMPONENT_FILES+LEAF_A_RECIPE_FILES
    return PROFILE+LEAF_B_SPECS,COMPONENTS+LEAF_B_COMPONENTS,FIXED_COMPONENT_FILES+LEAF_B_RECIPE_FILES

def source_group_from_env(env):
    group=env.get("RILLFRAME_SOURCE_GROUP",BASE_GROUP)
    source_profile(group)
    return group

OUTPUT="fresh-ffbuild-source-stage-out"
FILE_CAP = 384 * 1024**2
RAW_CAP = 384 * 1024**2
ART_CAP = 192 * 1024**2
SCRATCH_CAP = 1024**3
BLOB_CAP = 60_000
META_CAP = 8 * 1024**2
HEX = re.compile(rb"[0-9a-f]{40}")

# Fixed diagnostics only. No URLs, command output, paths or exception text
# enter Actions logs. A network retry is a new request to the same pinned
# endpoint, not an alternate source or a reuse of prior artifact data.
PHASE="identity"
COMMAND_STEP=None
SOURCE_ROLE=None
RETRY_COUNT=0
TRANSIENT_HTTP=(502,503,504)
class TransientGitFetch(ValueError): pass
class TransientHead(ValueError): pass

COMMAND_STEPS=("preflight","open_io","spawn","monitor","postflight","reap","read_output")


def command_step(value):
    global COMMAND_STEP
    need(value is None or value in COMMAND_STEPS,"unknown command diagnostic step")
    COMMAND_STEP=value


def phase(value):
    global PHASE
    PHASE=value
    command_step(None)

def diagnostic_reason(exc):
    if isinstance(exc,TransientGitFetch):return "git_transient_exhausted"
    if isinstance(exc,TransientHead):return "head_http_transient_exhausted"
    if type(exc) is ValueError:
        known={"original canonical relocation mismatch":"original_identity",
               "canonical service mismatch":"canonical_identity",
               "unapproved redirect":"redirect_refused",
               "exact commit mismatch":"commit_mismatch","exact tree mismatch":"tree_mismatch",
               "independent canonical root mismatch":"root_tree_mismatch",
               "bounded command failed":"command_failed","command deadline":"command_deadline",
               "command output cap":"command_output_cap","proof deadline":"proof_deadline",
               "sampled scratch cap":"scratch_cap","exact recipe changed":"recipe_mismatch"}
        return known.get(exc.args[0] if len(exc.args)==1 and type(exc.args[0]) is str else None,"validation_refused")
    if isinstance(exc,(TimeoutError,ConnectionResetError)):return "network_timeout_or_reset"
    if isinstance(exc,urllib.error.URLError):return "network_refused"
    if isinstance(exc,OSError):
        # Never emit exception text, filename, argv, errno string or stderr.
        # Only stable fixed categories, including platform-optional errno keys.
        groups=(("io_no_space",("ENOSPC",)),("io_quota",("EDQUOT",)),
                ("io_path_exists",("EEXIST",)),("io_path_missing",("ENOENT",)),
                ("io_permission",("EACCES","EPERM")),("io_readonly",("EROFS",)),
                ("io_descriptor_limit",("EMFILE","ENFILE")),("io_resource_limit",("ENOMEM","EAGAIN")),
                ("io_path_type",("ENOTDIR","EISDIR","ELOOP")),("io_device",("EIO",)),
                ("io_stale",("ESTALE",)),("io_process_gone",("ESRCH",)),("io_pipe",("EPIPE",)))
        for code,names in groups:
            if any(hasattr(errno,name) and exc.errno==getattr(errno,name) for name in names):return code
        return "io_refused"
    return "other_refused"

def git_transient(stderr, url):
    # Single exact Git C-locale fatal message for this fixed direct HTTPS
    # endpoint only. Do not retry mixed errors, fsck/pin failures, redirects,
    # authentication, rate limits, TLS certificate failures or generic RPC.
    if type(stderr) is not bytes or not 0<len(stderr)<=4096:return False
    prefix=b"fatal: unable to access '"+url.encode("ascii")
    for suffix in (b"': ",b"/': "):
        if stderr.startswith(prefix+suffix):
            rest=stderr[len(prefix+suffix):]
            return rest in tuple(b"The requested URL returned error: "+str(x).encode()+b"\n" for x in TRANSIENT_HTTP) + (
                b"Recv failure: Connection reset by peer\n",b"Connection timed out\n")
    return False

def retry_pause(check):
    global RETRY_COUNT
    check()
    RETRY_COUNT+=1
    time.sleep(2)
    check()

def need(ok, msg):
    if not ok:
        raise ValueError(msg)

def sha_file(f):
    with f.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def size(root):
    total = 0
    for parent, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if not Path(parent,d).is_symlink()]
        for name in files:
            try:
                s = Path(parent,name).lstat()
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    raise
                # A live Git command can atomically rename config.lock after
                # enumeration. This sampled check counts the remaining files;
                # the unchanged postflight check counts the finished tree.
                continue
            if stat.S_ISREG(s.st_mode):
                total += s.st_size
    return total

def limits():
    need(resource is not None, "Linux resource bounds required")
    resource.setrlimit(resource.RLIMIT_FSIZE, (FILE_CAP,FILE_CAP))
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))

class Runner:
    def __init__(self, scratch, output):
        self.scratch, self.output = scratch, output
        self.deadline = time.monotonic()+14*60
        home=scratch/"home"; home.mkdir()
        self.env={"PATH":os.defpath+":/usr/bin:/usr/local/bin","HOME":str(home),"LANG":"C","LC_ALL":"C",
                  "TMPDIR":str(scratch),"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0"}
    def check(self):
        need(time.monotonic()<self.deadline, "proof deadline")
        need(size(self.scratch)+size(self.output)<=SCRATCH_CAP, "sampled scratch cap")
    def run(self, argv, cwd, *, stdin=None, target=None, cap=META_CAP, fetch_url=None):
        command_step("preflight")
        self.check()
        log=self.scratch/"cmd.stdout"; err=self.scratch/"cmd.stderr"; out=target or log
        if stdin is not None:
            need(stdin.is_file() and not stdin.is_symlink(), "invalid controlled command input")
        command_step("open_io")
        with out.open("wb") as stdout, err.open("wb") as stderr, (stdin.open("rb") if stdin else open(os.devnull,"rb")) as inp:
            command_step("spawn")
            p=subprocess.Popen(argv,cwd=cwd,env=self.env,stdin=inp,stdout=stdout,stderr=stderr,start_new_session=True,preexec_fn=limits)
            try:
                command_step("monitor")
                until=min(self.deadline,time.monotonic()+240)
                while p.poll() is None:
                    need(time.monotonic()<until,"command deadline")
                    need(out.stat().st_size<=cap and err.stat().st_size<=1024**2,"command output cap")
                    self.check();time.sleep(.25)
                need(out.stat().st_size<=cap and err.stat().st_size<=1024**2,"command output cap")
                if (p.returncode==128 and fetch_url is not None and err.stat().st_size<=4096
                        and git_transient(err.read_bytes(),fetch_url)):
                    raise TransientGitFetch("transient exact Git transport")
                need(p.returncode==0,"bounded command failed")
                command_step("postflight")
                self.check()
            finally:
                previous_step=COMMAND_STEP
                command_step("reap")
                try: os.killpg(p.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                p.wait()
                # Preserve original failure location when owned cleanup succeeds.
                command_step(previous_step)
        command_step("read_output")
        result=None if target else log.read_bytes()
        command_step(None)
        return result

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def head(url):
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    req=urllib.request.Request(url, method="HEAD", headers={"Accept-Encoding":"identity","User-Agent":"rillframe-paired-stage"})
    try:
        with op.open(req,timeout=15) as r:
            need(r.geturl()==url,"unapproved redirect")
            return r.status,r.headers
    except urllib.error.HTTPError as e:
        with e: return e.code,e.headers

def checked_head(url, check):
    for attempt in range(2):
        check()
        try:
            status,h=head(url)
        except (TimeoutError,ConnectionResetError,urllib.error.URLError) as exc:
            transient=isinstance(exc,(TimeoutError,ConnectionResetError)) or (
                isinstance(exc,urllib.error.URLError) and isinstance(exc.reason,(TimeoutError,ConnectionResetError)))
            if not transient or attempt:raise
        else:
            if status not in TRANSIENT_HTTP:return status,h
            if attempt:raise TransientHead("transient exact HEAD status exhausted")
        retry_pause(check)
    raise AssertionError("unreachable HEAD retry")

def canonical_identity(original, canonical, check=lambda:None):
    suffix="/info/refs?service=git-upload-pack"
    phase("canonical_original")
    status,h=checked_head(original+suffix,check)
    need(status==302 and h.get("Location")==canonical+suffix,"original canonical relocation mismatch")
    phase("canonical_destination")
    status,h=checked_head(canonical+suffix,check)
    need(status==200 and h.get("Content-Type")=="application/x-git-upload-pack-advertisement","canonical service mismatch")
    return {"original":original,"canonical":canonical,"original_head_status":302,"canonical_head_status":200,"redirects_followed":False}

def parse_tree(data, dest):
    need(type(data) is bytes and 0<len(data)<=META_CAP and data.endswith(b"\0"),"invalid tree listing")
    rows=data[:-1].split(b"\0");need(0<len(rows)<=BLOB_CAP,"tree row bound")
    result=[];names=set()
    for row in rows:
        fields,sep,path=row.partition(b"\t");fields=fields.split(b" ")
        need(sep and len(fields)==3 and fields[0] in (b"100644",b"100755",b"120000") and fields[1]==b"blob" and HEX.fullmatch(fields[2]),"unexplained gitlink/special tree mode")
        name=path.decode("utf-8",errors="strict")
        manifest.path_parts(dest+"/"+name)
        need(name not in names,"duplicate path")
        names.add(name);result.append((name,fields[0].decode(),fields[2].decode()))
    for n in names:
        parts=n.split("/")
        need(not any("/".join(parts[:i]) in names for i in range(1,len(parts))),"file or symlink ancestor")
    return result

def tree_hash(rows):
    # Reconstruct nested canonical tree from all leaves; empty directories omitted by
    # ls-tree -r would change the root and therefore fail closed.
    root={}
    for name,mode,oid in rows:
        d=root;parts=name.split("/")
        for n in parts[:-1]:
            child=d.setdefault(n,{})
            need(isinstance(child,dict),"tree prefix collision")
            d=child
        need(parts[-1] not in d,"duplicate tree leaf")
        d[parts[-1]]=(mode,oid)
    def tree(d):
        values=[]
        for n,v in d.items():
            raw=n.encode("utf-8")
            if isinstance(v,dict):
                mode="40000";oid=tree(v);order=raw+b"/"
            else:
                mode,oid=v;order=raw
            values.append((order,mode.encode()+b" "+raw+b"\0"+bytes.fromhex(oid)))
        payload=b"".join(x for _,x in sorted(values))
        return hashlib.sha1(b"tree "+str(len(payload)).encode()+b"\0"+payload).hexdigest()
    return tree(root)

def nested_preflight(parent_rows, child_name):
    # Exact paired recipe permits only a mount absent from parent's tracked tree.
    need(all(name!=child_name and not name.startswith(child_name+"/") for name,_,_ in parent_rows),
         "nested mount collides with tracked parent path")

def parse_sizes(data, ids):
    need(data.endswith(b"\n") and len(data)<=META_CAP,"size response bound")
    lines=data[:-1].split(b"\n");need(len(lines)==len(ids),"size response count")
    out={}
    for line,oid in zip(lines,ids,strict=True):
        words=line.split(b" ")
        need(len(words)==3 and words[0]==oid.encode() and words[1]==b"blob" and re.fullmatch(rb"0|[1-9][0-9]*",words[2]),"unexpected blob metadata")
        n=int(words[2]);need(n<=FILE_CAP,"blob size limit");out[oid]=n
    return out

def no_symlink_chain(path):
    need(path.is_absolute(),"absolute owned path required")
    for p in (path,*path.parents):
        need(p.is_dir() and not p.is_symlink(),"symlink or nondirectory ancestor")

def safe_mkdir(root, relative):
    p=root
    need(p.is_dir() and not p.is_symlink(),"owned destination must be directory")
    for part in relative.split("/") if relative else ():
        p=p/part
        try:p.mkdir()
        except FileExistsError:pass
        need(p.is_dir() and not p.is_symlink(),"unsafe destination ancestor")
    return p

def relative_link(path, target):
    manifest.target_parts(target)
    parts=path.split("/")[:-1]
    for n in target.split("/"):
        if n=="..":
            need(bool(parts),"source symlink escape");parts.pop()
        elif n!=".":parts.append(n)
    need(bool(parts),"source symlink targets repository root")
    return "/".join(parts)

def validate_repo_links(rows, links):
    # Validate the actual symlink graph before creation; no symlink may cross
    # repository root, follow dangling targets, or enter a file as directory.
    modes={name:mode for name,mode,_ in rows};dirs={""}
    for name in modes:
        parts=name.split("/")
        dirs.update("/".join(parts[:i]) for i in range(1,len(parts)))
    for name,target in links.items():
        queued=target.split("/");current=name.split("/")[:-1];hops=0
        steps=0
        while queued:
            steps+=1;need(steps<=4096,"link resolution budget")
            p=queued.pop(0)
            if p==".":continue
            if p=="..":
                need(bool(current),"symlink graph escapes repository")
                current.pop();continue
            current.append(p);key="/".join(current)
            if key in links:
                hops+=1;need(hops<=64,"cyclic symlink graph")
                current.pop();queued=links[key].split("/")+queued
            elif queued:
                need(key in dirs,"symlink crosses non-directory")
            else:
                need(key in modes or key in dirs,"dangling symlink")
        need(bool(current),"symlink resolves repository root")

def materialize_stream(stream, rows, sizes, dest, *, cap=RAW_CAP, check=lambda:None):
    need(sum(sizes[oid] for _,_,oid in rows)<=cap,"tracked payload cap")
    need(not dest.exists() and not dest.is_symlink(),"destination already exists")
    no_symlink_chain(dest.parent)
    dest.mkdir()
    receipt=[];links=[];link_texts={}
    # A duplicate OID has distinct paths. Request one response per leaf so
    # no unbounded caching, arbitrary extraction or source execution.
    for name,mode,oid in rows:
        check();n=sizes[oid]
        header=stream.readline(128)
        need(header==f"{oid} blob {n}\n".encode(),"unexpected batch blob header")
        need(n<=cap,"blob budget")
        parent=safe_mkdir(dest,name.rpartition("/")[0]);target=parent/name.rpartition("/")[2]
        need(not target.exists() and not target.is_symlink(),"destination leaf exists")
        digest=hashlib.sha256();git_hash=hashlib.sha1(b"blob "+str(n).encode()+b"\0")
        if mode=="120000":
            need(n<=manifest.MAX_LINK_BYTES,"symlink blob bound")
            data=stream.read(n);need(len(data)==n,"truncated symlink")
            digest.update(data);git_hash.update(data)
            text=data.decode("utf-8",errors="strict");relative_link(name,text);links.append((target,text));link_texts[name]=text
        else:
            with target.open("xb") as out:
                left=n
                while left:
                    check();data=stream.read(min(left,1024**2));need(bool(data),"truncated blob")
                    out.write(data);digest.update(data);git_hash.update(data);left-=len(data)
            target.chmod(0o755 if mode=="100755" else 0o644)
        need(stream.read(1)==b"\n" and git_hash.hexdigest()==oid,"blob SHA1 or framing mismatch")
        receipt.append({"path":name,"git_mode":mode,"git_blob":oid,"bytes":n,"sha256":digest.hexdigest()})
    need(stream.read(1)==b"","trailing batch output")
    validate_repo_links(rows,link_texts)
    # Links only after all regular paths are written; no following links to write files.
    for path,target in links:
        need(not path.exists() and not path.is_symlink(),"link path collision")
        os.symlink(target,path)
    return receipt

GIT=["git","-c","credential.helper=","-c","core.hooksPath=/dev/null","-c","protocol.allow=never",
     "-c","protocol.https.allow=always","-c","http.followRedirects=false","-c","fetch.fsckObjects=true",
     "-c","transfer.fsckObjects=true","-c","fetch.unpackLimit=1"]

def fresh_fetch(r,name,canonical,commit):
    for attempt in range(2):
        # Never reuse a half-fetched repository. Both are owned by the same
        # TemporaryDirectory and count against the existing scratch cap.
        repo=r.scratch/(name if not attempt else name+"-retry")
        phase("git_init_directory")
        repo.mkdir()
        phase("git_init_command")
        r.run(GIT+["init","--bare","."],repo)
        phase("git_fetch")
        try:
            r.run(GIT+["fetch","--no-tags","--no-recurse-submodules","--depth=1",canonical,commit],repo,fetch_url=canonical)
        except TransientGitFetch:
            if attempt:raise
            retry_pause(r.check)
            continue
        return repo
    raise AssertionError("unreachable Git retry")

def prepare(r, spec):
    global SOURCE_ROLE
    name,original,canonical,commit,tree,dest=spec
    SOURCE_ROLE=name
    if original==canonical:
        # Git will refuse redirects and authenticate the exact commit/tree.
        identity={"original":original,"canonical":canonical,"direct_https_fetch":True,"redirects_followed":False}
    else:
        identity=canonical_identity(original,canonical,r.check)
    repo=fresh_fetch(r,name,canonical,commit)
    phase("verify_commit")
    need(r.run(GIT+["rev-parse","FETCH_HEAD^{commit}"],repo).strip().decode()==commit,"exact commit mismatch")
    phase("verify_tree")
    need(r.run(GIT+["rev-parse",commit+"^{tree}"],repo).strip().decode()==tree,"exact tree mismatch")
    phase("git_fsck")
    r.run(GIT+["fsck","--strict","--no-reflogs",commit],repo)
    phase("git_inventory")
    rows=parse_tree(r.run(GIT+["ls-tree","-rz","--full-tree",tree],repo),dest)
    need(tree_hash(rows)==tree,"independent canonical root mismatch")
    ids=list(dict.fromkeys(oid for _,_,oid in rows));query=r.scratch/"oids"
    query.write_bytes(("\n".join(ids)+"\n").encode())
    sizes=parse_sizes(r.run(GIT+["cat-file","--batch-check"],repo,stdin=query),ids)
    return repo,identity,rows,sizes

def candidate_identity(env):
    # Reusable workflow_called jobs inherit the original manual dispatch event.
    need(env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_OS")=="Linux"
         and env.get("GITHUB_REPOSITORY")==REPOSITORY
         and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch"
         and env.get("GITHUB_REF")==PRODUCER_REF
         and env.get("GITHUB_RUN_ATTEMPT")=="1","Fresh hosted candidate dispatch required")
    commit=env.get("GITHUB_SHA","");version=env.get("RILLFRAME_CANDIDATE_VERSION","");run=env.get("GITHUB_RUN_ID","")
    need(re.fullmatch("[0-9a-f]{40}",commit) and VERSION.fullmatch(version) and RUN.fullmatch(run),"Candidate identity refused")
    return {"producer_revision":commit,"producer_ref":PRODUCER_REF,"candidate_version":version,"run_id":int(run),"run_attempt":1,
            "source_stage_artifact_name":f"rillframe-media-windows-source-stage-{version}-{commit}"}


def verify_tar(stream,raw_manifest,manifest_sha,*,deadline=None,cap=RAW_CAP):
    """Inspect actual generated USTAR stream; refuse all hidden/special rows."""
    expected=manifest.parse_manifest(raw_manifest,manifest_sha,deadline)
    need(len(expected["entries"])<=BLOB_CAP*2,"Stage archive entry bound")
    by_name={"stage/"+e["path"]:e for e in expected["entries"]}
    by_name["stage"]={"kind":"directory","mode":0o755}
    seen=set();used=0;payload=0
    def read(n,*,exact=True):
        nonlocal used
        if deadline is not None:manifest.check_time(deadline)
        need(0<=n<=1024**2 and used+n<=cap,"Raw stage archive cap")
        b=stream.read(n);used+=len(b)
        need(not exact or len(b)==n,"Truncated stage archive")
        return b
    while True:
        header=read(512)
        if header==b"\0"*512:
            need(read(512)==b"\0"*512,"Missing second tar terminator")
            break
        need(header[257:263]==b"ustar\0" and header[263:265]==b"00"
             and header[156:157] in (b"0",b"\0",b"5",b"2"),"Only plain USTAR regular/directory/symlink rows")
        try:member=tarfile.TarInfo.frombuf(header,"utf-8","strict")
        except (ValueError,tarfile.HeaderError,UnicodeError) as exc:raise ValueError("Invalid USTAR header") from exc
        name=member.name
        need(name in by_name and name not in seen,"Extra/duplicate stage archive path")
        seen.add(name);entry=by_name[name];kind=entry["kind"]
        needed_type={"file":(b"0",b"\0"),"directory":(b"5",),"symlink":(b"2",)}[kind]
        need(member.type in needed_type and member.mode==entry["mode"],"Stage archive type/mode mismatch")
        if kind=="file":
            need(member.size==entry["bytes"] and not member.linkname,"Stage archive file size/link mismatch")
            h=hashlib.sha256();left=member.size
            while left:
                b=read(min(left,1024**2));h.update(b);left-=len(b)
            need(h.hexdigest()==entry["sha256"],"Stage archive file digest mismatch")
            payload+=member.size
            pad=(-member.size)%512
            need(read(pad)==b"\0"*pad,"Nonzero tar payload padding")
        elif kind=="symlink":
            link=member.linkname.encode("utf-8",errors="strict")
            need(member.size==0 and member.linkname==entry["target"] and len(link)==entry["bytes"]
                 and hashlib.sha256(link).hexdigest()==entry["sha256"],"Stage archive symlink mismatch")
        else:need(member.size==0 and not member.linkname,"Unexpected directory payload")
    # Tar may pad to its record size, but no hidden following archive or data.
    while True:
        if used==cap:
            need(not stream.read(1),"Raw stage archive cap")
            break
        b=read(min(512,cap-used),exact=False)
        if not b:break
        need(len(b)==512 and b==b"\0"*512,"Nonzero/partial trailing tar record")
    need(seen==set(by_name),"Missing stage archive entries")
    need(payload==expected["counts"]["file_bytes"],"Stage archive byte count mismatch")
    return {"schema":"rillframe-fresh-stage-archive-verification-v1",
            "stage_manifest_sha256":manifest_sha,"verified_entry_count":len(seen)-1,
            "verified_file_bytes":payload,"raw_tar_bytes":used,"all_manifest_entries_match":True}


def source_group(tmp,output,cwd,identity,*,group=BASE_GROUP):
    profile,components,recipe_files=source_profile(group)
    import fresh_libiconv_index as iconv_index
    global SOURCE_ROLE
    phase("producer_identity")
    r=Runner(tmp,output);stage=r.scratch/"stage";stage.mkdir();stage.chmod(0o755)
    commit=identity["producer_revision"]
    need(r.run(GIT+["rev-parse","HEAD"],cwd).strip().decode()==commit,"producer revision mismatch")
    need(not r.run(GIT+["status","--porcelain","--untracked-files=no"],cwd),"tracked producer files changed")
    for role in ("sources","recipes","tools"):(stage/role).mkdir()
    phase("recipe_pins")
    for component,local in zip(components,recipe_files,strict=True):
        recipe=cwd/"windows"/local
        need(recipe.is_file() and not recipe.is_symlink() and sha_file(recipe)==component["recipe_sha256"],"exact recipe changed")
        shutil.copyfile(recipe,stage/component["staged_recipe"])
    for name in ("fresh_ffbuild_source_stage.py","staged_source_manifest.py","fresh_libiconv_index.py"):
        shutil.copyfile(cwd/"windows"/name,stage/"tools"/name)
    prep=[prepare(r,spec) for spec in profile]
    SOURCE_ROLE=None
    phase("aggregate_preflight")
    nested_preflight(prep[1][2],"gnulib")
    need(sum(len(item[2]) for item in prep)<=BLOB_CAP,"aggregate rows")
    total=sum(sum(item[3][oid] for _,_,oid in item[2]) for item in prep)
    need(total<=RAW_CAP,"aggregate tracked bytes")
    receipts=[];commit_metadata=None
    for spec,(repo,reference,rows,sizes) in zip(profile,prep,strict=True):
        name,original,canonical,ref,tree,dest=spec
        SOURCE_ROLE=name
        phase("materialize")
        query=r.scratch/"oids";query.write_bytes(("\n".join(oid for _,_,oid in rows)+"\n").encode())
        spool=r.scratch/"batch";payload=sum(sizes[oid] for _,_,oid in rows)
        cap=payload+128*len(rows);need(cap<=FILE_CAP,"batch spool bound")
        r.run(GIT+["cat-file","--batch"],repo,stdin=query,target=spool,cap=cap)
        need(size(r.scratch)+size(output)+payload<=SCRATCH_CAP,"predicted materialization scratch bound")
        with spool.open("rb") as stream:
            files=materialize_stream(stream,rows,sizes,stage/dest,cap=RAW_CAP,check=lambda:need(time.monotonic()<r.deadline,"stage deadline"))
        spool.unlink()
        if name=="libiconv":
            body,shallow,commit_metadata=iconv_index.capture_metadata(r,repo,ref,tree)
            (output/"libiconv.commit-body").write_bytes(body)
            (output/"libiconv.shallow").write_bytes(shallow)
            (output/"libiconv-commit-metadata.json").write_bytes(manifest.canonical_json(commit_metadata))
        shutil.rmtree(repo);r.check()
        receipts.append({"name":name,"reference":reference,"commit":ref,"tree":tree,"destination":dest,
                         "tracked_blob_count":len(rows),"tracked_bytes":payload,"files":files})
    SOURCE_ROLE=None
    phase("manifest_capture")
    raw=manifest.capture(str(stage),commit,deadline=r.deadline);need(len(raw)<=32*1024**2,"staged manifest bound")
    mf=output/"staged.json";mf.write_bytes(raw);digest=hashlib.sha256(raw).hexdigest()
    files=manifest.canonical_json({"schema":"fresh-ffbuild-full-git-trees-v1","repositories":receipts})
    need(len(files)<=32*1024**2,"blob receipt bound")
    (output/"full-git-trees.json").write_bytes(files)
    # Only verified stage bytes; never include Git repos, mutable output,
    # arbitrary source archives, credentials or prebuilt toolchain files.
    phase("archive_create")
    target=output/"staged-tree.tar.gz";raw_tar=r.scratch/"stage.tar"
    r.run(["tar","--format=ustar","-cf","-","-C",str(r.scratch),"stage"],r.scratch,target=raw_tar,cap=RAW_CAP)
    r.run(["gzip","-n","-c",str(raw_tar)],r.scratch,target=target,cap=ART_CAP);raw_tar.unlink()
    # Independently compare the compressed artifact actually produced against
    # the validated manifest. No extraction or hidden PAX/GNU entries.
    phase("archive_verify")
    with target.open("rb") as archive:
        with gzip.GzipFile(fileobj=archive,mode="rb") as stream:
            tar_verification=verify_tar(stream,raw,digest,deadline=r.deadline)
    (output/"archive-verification.json").write_bytes(manifest.canonical_json(tar_verification))
    phase("stage_reverify")
    verify=manifest.verify(str(stage),str(mf),digest)
    (output/"stage-verification.json").write_bytes(manifest.canonical_json(verify))
    evidence={f.name:{"sha256":sha_file(f),"bytes":f.stat().st_size} for f in sorted(output.iterdir())}
    need(commit_metadata is not None,"Actual libiconv Git metadata absent")
    receipt=make_receipt(identity,digest,total,evidence,commit_metadata,group=group)
    (output/"receipt.json").write_bytes(manifest.canonical_json(receipt))
    need(size(output)<=ART_CAP,"aggregate artifact cap");r.check()
    return receipt


def make_receipt(identity,stage_digest,tracked_bytes,evidence,commit_metadata,*,group=BASE_GROUP):
    profile,components,_=source_profile(group)
    need(type(identity) is dict and set(identity)=={"producer_revision","producer_ref","candidate_version","run_id","run_attempt","source_stage_artifact_name"},"Invalid identity fields")
    version,revision,run=identity["candidate_version"],identity["producer_revision"],identity["run_id"]
    need(type(version) is str and VERSION.fullmatch(version) and type(revision) is str and re.fullmatch("[0-9a-f]{40}",revision)
         and type(run) is int and RUN.fullmatch(str(run)) and type(identity["run_attempt"]) is int and identity["run_attempt"]==1
         and identity["producer_ref"]==PRODUCER_REF
         and identity["source_stage_artifact_name"]==f"rillframe-media-windows-source-stage-{version}-{revision}","Invalid candidate identity")
    need(type(tracked_bytes) is int and 0<tracked_bytes<=RAW_CAP and re.fullmatch("[0-9a-f]{64}",stage_digest),"Invalid staged source totals")
    need(set(evidence)=={"staged.json","full-git-trees.json","staged-tree.tar.gz","stage-verification.json","archive-verification.json","libiconv.commit-body","libiconv.shallow","libiconv-commit-metadata.json"},"Unexpected stage evidence set")
    need(all(type(row) is dict and set(row)=={"bytes","sha256"} and type(row["bytes"]) is int and 0<row["bytes"]<=ART_CAP and re.fullmatch("[0-9a-f]{64}",row["sha256"]) for row in evidence.values()),"Invalid staged evidence identity")
    need(evidence["staged.json"]["sha256"]==stage_digest and sum(row["bytes"] for row in evidence.values())<ART_CAP,"Stage evidence digest/cap")
    need(type(commit_metadata) is dict and set(commit_metadata)=={"schema","commit_object","shallow_boundary","metadata_from_same_fetch","original_commit_body_reconstructed","index_reconstructed","release_authorized"}
         and commit_metadata["schema"]=="fresh-libiconv-commit-metadata-v1"
         and commit_metadata["commit_object"]["commit"]==profile[1][3] and commit_metadata["commit_object"]["tree"]==profile[1][4]
         and commit_metadata["original_commit_body_reconstructed"] is False
         and commit_metadata["metadata_from_same_fetch"] is True and commit_metadata["index_reconstructed"] is False
         and commit_metadata["release_authorized"] is False,"Libiconv metadata claim mismatch")
    need(evidence["libiconv.commit-body"]=={"bytes":commit_metadata["commit_object"]["body_bytes"],"sha256":commit_metadata["commit_object"]["body_sha256"]}
         and evidence["libiconv.shallow"]=={"bytes":commit_metadata["shallow_boundary"]["shallow_file_bytes"],"sha256":commit_metadata["shallow_boundary"]["shallow_file_sha256"]}
         and evidence["libiconv-commit-metadata.json"]=={"bytes":len(manifest.canonical_json(commit_metadata)),"sha256":hashlib.sha256(manifest.canonical_json(commit_metadata)).hexdigest()},
         "Raw Git metadata/material binding mismatch")
    result={"schema":"rillframe-windows-fresh-source-group-v2",**identity,
            "libiconv_commit_metadata":commit_metadata,
            "upstream_recipe_revision":UPSTREAM_RECIPE_REVISION,"components":list(components),
            "source_repository_count":len(profile),"tracked_blob_bytes":tracked_bytes,
            "stage_manifest_sha256":stage_digest,"files":evidence,
            "status":"INITIAL_SOURCE_GROUP_STAGED_NOT_CONSUMED",
            "source_group_bytes_verified":True,"archive_entries_verified_against_stage_manifest":True,"same_run_build_consumed":False,
            "all_required_inputs_verified":False,"source_assembly_verified":False,
            "actual_complete_toolchain_source_verified":False,"opaque_ffbuild_inputs_replaced":False,
            "build_performed":False,"actual_link_closure_verified":False,
            "notice_completeness_verified":False,"relink_verified":False,
            "historical_binary_correspondence_verified":False,"release_authorized":False}
    if group==LIBPNG_GROUP:result.update(schema="rillframe-windows-fresh-source-group-v3",source_group=group,status="BASE_LIBPNG_SOURCE_GROUP_STAGED_NOT_CONSUMED")
    elif group==XZ_GROUP:result.update(schema="rillframe-windows-fresh-source-group-v3",source_group=group,status="BASE_XZ_SOURCE_GROUP_STAGED_NOT_CONSUMED")
    elif group==FOUNDATION_GROUP:result.update(schema="rillframe-windows-fresh-source-group-v3",source_group=group,status="FOUNDATION_SOURCE_GROUP_STAGED_NOT_CONSUMED")
    elif group==LEAF_C_GROUP:result.update(schema="rillframe-windows-fresh-source-group-v3",source_group=group,status="BASE_LEAF_C_SOURCE_GROUP_STAGED_NOT_CONSUMED")
    elif group==LEAF_A_GROUP:result.update(schema="rillframe-windows-fresh-source-group-v3",source_group=group,status="BASE_LEAF_A_SOURCE_GROUP_STAGED_NOT_CONSUMED")
    elif group==LEAF_B_GROUP:result.update(schema="rillframe-windows-fresh-source-group-v3",source_group=group,status="BASE_LEAF_B_SOURCE_GROUP_STAGED_NOT_CONSUMED")
    return result


def main():
    identity=candidate_identity(os.environ);group=source_group_from_env(os.environ)
    cwd=Path.cwd();output=cwd/OUTPUT
    need(not output.exists() and not output.is_symlink(),"output already exists")
    scratch_parent=Path(os.environ["RUNNER_TEMP"]);no_symlink_chain(scratch_parent)
    need(shutil.disk_usage(scratch_parent).free>=2*1024**3,"runner free-space floor")
    output.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix="fresh-ffbuild-source-",dir=scratch_parent) as temp:
            result=source_group(Path(temp),output,cwd,identity,group=group)
    except BaseException:
        shutil.rmtree(output);raise
    print(manifest.canonical_json({"status":result["status"],"stage_manifest_sha256":result["stage_manifest_sha256"],"candidate_version":result["candidate_version"]}).decode().strip())


def failure_record(exc):
    return {"schema":"fresh-source-stage-failure-v2","status":"FAILED_NO_ACCEPTANCE",
            "phase":PHASE,"command_step":COMMAND_STEP,"source_role":SOURCE_ROLE,"reason":diagnostic_reason(exc),
            "network_retry_count":RETRY_COUNT,"source_stage_accepted":False,"release_authorized":False}


if __name__=="__main__":
    try:main()
    except Exception as exc:
        import sys
        print(json.dumps(failure_record(exc),sort_keys=True),file=sys.stderr,flush=True)
        raise SystemExit("fresh_source_stage_refused")
