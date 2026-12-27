"""Hosted direct-media-v1 acquisition, no extraction/build/release.

Fixed source partitions share one first-attempt workflow run, but each gets
fresh bounded ephemeral scratch. Only a small digest receipt survives.
"""
from __future__ import annotations
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib

import direct_media_profile as profile
import fresh_ffbuild_source_stage as stage
import staged_source_manifest as manifest

REPO = "blastmann/rillframe-media-runtime"
REF = "refs/heads/proof/windows-direct-media-material-20261226"
WORKFLOW = ".github/workflows/windows-direct-media-material-review.yml"
RECEIPT = "direct-media-material-review-only.json"
MIB = 1024**2
MAX_ARCHIVE_ENTRIES = 20000
MAX_VENDOR_ENTRIES = 200000
# Fixed canonical lock-order inventory batches. The original 384 MiB
# expanded cap remains binding on every group and every individual archive.
VENDOR_CHUNKS = ((1,128),(129,192),(193,224),(225,255))
VENDOR_POLICY = "fixed-lock-ordinal-inventory-v2"
RECEIPT_SCHEMA = "direct-media-material-review-v2"
MAX_TAR_PADDING = 10240
MAX_RECEIPT = 64 * 1024


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return manifest.canonical_json(value)


def identity(env):
    fields = {"GITHUB_ACTIONS":"true", "RUNNER_OS":"Linux", "RUNNER_ENVIRONMENT":"github-hosted",
              "GITHUB_REPOSITORY":REPO, "GITHUB_REF":REF, "GITHUB_EVENT_NAME":"workflow_dispatch",
              "GITHUB_RUN_ATTEMPT":"1", "GITHUB_WORKFLOW_REF":f"{REPO}/{WORKFLOW}@{REF}",
              "RILLFRAME_DIRECT_REVIEW":"true"}
    need(all(env.get(k)==v for k,v in fields.items()), "fixed direct review identity")
    head=env.get("GITHUB_SHA", ""); run=env.get("GITHUB_RUN_ID", ""); version=env.get("RILLFRAME_CANDIDATE_VERSION", "")
    need(re.fullmatch(r"[0-9a-f]{40}",head) and stage.RUN.fullmatch(run) and stage.VERSION.fullmatch(version), "fixed direct review request")
    return {"repository":REPO,"ref":REF,"revision":head,"run_id":int(run),"run_attempt":1,"candidate_version":version}


def read_exact_owned(path, cap):
    stage.no_symlink_chain(path.parent)
    before=path.lstat(); need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<=before.st_size<=cap, "ordinary bounded material")
    with path.open("rb") as f:
        held=os.fstat(f.fileno()); key=lambda i:(i.st_dev,i.st_ino,i.st_size,i.st_mtime_ns,i.st_mode,i.st_nlink)
        need(key(held)==key(before),"material file identity")
        raw=f.read(cap+1);need(len(raw)==before.st_size and key(os.fstat(f.fileno()))==key(before) and key(path.lstat())==key(before),"material changed")
    return raw


def write_new(path, raw):
    stage.no_symlink_chain(path.parent)
    with path.open("xb") as f:f.write(raw)


def allowed_redirect(original, target):
    try:u=urllib.parse.urlsplit(target)
    except ValueError:return False
    if u.scheme!="https" or u.username is not None or u.password is not None or u.port is not None or u.fragment or len(target)>8192:return False
    if original==profile.CPP_ARCHIVE[1]:
        return u.netloc=="codeload.github.com" and not u.query and u.path in ("/microsoft/cppwinrt/tar.gz/2.0.250303.1", "/microsoft/cppwinrt/tar.gz/refs/tags/2.0.250303.1")
    # Fixed release assets may redirect once to GitHub's signed CDN URL.
    return original in {f"https://github.com/mesonbuild/wrapdb/releases/download/{profile.WRAPDB['tag']}/{x[0]}" for x in profile.WRAP_ASSETS} and u.netloc=="release-assets.githubusercontent.com" and u.path.startswith("/github-production-release-asset/") and bool(u.query)


class RejectRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


def download(url, destination, cap, digest, check, *, exact_size=None):
    """Only the callers' frozen profile/lock URLs; one explicitly allowed CDN hop."""
    need(type(cap) is int and 0<cap<=profile.VENDOR_MEMBER_CAP and profile.SHA256.fullmatch(digest),"download bounds")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),RejectRedirect())
    endpoint=url
    for hop in range(2):
        check()
        req=urllib.request.Request(endpoint,headers={"Accept-Encoding":"identity","User-Agent":"rillframe-direct-material-review/1"})
        try:response=opener.open(req,timeout=15)
        except urllib.error.HTTPError as e:
            with e:
                target=e.headers.get("Location","")
                need(e.code in (301,302,303,307,308),"direct material HTTP status")
                need(hop==0 and allowed_redirect(url,target),"direct material redirect refused")
                endpoint=target
            continue
        break
    else:raise ValueError("direct material redirect bound")
    with response:
        need(response.status==200 and response.geturl()==endpoint and response.headers.get("Content-Encoding","identity")=="identity","direct material response")
        length=response.headers.get("Content-Length")
        if length is not None:
            need(re.fullmatch(r"[0-9]{1,12}",length) and int(length)>0,"direct material content length")
            need(int(length)<=cap,"direct material content length cap")
            need(exact_size is None or int(length)==exact_size,"direct material content length differs")
        h=hashlib.sha256();used=0
        stage.no_symlink_chain(destination.parent)
        with destination.open("xb") as f:
            while True:
                check();data=response.read(min(1024**2,cap-used+1))
                if not data:break
                used+=len(data);need(used<=cap,"direct download byte cap")
                f.write(data);h.update(data)
        need(used>0 and (length is None or used==int(length)) and (exact_size is None or used==exact_size),"direct material received size differs")
        need(h.hexdigest()==digest,"direct material digest differs")
    check();return used


class PathInventory:
    def __init__(self, prefix):
        self.prefix=prefix;self.rows={};self.alias={};self.ancestors=set()
    def add(self, name, kind):
        need(type(name) is str and name and not name.startswith("/") and "//" not in name and "\\" not in name,"archive path spelling")
        if name.endswith("/"):
            need(kind=="directory","archive file trailing slash");name=name[:-1]
        components=name.split("/")
        need(components[0]==self.prefix and (kind=="directory" or len(components)>1),"archive root differs")
        manifest.path_parts("sources/"+name)
        # Every ancestor participates, even omitted directory records. Reject
        # case-fold aliases and collisions, including file-as-parent.
        for i in range(1,len(components)+1):
            path="/".join(components[:i]);fold=path.casefold();prior=self.alias.get(fold)
            need(prior is None or prior==path,"archive path alias");self.alias[fold]=path
            if i<len(components):
                need(self.rows.get(path)!="file","archive file ancestor");self.ancestors.add(path)
        need(name not in self.rows,"archive duplicate member")
        if kind=="file":need(name not in self.ancestors,"archive member has children")
        need(len(self.rows)<MAX_ARCHIVE_ENTRIES and len(self.alias)<=MAX_ARCHIVE_ENTRIES*2,"archive entry count")
        self.rows[name]=kind
        return name


def tar_inventory(path, prefix, raw_cap, check=lambda:None, *, expected_git_comment=None):
    """Observe actual gzip tar bytes without extraction or hidden entry types.

    Accept regular files/directories, bounded single GNU long names and an
    optional exact Git archive global comment. Refuse other PAX or extension
    records, links, sparse/device members and extra nonzero data. No source material is executed or extracted here.
    """
    inv=PathInventory(prefix);used=0;payload=0;entries=[];pending=None;comment=None
    with path.open("rb") as raw, gzip.GzipFile(fileobj=raw,mode="rb") as stream:
        def read(n,exact=True):
            nonlocal used
            check();need(0<=n<=MIB,"tar read bound");b=stream.read(n);used+=len(b)
            need(used<=raw_cap,"tar expanded cap")
            need(not exact or len(b)==n,"tar truncated")
            return b
        while True:
            header=read(512)
            if header==b"\0"*512:
                need(pending is None and read(512)==b"\0"*512,"tar termination")
                tail=read(MAX_TAR_PADDING+1,False);need(len(tail)<=MAX_TAR_PADDING and not any(tail) and read(1,False)==b"","tar trailing data")
                break
            magic=header[257:265]
            need(magic in (b"ustar\0"+b"00",b"ustar  \0"),"unsupported tar header")
            need(header[156:157] in (b"0",b"\0",b"5",b"L",b"g"),"unsupported tar entry")
            # No hidden suffix after NUL in raw path fields. GNU prefix area
            # is not a path; TarInfo handles its established fixed header.
            fields=[header[:100]]+([header[345:500]] if magic==b"ustar\0"+b"00" else [])
            for field in fields:
                _,sep,rest=field.partition(b"\0");need(not sep or not any(rest),"tar embedded alias")
            need(not any(header[157:257]),"tar link target unexpected")
            try:i=tarfile.TarInfo.frombuf(header,"utf-8","strict")
            except (ValueError,tarfile.HeaderError,UnicodeError) as e:raise ValueError("invalid tar header") from e
            if i.type in (b"L",b"g"):
                need(pending is None and 0<i.size<=4097 and i.size<=raw_cap-used,"tar extension bound")
                extension=read(i.size);need(not any(read((-i.size)%512)),"tar extension padding")
                if i.type==b"L":
                    need(magic==b"ustar  \0" and i.name=="././@LongLink" and extension.endswith(b"\0") and b"\0" not in extension[:-1] and len(extension)>101,"invalid GNU long name")
                    pending=extension[:-1]
                    pending.decode("utf-8","strict")
                else:
                    need(expected_git_comment is not None and not entries and comment is None and i.name in ("pax_global_header","././@PaxHeader") and re.fullmatch(rb"52 comment=[0-9a-f]{40}\n",extension),"unsupported PAX global metadata")
                    comment=extension[11:-1].decode("ascii")
                    need(expected_git_comment=="observe" or comment==expected_git_comment,"Git archive comment differs")
                continue
            kind="directory" if i.isdir() else "file"
            need(i.isdir() or i.isfile(),"tar member type")
            need(not i.mode&0o7000,"tar member mode")
            need(type(i.size) is int and 0<=i.size and (kind=="file" or i.size==0),"tar member size")
            need(i.size<=raw_cap-used,"tar member expanded cap")
            if pending is not None:
                need(magic==b"ustar  \0" and header[:100]==pending[:100],"GNU long name header differs")
                logical=pending.decode("utf-8","strict");pending=None
            else:logical=i.name
            name=inv.add(logical,kind);h=hashlib.sha256();remaining=i.size
            while remaining:
                data=read(min(remaining,MIB));h.update(data);remaining-=len(data)
            padding=(-i.size)%512;need(not any(read(padding)),"tar member padding")
            payload+=i.size;entries.append({"path":name,"kind":kind,"bytes":i.size,"sha256":h.hexdigest(),"mode":i.mode})
    need(any(x["kind"]=="file" for x in entries),"empty source archive")
    return {"entry_count":len(entries),"payload_bytes":payload,"expanded_bytes":used,"inventory_sha256":sha(canonical(entries)),"git_archive_comment":comment}


def patch_zip_inventory(raw):
    profile.verify_archive("mujs_1.3.8-1_patch.zip",raw)
    expected={"mujs-1.3.8/meson_options.txt":"57abdbac3fb8e7172955ca4c47420538cfd1acf292ba122c53a3de50e74b38ae",
              "mujs-1.3.8/LICENSE.build":"7939f4c45423cec4a18236ad0a88570e33508dd7462e07b1038001f90ece65fb",
              "mujs-1.3.8/mujs.def":"a1f56f9fcec297276a4444aaeb3429ac7c2c32e05f1033bad6bac4ded2cc34be",
              "mujs-1.3.8/meson.build":"77cedba3c0fb3de8a4a35dbda82a371c66ec086d530525996824863e8de53d5c",
              "mujs-1.3.8/tools/meson.build":"51cd1a22dfa52badc3ee0a76e6599daefa4691672bde305020317c7a2a9044a0"}
    inv=PathInventory("mujs-1.3.8");rows=[]
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(len(z.infolist())==7,"patch zip entry count")
        for i in z.infolist():
            need(i.orig_filename==i.filename and not i.flag_bits&1 and i.file_size<=16384 and i.compress_type in (0,8),"patch zip member shape")
            mode=i.external_attr>>16;kind="directory" if i.is_dir() else "file";need(i.create_system in (0,3) and (i.create_system==0 or (stat.S_ISDIR(mode) if i.is_dir() else stat.S_ISREG(mode))),"patch zip member type")
            name=inv.add(i.filename,kind)
            with z.open(i) as f:b=f.read(16385)
            need(len(b)==i.file_size and (i.is_dir() and name in ("mujs-1.3.8","mujs-1.3.8/tools") and not b or not i.is_dir() and expected.get(name)==sha(b)),"patch zip member identity")
            rows.append({"path":name,"kind":kind,"bytes":len(b),"sha256":sha(b)})
    need({x["path"] for x in rows if x["kind"]=="file"}==set(expected),"patch zip file set")
    return {"entry_count":len(rows),"payload_bytes":sum(x["bytes"] for x in rows),"inventory_sha256":sha(canonical(rows))}


def setup_stage(runner, cwd):
    root=runner.scratch/"stage";root.mkdir()
    for role in manifest.ROLES:(root/role).mkdir()
    for name,src in (("build.sh",cwd/"docs/experiments/workflows/build.sh"),("ffmpeg-vulkan-portability-subset.patch",cwd/"windows/ffmpeg-vulkan-portability-subset.patch")):
        raw=read_exact_owned(src,64*1024);profile.verify_small("producer/"+("windows/" if name.endswith(".patch") else "")+name,raw);write_new(root/"recipes"/name,raw)
    for name in ("direct_media_profile.py","direct_media_material_review.py","fresh_ffbuild_source_stage.py","fresh_libiconv_index.py","staged_source_manifest.py"):
        write_new(root/"tools"/name,read_exact_owned(cwd/"windows"/name,256*1024))
    return root


def rehash_stage(root, revision, runner):
    runner.check();first=manifest.capture(str(root),revision,deadline=runner.deadline)
    runner.check();second=manifest.capture(str(root),revision,deadline=runner.deadline)
    need(first==second,"direct material stage changed")
    result=json.loads(first);return {"manifest_sha256":sha(first),"entry_count":len(result["entries"])}


def deadline_check(runner):
    need(time.monotonic()<runner.deadline,"direct material deadline")


def git_partition(name, runner, cwd, revision):
    root=setup_stage(runner,cwd);rows_out=[];lock=None
    prepared=profile.prepare_git_partition(runner,name)
    for pin,repo,reference,rows,sizes,body,shallow,meta in prepared:
        query=runner.scratch/"oids";query.write_bytes(("\n".join(oid for _,_,oid in rows)+"\n").encode())
        spool=runner.scratch/"batch";payload=sum(sizes[oid] for _,_,oid in rows);cap=payload+128*len(rows)
        need(cap<=stage.FILE_CAP,"direct batch spool cap")
        runner.run(stage.GIT+["cat-file","--batch"],repo,stdin=query,target=spool,cap=cap)
        need(stage.size(runner.scratch)+stage.size(runner.output)+payload<=stage.SCRATCH_CAP,"direct predicted materialization scratch")
        with spool.open("rb") as f:files=stage.materialize_stream(f,rows,sizes,root/"sources"/pin.role,cap=pin.byte_cap,check=lambda:deadline_check(runner))
        spool.unlink()
        metadir=root/"recipes"/(pin.role+"-git-metadata");metadir.mkdir()
        write_new(metadir/"commit-body",body);write_new(metadir/"shallow",shallow);write_new(metadir/"metadata.json",canonical(meta))
        for role,_,_ in profile.SMALL:
            if role.startswith(pin.role+"/"):
                raw=read_exact_owned(root/"sources"/role,256*1024);profile.verify_small(role,raw)
                if role=="subrandr/Cargo.lock":lock=raw
        rows_out.append({"role":pin.role,"commit":pin.commit,"tree":pin.tree,"blob_count":len(files),"blob_bytes":payload,"blob_inventory_sha256":sha(canonical(files)),"metadata_sha256":sha(canonical(meta))})
        # repo returned by owned Runner, only exact direct scratch child.
        need(repo.parent==runner.scratch and repo.name in (pin.role,pin.role+"-retry"),"owned Git scratch identity")
        shutil.rmtree(repo);runner.check()
    return {"partition":name,"repositories":rows_out,**rehash_stage(root,revision,runner)},lock


def wraps_partition(runner,cwd,revision):
    root=setup_stage(runner,cwd);rows=[]
    specs=[(n,f"https://github.com/mesonbuild/wrapdb/releases/download/{profile.WRAPDB['tag']}/{n}",s,h,s) for n,_,s,h in profile.WRAP_ASSETS]
    n,url,cap,h=profile.CPP_ARCHIVE;specs.append((n,url,cap,h,None))
    for n,url,cap,digest,exact in specs:
        dest=root/"sources"/n;used=download(url,dest,cap,digest,runner.check,exact_size=exact)
        raw=read_exact_owned(dest,cap);profile.verify_archive(n,raw)
        if n.endswith(".zip"):inventory=patch_zip_inventory(raw)
        elif n.endswith(".tar.gz"):inventory=tar_inventory(dest,n.removesuffix(".tar.gz"),32*MIB,lambda:deadline_check(runner),expected_git_comment=profile.CPPWINRT["commit"] if n==profile.CPP_ARCHIVE[0] else "observe")
        else:inventory=None
        need(sha(read_exact_owned(dest,cap))==digest,"archive changed after inspection")
        rows.append({"role":n,"bytes":used,"sha256":digest,"archive_inventory":inventory})
    return {"partition":profile.ARCHIVE_PARTITION,"assets":rows,**rehash_stage(root,revision,runner)}


VENDOR_PHASES=("partition_setup","checkout_preflight","checkout_postflight","scratch_cleanup","lock_plan","stage_setup","download","archive_inventory","aggregate_bounds","archive_rehash","stage_rehash")
# Existing fixed refusal sites only; exception messages are never logged.
VENDOR_REASONS={
    "producer checkout differs":"checkout_identity",
    "producer checkout changed":"checkout_identity",
    "same-run lock unavailable":"lock_missing",
    "download bounds":"download_budget",
    "direct material HTTP status":"http_status_refused",
    "direct material redirect refused":"redirect_refused",
    "direct material redirect bound":"redirect_refused",
    "direct material response":"http_response_refused",
    "direct material content length":"http_length_invalid",
    "direct material content length cap":"compressed_cap",
    "direct material content length differs":"compressed_size_mismatch",
    "direct download byte cap":"compressed_cap",
    "direct material received size differs":"compressed_size_mismatch",
    "direct material digest differs":"checksum_mismatch",
    "archive path spelling":"archive_path",
    "archive file trailing slash":"archive_path",
    "archive root differs":"archive_root",
    "archive path alias":"archive_alias",
    "archive file ancestor":"archive_collision",
    "archive duplicate member":"archive_collision",
    "archive member has children":"archive_collision",
    "archive entry count":"archive_entry_cap",
    "Unsafe relative staged path":"archive_path",
    "Unsafe relative path component or VCS metadata":"archive_path",
    "Unknown role or path depth":"archive_path",
    "tar read bound":"archive_read_bound",
    "tar expanded cap":"expanded_cap",
    "tar truncated":"archive_truncated",
    "tar termination":"archive_termination",
    "tar trailing data":"archive_trailing_data",
    "unsupported tar header":"archive_header",
    "unsupported tar entry":"archive_entry_type",
    "invalid tar header":"archive_header",
    "tar embedded alias":"archive_alias",
    "tar link target unexpected":"archive_link",
    "tar extension bound":"archive_extension_bound",
    "tar extension padding":"archive_padding",
    "invalid GNU long name":"archive_longname",
    "GNU long name header differs":"archive_longname",
    "unsupported PAX global metadata":"archive_pax",
    "Git archive comment differs":"archive_git_comment",
    "tar member type":"archive_entry_type",
    "tar member mode":"archive_mode",
    "tar member size":"archive_size",
    "tar member expanded cap":"expanded_cap",
    "tar member padding":"archive_padding",
    "empty source archive":"archive_empty",
    "ordinary bounded material":"physical_file_refused",
    "material file identity":"physical_identity_mismatch",
    "material changed":"physical_identity_mismatch",
    "crate changed after inspection":"checksum_rehash_mismatch",
    "crate changed before inspection":"checksum_rehash_mismatch",
    "vendor fixed coverage differs":"vendor_package_count",
    "vendor chunk bound":"expanded_cap",
    "direct material stage changed":"stage_identity_mismatch",
    "vendor aggregate cap":"vendor_aggregate_cap",
    "vendor archive count":"vendor_package_count",
    "direct material deadline":"deadline",
    "proof deadline":"deadline",
    "sampled scratch cap":"scratch_cap",
    "symlink or nondirectory ancestor":"physical_ancestor_refused",
    "absolute owned path required":"physical_ancestor_refused",
    "direct small material identity differs":"lock_or_recipe_identity",
    "subrandr lock package count differs":"lock_package_count",
    "subrandr lock schema differs":"lock_schema",
    "subrandr package identity differs":"lock_package_identity",
    "duplicate subrandr package identity":"lock_package_identity",
    "workspace package checksum unexpected":"lock_checksum_shape",
    "unapproved Cargo source or checksum":"lock_source_or_checksum",
    "subrandr exact source counts differ":"lock_source_count",
}


def vendor_reason(exc):
    if isinstance(exc,(TimeoutError,)):return "network_or_io_timeout"
    if isinstance(exc,urllib.error.HTTPError):return "http_status_refused"
    if isinstance(exc,(urllib.error.URLError,ConnectionError)):return "network_refused"
    if isinstance(exc,(gzip.BadGzipFile,zlib.error)):return "archive_compression"
    if isinstance(exc,EOFError):return "archive_truncated"
    if isinstance(exc,UnicodeError):return "archive_text_encoding"
    if isinstance(exc,ValueError) and len(exc.args)==1 and type(exc.args[0]) is str:
        return VENDOR_REASONS.get(exc.args[0],"validation_refused")
    if isinstance(exc,OSError):return "physical_io_refused"
    return "other_refused"


def vendor_failure_record(phase,ordinal,package,completed,compressed,expanded,entries,exc):
    # Package identities originate only in the digest-verified Cargo.lock plan.
    # Reject malformed diagnostic values rather than echo external data.
    public=None
    if type(ordinal) is int and 1<=ordinal<=255 and type(package) is dict:
        name=package.get("name");version=package.get("version");digest=package.get("sha256")
        if type(name) is str and profile.CRATE_NAME.fullmatch(name) and type(version) is str and profile.CRATE_VERSION.fullmatch(version) and len(version)<=128 and type(digest) is str and profile.SHA256.fullmatch(digest):
            public={"ordinal":ordinal,"name":name,"version":version,"sha256":digest}
    if phase not in VENDOR_PHASES:phase="unknown"
    safe=lambda v:v if type(v) is int and 0<=v<2**63 else None
    return {"schema":"direct-media-vendor-refusal-v1","partition":profile.VENDOR_PARTITION,"phase":phase,
            "package":public,"reason":vendor_reason(exc),"completed_crates":safe(completed),
            "compressed_bytes":safe(compressed),"expanded_bytes":safe(expanded),"entry_count":safe(entries)}


class VendorRefused(ValueError):
    def __init__(self,record):
        super().__init__("direct material vendor refused")
        self.record=record


def vendor_chunk_plan(crates):
    # material_plan has already bound the exact Cargo.lock digest, identities,
    # registry URLs and canonical order; assert full coverage again at intake.
    need(type(crates) is list and len(crates)==255,"vendor fixed coverage differs")
    identities=[(p["name"],p["version"]) for p in crates]
    need(identities==sorted(set(identities)),"vendor fixed coverage differs")
    ordinals=tuple(n for first,last in VENDOR_CHUNKS for n in range(first,last+1))
    need(ordinals==tuple(range(1,256)),"vendor fixed coverage differs")
    return tuple((first,last,crates[first-1:last]) for first,last in VENDOR_CHUNKS)


def vendor_partition(runner,cwd,revision,lock):
    phase="lock_plan";ordinal=None;p=None;rows=[];compressed=expanded=entries=0
    chunks=[];chunk_expanded=0
    try:
        plan=profile.material_plan(lock)
        vendor=next(p for p in plan["partitions"] if p["name"]==profile.VENDOR_PARTITION)
        groups=vendor_chunk_plan(vendor["crates"])
        phase="stage_setup";root=setup_stage(runner,cwd);write_new(root/"recipes"/"Cargo.lock",lock)
        for first,last,group in groups:
            chunk_expanded=0;chunk_compressed=0;chunk_entries=0
            for ordinal,p in enumerate(group,first):
                phase="download";name=p["name"]+"-"+p["version"];dest=root/"sources"/(name+".crate")
                cap=min(profile.VENDOR_MEMBER_CAP,profile.VENDOR_COMPRESSED_CAP-compressed)
                used=download(p["url"],dest,cap,p["sha256"],runner.check);compressed+=used;chunk_compressed+=used
                phase="archive_rehash";need(sha(read_exact_owned(dest,cap))==p["sha256"],"crate changed before inspection")
                phase="archive_inventory"
                # Never allow a single archive or a group above the previous
                # bound. The global compressed/entry/scratch/deadline caps
                # remain unchanged; no additional staging or retry exists.
                remaining=profile.VENDOR_UNPACKED_CAP-chunk_expanded
                need(remaining>0,"vendor chunk bound")
                inv=tar_inventory(dest,name,remaining,lambda:deadline_check(runner))
                chunk_expanded+=inv["expanded_bytes"];expanded+=inv["expanded_bytes"]
                chunk_entries+=inv["entry_count"];entries+=inv["entry_count"]
                phase="aggregate_bounds"
                need(chunk_expanded<=profile.VENDOR_UNPACKED_CAP,"vendor chunk bound")
                need(compressed<=profile.VENDOR_COMPRESSED_CAP and expanded<=len(VENDOR_CHUNKS)*profile.VENDOR_UNPACKED_CAP and entries<=MAX_VENDOR_ENTRIES,"vendor aggregate cap")
                phase="archive_rehash";need(sha(read_exact_owned(dest,cap))==p["sha256"],"crate changed after inspection")
                rows.append({"name":p["name"],"version":p["version"],"sha256":p["sha256"],"bytes":used,**inv})
            need(len(rows)==last,"vendor fixed coverage differs")
            chunks.append({"first_ordinal":first,"last_ordinal":last,"crate_count":last-first+1,
                           "compressed_bytes":chunk_compressed,"expanded_bytes":chunk_expanded,"entry_count":chunk_entries,
                           "crate_inventory_sha256":sha(canonical(rows[first-1:last]))})
        phase="stage_rehash";ordinal=None;p=None
        need(len(rows)==255 and tuple((c["first_ordinal"],c["last_ordinal"]) for c in chunks)==VENDOR_CHUNKS and
             sum(c["crate_count"] for c in chunks)==255 and sum(c["compressed_bytes"] for c in chunks)==compressed and
             sum(c["expanded_bytes"] for c in chunks)==expanded and sum(c["entry_count"] for c in chunks)==entries,"vendor fixed coverage differs")
        return {"partition":profile.VENDOR_PARTITION,"crate_count":len(rows),"compressed_bytes":compressed,"expanded_bytes":expanded,"entry_count_observed":entries,"crate_inventory_sha256":sha(canonical(rows)),"inventory_policy":VENDOR_POLICY,
                "per_crate_expanded_cap":profile.VENDOR_UNPACKED_CAP,"per_chunk_expanded_cap":profile.VENDOR_UNPACKED_CAP,
                "aggregate_expanded_cap":len(VENDOR_CHUNKS)*profile.VENDOR_UNPACKED_CAP,"aggregate_compressed_cap":profile.VENDOR_COMPRESSED_CAP,"aggregate_entry_cap":MAX_VENDOR_ENTRIES,
                "chunks":chunks,"archive_bytes_verified":True,"vendor_extracted_or_cargo_validated":False,**rehash_stage(root,revision,runner)}
    except Exception as exc:
        raise VendorRefused(vendor_failure_record(phase,ordinal,p,len(rows),compressed,expanded,entries,exc)) from None


def run_review(cwd,temp,ident):
    stage.no_symlink_chain(cwd);stage.no_symlink_chain(temp)
    output=temp/"rillframe-direct-media-material-review";need(not output.exists() and not output.is_symlink(),"review output already exists");output.mkdir()
    results=[];lock=None
    for name in profile.PARTITIONS:
        vendor_phase="partition_setup";result=None
        try:
            with tempfile.TemporaryDirectory(prefix="rillframe-direct-material-",dir=temp) as d:
                runner=stage.Runner(Path(d),output)
                vendor_phase="checkout_preflight"
                need(runner.run(stage.GIT+["rev-parse","HEAD"],cwd).strip().decode()==ident["revision"] and not runner.run(stage.GIT+["status","--porcelain","--untracked-files=no"],cwd),"producer checkout differs")
                if name in tuple(x[0] for x in profile.GIT_PARTITIONS):
                    result,candidate_lock=git_partition(name,runner,cwd,ident["revision"])
                    if candidate_lock is not None:need(lock is None,"duplicate lock");lock=candidate_lock
                elif name==profile.ARCHIVE_PARTITION:result=wraps_partition(runner,cwd,ident["revision"])
                else:
                    vendor_phase="lock_plan"
                    need(lock is not None,"same-run lock unavailable");result=vendor_partition(runner,cwd,ident["revision"],lock)
                vendor_phase="checkout_postflight"
                need(runner.run(stage.GIT+["rev-parse","HEAD"],cwd).strip().decode()==ident["revision"] and not runner.run(stage.GIT+["status","--porcelain","--untracked-files=no"],cwd),"producer checkout changed")
                results.append(result)
                vendor_phase="scratch_cleanup"
        except VendorRefused:
            raise
        except Exception as exc:
            if name==profile.VENDOR_PARTITION:
                progress=result if type(result) is dict else {}
                raise VendorRefused(vendor_failure_record(vendor_phase,None,None,progress.get("crate_count",0),progress.get("compressed_bytes",0),progress.get("expanded_bytes",0),progress.get("entry_count_observed",0),exc)) from None
            raise
        print("direct material partition verified: "+name,flush=True)
    need(tuple(x["partition"] for x in results)==profile.PARTITIONS and lock is not None,"direct partition set")
    receipt={"schema":RECEIPT_SCHEMA,**ident,"profile":profile.PROFILE,"plan_sha256":sha(profile.canonical_plan(lock)),"partitions":results,
             "same_run_direct_material_observed":True,"raw_material_uploaded":False,"all_required_inputs_verified":False,"vendor_extracted_or_cargo_validated":False,"build_executed":False,"source_correspondence_verified":False,"notice_policy_approved":False,"relink_verified":False,"release_authorized":False}
    raw=canonical(receipt);need(len(raw)<=MAX_RECEIPT,"sanitized receipt cap");write_new(output/RECEIPT,raw)


def main():
    ident=identity(os.environ);cwd=Path(os.environ["GITHUB_WORKSPACE"]);temp=Path(os.environ["RUNNER_TEMP"])
    need(os.name=="posix" and cwd==Path.cwd() and cwd!=temp and cwd not in temp.parents and temp not in cwd.parents,"hosted Linux workspace required")
    run_review(cwd,temp,ident)


if __name__=="__main__":
    try:main()
    except VendorRefused as exc:
        print(canonical(exc.record).decode("ascii").strip(),flush=True)
        raise SystemExit("direct_material_review_refused")
    except Exception:raise SystemExit("direct_material_review_refused")
