"""Disconnected retained same-run material handoff; no CLI/build/workflow.

The metadata-only review cannot be reused as an input. A future reviewed
caller must keep its five actual stage trees alive while the guest verifies
and consumes them. These helpers never authorize a target build or upload.
"""
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile
import tempfile
import time
import tomllib

import direct_media_material_review as review
import direct_media_profile as profile
import direct_media_offline_adapter as adapter
import fresh_ffbuild_source_stage as stage
import fresh_libiconv_index as index
import staged_source_manifest as manifest

MIB=1024**2
RETAINED_CAP=768*MIB
COPY_FILE_CAP=64*MIB
VENDOR_CARGO_TOML_CAP=2*MIB


def need(ok,msg):
    if not ok:raise ValueError(msg)


def sha(raw):return hashlib.sha256(raw).hexdigest()


def canonical(value):return manifest.canonical_json(value)


@dataclass(frozen=True)
class Retained:
    identity: dict
    roots: tuple
    partitions: tuple
    plan_sha256: str
    schema: str="direct-media-retained-v2"


def expected_identity(env, *, whole=False):
    if not whole:
        return review.identity(env)
    # Distinct current whole producer, never impersonate the old proof ref.
    fields={"GITHUB_ACTIONS":"true","RUNNER_OS":"Linux","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":review.REPO,
            "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch",
            "GITHUB_RUN_ATTEMPT":"1","RILLFRAME_FRESH_WHOLE_PREFIX":"true",
            "GITHUB_WORKFLOW_REF":review.REPO+"/.github/workflows/windows-whole-fresh-prefix.yml@refs/heads/main"}
    need(all(env.get(k)==v for k,v in fields.items()),"fixed whole retained identity")
    head=env.get("GITHUB_SHA","");run=env.get("GITHUB_RUN_ID","");version=env.get("RILLFRAME_CANDIDATE_VERSION","")
    need(manifest.COMMIT.fullmatch(head) and stage.RUN.fullmatch(run) and stage.VERSION.fullmatch(version),"fixed whole retained run")
    return {"repository":review.REPO,"ref":"refs/heads/main","revision":head,"run_id":int(run),"run_attempt":1,"candidate_version":version}


def _checkout(runner,cwd,ident):
    need(runner.run(stage.GIT+["rev-parse","HEAD"],cwd).strip().decode()==ident["revision"] and not runner.run(stage.GIT+["status","--porcelain","--untracked-files=no"],cwd),"retained producer checkout differs")


@contextmanager
def acquire_and_retain(cwd,temp,ident, *, whole=False):
    """Future hosted seam only. It is not invoked by any existing workflow.

    Holds all owned partition contexts through the caller's handoff. Existing
    Runner limits remain; earlier completed stages have a separate 768 MiB
    retained limit. This is sampled scratch supervision, not a hard disk quota.
    """
    need(os.name=="posix" and ident==expected_identity(os.environ,whole=whole) and cwd==Path(os.environ["GITHUB_WORKSPACE"])==Path.cwd() and temp==Path(os.environ["RUNNER_TEMP"]),"fixed hosted retained intake")
    stage.no_symlink_chain(cwd);stage.no_symlink_chain(temp)
    need(cwd!=temp and cwd not in temp.parents and temp not in cwd.parents,"retained scratch overlap")
    lock=None;roots=[];receipts=[]
    with ExitStack() as owned:
        shared=Path(owned.enter_context(tempfile.TemporaryDirectory(prefix="rillframe-retained-direct-output-",dir=temp)))
        for name in profile.PARTITIONS:
            need(sum(stage.size(root.parent) for root in roots)<=RETAINED_CAP,"retained completed stages cap")
            scratch=Path(owned.enter_context(tempfile.TemporaryDirectory(prefix="rillframe-retained-direct-",dir=temp)))
            runner=stage.Runner(scratch,shared)
            _checkout(runner,cwd,ident)
            if name in tuple(p[0] for p in profile.GIT_PARTITIONS):
                receipt,new_lock=review.git_partition(name,runner,cwd,ident["revision"])
                if new_lock is not None:need(lock is None,"duplicate retained lock");lock=new_lock
            elif name==profile.ARCHIVE_PARTITION:receipt=review.wraps_partition(runner,cwd,ident["revision"])
            else:
                need(lock is not None,"same-run retained lock missing")
                receipt=review.vendor_partition(runner,cwd,ident["revision"],lock)
            _checkout(runner,cwd,ident)
            root=scratch/"stage";need(root.is_dir() and not root.is_symlink(),"retained stage missing")
            roots.append(root);receipts.append(receipt)
            need(sum(stage.size(x.parent) for x in roots)<=RETAINED_CAP,"retained completed stages cap")
        need(lock is not None and tuple(x["partition"] for x in receipts)==profile.PARTITIONS,"retained partition set")
        material=Retained(dict(ident),tuple(roots),tuple(receipts),sha(profile.canonical_plan(lock)))
        verify_retained(material,ident,whole=whole)
        # The caller must perform the actual Docker inspection and hold all
        # roots read-only in the guest. Nothing is copied to public artifacts.
        yield material
        verify_retained(material,ident,whole=whole)


VENDOR_FIELDS={"crate_count","compressed_bytes","expanded_bytes","entry_count_observed",
               "crate_inventory_sha256","archive_bytes_verified","vendor_extracted_or_cargo_validated",
               "inventory_policy","per_crate_expanded_cap","per_chunk_expanded_cap","aggregate_expanded_cap",
               "aggregate_compressed_cap","aggregate_entry_cap","chunks"}
CHUNK_FIELDS={"first_ordinal","last_ordinal","crate_count","compressed_bytes","expanded_bytes",
              "entry_count","crate_inventory_sha256"}


def validate_vendor_receipt(receipt):
    """Exact v2 counter and digest shape, before any extraction or handoff."""
    need(type(receipt) is dict and set(receipt)==VENDOR_FIELDS|{"partition","manifest_sha256","entry_count"},
         "retained v2 vendor receipt fields")
    need(receipt["partition"]==profile.VENDOR_PARTITION and receipt["inventory_policy"]==review.VENDOR_POLICY
         and receipt["archive_bytes_verified"] is True and receipt["vendor_extracted_or_cargo_validated"] is False,
         "retained v2 vendor scope")
    caps={"per_crate_expanded_cap":profile.VENDOR_UNPACKED_CAP,"per_chunk_expanded_cap":profile.VENDOR_UNPACKED_CAP,
          "aggregate_expanded_cap":len(review.VENDOR_CHUNKS)*profile.VENDOR_UNPACKED_CAP,
          "aggregate_compressed_cap":profile.VENDOR_COMPRESSED_CAP,"aggregate_entry_cap":review.MAX_VENDOR_ENTRIES}
    need(all(type(receipt[k]) is int and receipt[k]==v for k,v in caps.items()),"retained v2 vendor caps")
    digest=lambda x:type(x) is str and profile.SHA256.fullmatch(x) is not None
    need(type(receipt["entry_count"]) is int and receipt["entry_count"]>0 and digest(receipt["manifest_sha256"])
         and digest(receipt["crate_inventory_sha256"]),"retained v2 manifest/inventory digest")
    chunks=receipt["chunks"]
    need(type(chunks) is list and len(chunks)==len(review.VENDOR_CHUNKS),"retained v2 chunk count")
    for chunk,(first,last) in zip(chunks,review.VENDOR_CHUNKS,strict=True):
        need(type(chunk) is dict and set(chunk)==CHUNK_FIELDS and
             all(type(chunk[k]) is int and chunk[k]==v for k,v in
                 (("first_ordinal",first),("last_ordinal",last),("crate_count",last-first+1))),
             "retained v2 chunk identity")
        need(digest(chunk["crate_inventory_sha256"]),"retained v2 chunk digest")
        for k,cap in (("compressed_bytes",profile.VENDOR_COMPRESSED_CAP),
                      ("expanded_bytes",profile.VENDOR_UNPACKED_CAP),("entry_count",review.MAX_VENDOR_ENTRIES)):
            need(type(chunk[k]) is int and 0<chunk[k]<=cap,"retained v2 chunk bound")
    need(len({c["crate_inventory_sha256"] for c in chunks})==len(chunks),"retained v2 duplicate chunk digest")
    for k,ck,cap in (("crate_count","crate_count",255),("compressed_bytes","compressed_bytes",caps["aggregate_compressed_cap"]),
                     ("expanded_bytes","expanded_bytes",caps["aggregate_expanded_cap"]),
                     ("entry_count_observed","entry_count",caps["aggregate_entry_cap"])):
        need(type(receipt[k]) is int and 0<receipt[k]<=cap and
             receipt[k]==sum(c[ck] for c in chunks),"retained v2 global counters")
    need(receipt["crate_count"]==255,"retained v2 exact crate count")
    return chunks


def verify_retained(material, expected_ident, *, whole=False):
    """Recapture exact retained material, not a trust in metadata alone."""
    need(isinstance(material,Retained) and material.schema=="direct-media-retained-v2" and len(material.roots)==len(profile.PARTITIONS)==len(material.partitions),"retained shape")
    need(tuple(r["partition"] for r in material.partitions)==profile.PARTITIONS,"retained partition order")
    common={"partition","manifest_sha256","entry_count"}
    for receipt in material.partitions:
        name=receipt["partition"]
        extra={"repositories"} if name in tuple(x[0] for x in profile.GIT_PARTITIONS) else ({"assets"} if name==profile.ARCHIVE_PARTITION else VENDOR_FIELDS)
        need(set(receipt)==common|extra and type(receipt["entry_count"]) is int and receipt["entry_count"]>0 and type(receipt["manifest_sha256"]) is str and profile.SHA256.fullmatch(receipt["manifest_sha256"]),"retained v2 receipt schema differs")
        if name==profile.VENDOR_PARTITION:
            validate_vendor_receipt(receipt)
    ident=material.identity;revision=ident.get("revision")
    need(type(ident) is dict and set(ident)=={"repository","ref","revision","run_id","run_attempt","candidate_version"} and type(expected_ident) is dict and set(expected_ident)==set(ident) and all(type(ident[k]) is type(expected_ident[k]) and ident[k]==expected_ident[k] for k in ident),"same-run retained identity required")
    need(type(revision) is str and manifest.COMMIT.fullmatch(revision) and ident.get("repository")==review.REPO and ident.get("ref")==("refs/heads/main" if whole else review.REF) and type(ident.get("run_attempt")) is int and ident["run_attempt"]==1 and type(ident.get("run_id")) is int and stage.RUN.fullmatch(str(ident["run_id"])) and type(ident.get("candidate_version")) is str and stage.VERSION.fullmatch(ident["candidate_version"]),"retained identity")
    roots=material.roots;need(len(set(str(x) for x in roots))==len(roots) and all(x.is_absolute() for x in roots),"retained root collision")
    for i,x in enumerate(roots):need(not any(x==y or x in y.parents or y in x.parents for y in roots[i+1:]),"retained roots overlap")
    result={};total=0
    deadline=time.monotonic()+manifest.MAX_SECONDS
    for root,receipt in zip(roots,material.partitions,strict=True):
        stage.no_symlink_chain(root)
        raw=manifest.capture(str(root),revision,deadline=deadline);value=json.loads(raw)
        need(sha(raw)==receipt.get("manifest_sha256") and len(value["entries"])==receipt.get("entry_count"),"retained stage manifest mismatch")
        need(not value["counts"]["symlinks"],"direct retained stage contains links")
        total+=value["counts"]["file_bytes"];need(total<=RETAINED_CAP,"retained total bytes cap")
        result[receipt["partition"]]=(root,receipt,value)
    lock=review.read_exact_owned(result["direct-libs"][0]/"sources/subrandr/Cargo.lock",62600)
    need(sha(profile.canonical_plan(lock))==material.plan_sha256,"retained lock plan differs")
    return result,lock


def _new_dir(root,relative):
    manifest.path_parts("sources/"+relative)
    return stage.safe_mkdir(root,relative)


def _copy_file(src,dest,size,digest,mode=0o644):
    need(type(size) is int and 0<=size<=COPY_FILE_CAP and type(digest) is str and profile.SHA256.fullmatch(digest),"handoff file bound")
    raw=review.read_exact_owned(src,COPY_FILE_CAP);need(len(raw)==size and sha(raw)==digest,"handoff bytes differ")
    review.write_new(dest,raw);dest.chmod(mode)
    need(sha(review.read_exact_owned(dest,COPY_FILE_CAP))==digest,"handoff copied bytes differ")
    return raw


def extract_verified_tar(raw,dest,prefix,inventory,check=lambda:None):
    """Safe manual extraction after the independent strict raw tar observation.

    No extract/extractall API, no links or arbitrary destination paths. Compare
    the entire second inventory against the raw-byte parser's earlier receipt.
    """
    need(type(raw) is bytes and 0<len(raw)<=profile.VENDOR_MEMBER_CAP and dest.is_absolute() and not dest.exists() and not dest.is_symlink(),"archive extraction bounds")
    stage.no_symlink_chain(dest.parent);dest.mkdir()
    inv=review.PathInventory(prefix);rows=[];dirs=[];payload=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r|gz") as archive:
        for item in archive:
            check();need(item.isdir() or item.isfile(),"extract nonregular archive entry")
            kind="directory" if item.isdir() else "file"
            need(not item.mode&0o7000 and type(item.size) is int and 0<=item.size<=inventory["payload_bytes"]-payload and (kind=="file" or item.size==0),"extract archive mode or byte bound")
            need(not item.linkname and set(item.pax_headers)<={"comment"},"extract link or unapproved PAX field")
            name=inv.add(item.name,kind);rel=name.removeprefix(prefix).lstrip("/")
            need(name==prefix or bool(rel),"extract prefix differs")
            # Directory-source checksum metadata is created only from verified
            # extracted bytes. Refuse the root component (including descendants
            # and all case aliases) before any mkdir/open of the member.
            need(not rel or rel.split("/",1)[0].casefold()!=".cargo-checksum.json","extract reserved vendor manifest")
            if kind=="directory":
                target=dest if not rel else _new_dir(dest,rel);dirs.append((target,item.mode&0o777))
                h=sha(b"")
            else:
                need(bool(rel),"extract file at archive root")
                parent=stage.safe_mkdir(dest,rel.rpartition("/")[0]);target=parent/rel.rpartition("/")[2]
                stage.no_symlink_chain(parent);digest=hashlib.sha256();remaining=item.size
                with archive.extractfile(item) as src,target.open("xb") as f:
                    while remaining:
                        check();data=src.read(min(remaining,MIB));need(bool(data),"extract truncated archive member")
                        remaining-=len(data);digest.update(data);f.write(data)
                    need(src.read(1)==b"","extract oversized archive member")
                h=digest.hexdigest();target.chmod(item.mode&0o777)
            payload+=item.size;rows.append({"path":name,"kind":kind,"bytes":item.size,"sha256":h,"mode":item.mode})
            need(len(rows)<=inventory["entry_count"] and payload<=inventory["payload_bytes"],"extract aggregate bound")
    need(len(rows)==inventory["entry_count"] and payload==inventory["payload_bytes"] and sha(canonical(rows))==inventory["inventory_sha256"],"extraction inventory differs from strict raw archive")
    # No directory permissions applied before its descendants are created.
    for path,mode in reversed(dirs):path.chmod(mode)
    return rows


def _archive_copy(src,dest,cap,digest):
    raw=review.read_exact_owned(src,cap);need(sha(raw)==digest,"archive handoff digest mismatch")
    review.write_new(dest,raw);need(sha(review.read_exact_owned(dest,cap))==digest,"archive copied digest mismatch")
    return raw


def materialize_vendor(root,receipt,lock,dest,check=lambda:None):
    """Future guest-only safe directory source creation; no Cargo invocation."""
    expected_chunks=validate_vendor_receipt(receipt)
    observed_chunks=[]
    plan=profile.material_plan(lock);spec=next(p for p in plan["partitions"] if p["name"]==profile.VENDOR_PARTITION)
    groups=review.vendor_chunk_plan(spec["crates"])
    need(not dest.exists() and not dest.is_symlink(),"vendor directory already exists");stage.no_symlink_chain(dest.parent);dest.mkdir()
    rows=[];checksums=[];compressed=expanded=entries=0;names=set()
    for first,last,group in groups:
        expected=expected_chunks[len(observed_chunks)]
        chunk_expanded=chunk_compressed=chunk_entries=0
        for p in group:
            check();name=p["name"]+"-"+p["version"];need(name.casefold() not in names,"vendor directory alias");names.add(name.casefold())
            src=root/"sources"/(name+".crate");cap=min(profile.VENDOR_MEMBER_CAP,profile.VENDOR_COMPRESSED_CAP-compressed)
            raw=review.read_exact_owned(src,cap);need(sha(raw)==p["sha256"],"vendor archive checksum differs")
            remaining=profile.VENDOR_UNPACKED_CAP-chunk_expanded
            need(remaining>0,"vendor materialization chunk exhausted")
            inventory=review.tar_inventory(src,name,remaining,check);compressed+=len(raw);expanded+=inventory["expanded_bytes"];entries+=inventory["entry_count"]
            chunk_compressed+=len(raw);chunk_expanded+=inventory["expanded_bytes"];chunk_entries+=inventory["entry_count"]
            need(sha(review.read_exact_owned(src,cap))==p["sha256"] and compressed<=profile.VENDOR_COMPRESSED_CAP and chunk_expanded<=profile.VENDOR_UNPACKED_CAP and expanded<=len(review.VENDOR_CHUNKS)*profile.VENDOR_UNPACKED_CAP and entries<=review.MAX_VENDOR_ENTRIES,"vendor archive changed or cap")
            need(chunk_compressed<=expected["compressed_bytes"] and chunk_expanded<=expected["expanded_bytes"]
                 and chunk_entries<=expected["entry_count"],"vendor chunk claimed counters exceeded")
            target=dest/name;files=extract_verified_tar(raw,target,name,inventory,check)
            cargo=review.read_exact_owned(target/"Cargo.toml",VENDOR_CARGO_TOML_CAP)
            pkg=tomllib.loads(cargo.decode("utf-8"))["package"]
            need(pkg.get("name")==p["name"] and pkg.get("version")==p["version"],"vendor Cargo.toml identity differs")
            hashes={x["path"][len(name)+1:]:x["sha256"] for x in files if x["kind"]=="file"}
            need("Cargo.toml" in hashes and ".cargo-checksum.json" not in hashes,"vendor checksum manifest shape")
            # Rehash every extracted regular file before creating the directory
            # source checksum table. The archive's SHA is the Cargo.lock checksum.
            for rel,digest in hashes.items():
                check();path=target/rel;raw_file=review.read_exact_owned(path,COPY_FILE_CAP);need(sha(raw_file)==digest,"vendor extracted bytes changed")
            checksum=canonical({"files":hashes,"package":p["sha256"]});review.write_new(target/".cargo-checksum.json",checksum)
            checksums.append({"name":p["name"],"version":p["version"],"manifest_sha256":sha(checksum)})
            rows.append({"name":p["name"],"version":p["version"],"sha256":p["sha256"],"bytes":len(raw),**inventory})
        chunk={"first_ordinal":first,"last_ordinal":last,"crate_count":last-first+1,
               "compressed_bytes":chunk_compressed,"expanded_bytes":chunk_expanded,"entry_count":chunk_entries,
               "crate_inventory_sha256":sha(canonical(rows[first-1:last]))}
        need(len(rows)==last and chunk==expected_chunks[len(observed_chunks)],"vendor chunk inventory differs")
        observed_chunks.append(chunk)
    need(observed_chunks==expected_chunks and len(rows)==receipt.get("crate_count")==255 and compressed==receipt.get("compressed_bytes") and expanded==receipt.get("expanded_bytes") and entries==receipt.get("entry_count_observed") and sha(canonical(rows))==receipt.get("crate_inventory_sha256"),"vendor receipt differs")
    need({p.name for p in dest.iterdir()}=={p["name"]+"-"+p["version"] for p in spec["crates"]},"vendor directory count differs")
    return {"crate_count":len(rows),"vendor_checksum_manifests_sha256":sha(canonical(checksums)),"archive_inventory_sha256":sha(canonical(rows)),"vendor_inventory_policy":review.VENDOR_POLICY,"vendor_chunks":observed_chunks,"vendor_extracted":True,"cargo_validated":False}


def parse_index(raw):
    need(type(raw) is bytes and len(raw)<=stage.META_CAP and raw.endswith(b"\0"),"direct index bound")
    result={}
    for line in raw[:-1].split(b"\0"):
        prefix,sep,path=line.partition(b"\t");parts=prefix.split(b" ")
        need(sep and len(parts)==3 and parts[0] in (b"100644",b"100755") and stage.HEX.fullmatch(parts[1]) and parts[2]==b"0","direct index row")
        name=path.decode("utf-8","strict");manifest.path_parts("sources/"+name);need(name not in result,"direct index duplicate")
        result[name]=(parts[0].decode(),parts[1].decode())
    return result


def reconstruct_git(pin,root,receipt,value,work,runner):
    """Recreate exact local shallow objects/index from verified staged bytes.

    Only the future guest invokes this. No remote, checkout filter or execution
    of any source; all commands use the reviewed local-only Git configuration.
    """
    need(not work.exists() and not work.is_symlink(),"direct worktree destination exists");stage.no_symlink_chain(work.parent);work.mkdir()
    prefix="sources/"+pin.role+"/";files=[]
    selected=[e for e in value["entries"] if e["path"].startswith(prefix) and e["kind"]=="file"]
    need(len(selected)==pin.blobs,"direct staged Git count")
    runner.run(index.LOCAL_GIT+["init","--template=","--object-format=sha1","."],work)
    for key,val in (("core.filemode","true"),("core.autocrlf","false"),("core.fsmonitor","false")):
        runner.run(index.LOCAL_GIT+["config","--local",key,val],work)
    objects=work/".git/objects"
    for e in sorted(selected,key=lambda row:row["path"].encode("utf-8")):
        runner.check();rel=e["path"].removeprefix(prefix);manifest.path_parts("sources/"+rel)
        need(e["mode"] in (0o644,0o755),"direct staged Git mode")
        parent=stage.safe_mkdir(work,rel.rpartition("/")[0]);raw=_copy_file(root/e["path"],parent/rel.rpartition("/")[2],e["bytes"],e["sha256"],e["mode"])
        oid=index.object_writer(objects,"blob",raw)
        files.append({"path":rel,"git_mode":"100755" if e["mode"]==0o755 else "100644","git_blob":oid,"bytes":len(raw),"sha256":sha(raw)})
    rows=[(x["path"],x["git_mode"],x["git_blob"]) for x in files];sizes={x["git_blob"]:x["bytes"] for x in files}
    total=profile.validate_inventory(pin,rows,sizes);need(total==receipt.get("blob_bytes") and sha(canonical(files))==receipt.get("blob_inventory_sha256"),"direct staged blob receipt differs")
    need(index.write_trees(objects,rows)==pin.tree,"direct reconstructed Git tree differs")
    meta_root=root/"recipes"/(pin.role+"-git-metadata")
    body=review.read_exact_owned(meta_root/"commit-body",index.COMMIT_CAP);shallow=review.read_exact_owned(meta_root/"shallow",41)
    info=index.commit_object(body,pin.commit,pin.tree)
    metadata={"schema":"direct-media-git-metadata-v1","role":pin.role,"commit_object":info,"shallow_boundary":index.shallow_identity(shallow,pin.commit,info["parents"],True),"metadata_from_same_fetch":True,"index_reconstructed":False}
    need(canonical(metadata)==review.read_exact_owned(meta_root/"metadata.json",64*1024) and sha(canonical(metadata))==receipt.get("metadata_sha256"),"direct authentic Git metadata differs")
    index.object_writer(objects,"commit",body,pin.commit);review.write_new(work/".git/shallow",shallow)
    runner.run(index.LOCAL_GIT+["update-ref","--no-deref","HEAD",pin.commit],work)
    runner.run(index.LOCAL_GIT+["read-tree",pin.commit],work)
    need(runner.run(index.LOCAL_GIT+["rev-parse","HEAD"],work).strip().decode()==pin.commit and runner.run(index.LOCAL_GIT+["rev-parse","HEAD^{tree}"],work).strip().decode()==pin.tree and runner.run(index.LOCAL_GIT+["rev-parse","--is-shallow-repository"],work).strip()==b"true","direct Git HEAD/tree differs")
    need(review.read_exact_owned(work/".git/HEAD",41)==pin.commit.encode()+b"\n","direct Git HEAD is not detached")
    runner.run(index.LOCAL_GIT+["fsck","--strict","--no-reflogs","HEAD"],work)
    raw_index=runner.run(index.LOCAL_GIT+["ls-files","--stage","-z"],work)
    need(parse_index(raw_index)=={n:(m,h) for n,m,h in rows},"direct reconstructed index differs")
    runner.run(index.LOCAL_GIT+["diff","--quiet","--no-ext-diff","--no-textconv","--"],work)
    runner.run(index.LOCAL_GIT+["diff","--cached","--quiet","--no-ext-diff","--no-textconv","--"],work)
    return {"role":pin.role,"commit":pin.commit,"tree":pin.tree,"index_sha256":sha(raw_index),"authentic_index_reconstructed":True}


def required_future_guest_binding():
    """Contract only; actual Docker inspection and prefix validation separate."""
    contract=adapter.material_handoff_contract()
    need(contract["same_run_partition_receipt_schema_required"]==review.RECEIPT_SCHEMA=="direct-media-material-review-v2"
         and contract["retained_handoff_schema_required"]=="direct-media-retained-v2"
         and contract["required_vendor_inventory_policy"]==review.VENDOR_POLICY
         and contract["required_vendor_chunk_ranges"]==[list(x) for x in review.VENDOR_CHUNKS],
         "retained adapter v2 contract mismatch")
    return {**contract,"actual_guest_binding_verified":False,"prefix_ready_verified":False,
            "git_and_vendor_materialization_implementation_available":True,"actual_vendor_v1_ready":False,"actual_vendor_v2_guest_ready":False,"cargo_vendor_validated":False,"target_execution_authorized":False}


def materialize_wraps(root,receipt,mpv):
    """Exact archive layout required by the derived offline script."""
    specs=[(n,size,sha256) for n,_,size,sha256 in profile.WRAP_ASSETS]+[(profile.CPP_ARCHIVE[0],profile.CPP_ARCHIVE[2],profile.CPP_ARCHIVE[3])]
    rows=[];cache=stage.safe_mkdir(mpv,"subprojects/packagecache")
    for name,cap,digest in specs:
        src=root/"sources"/name
        dest=mpv/name if name==profile.CPP_ARCHIVE[0] else (mpv/"subprojects/mujs.wrap" if name=="mujs.wrap" else cache/name)
        raw=_archive_copy(src,dest,cap,digest);profile.verify_archive(name,raw)
        if name.endswith(".zip"):inventory=review.patch_zip_inventory(raw)
        elif name.endswith(".tar.gz"):
            inventory=review.tar_inventory(src,name.removesuffix(".tar.gz"),32*MIB,expected_git_comment=profile.CPPWINRT["commit"] if name==profile.CPP_ARCHIVE[0] else "observe")
            if name==profile.CPP_ARCHIVE[0]:extract_verified_tar(raw,mpv/name.removesuffix(".tar.gz"),name.removesuffix(".tar.gz"),inventory)
        else:inventory=None
        need(sha(review.read_exact_owned(src,cap))==digest,"wrap source changed")
        rows.append({"role":name,"bytes":len(raw),"sha256":digest,"archive_inventory":inventory})
    need(rows==receipt.get("assets"),"wrap/C++WinRT receipt differs")
    return {"assets_sha256":sha(canonical(rows)),"cppwinrt_extracted":True,"mujs_cache_verified":True}


def derive_adapter_from_retained(material,expected_ident, *, whole=False):
    verified,_=verify_retained(material,expected_ident,whole=whole)
    core=verified["core"][0];libs=verified["direct-libs"][0]
    inputs={adapter.PRODUCER:review.read_exact_owned(core/"recipes/build.sh",64*1024),
            adapter.VULKAN:review.read_exact_owned(core/"recipes/ffmpeg-vulkan-portability-subset.patch",64*1024)}
    for role in (adapter.MINGW,adapter.COMMON):inputs[role]=review.read_exact_owned(core/"sources"/role,64*1024)
    for role in (adapter.RUSTC,adapter.COMMAND_CONTEXT):inputs[role]=review.read_exact_owned(libs/"sources"/role,64*1024)
    return adapter.derive(inputs)


GUEST_MATERIAL_CAP=2*1024*MIB


def assemble_guest_material(material,ident,producer_tree,runner, *, whole=False):
    """Future guest-only preparation; no target execution or prefix claim.

    The external reviewed wrapper must enforce actual Docker bindings, quota,
    network absence and exact runner/tool identity before invoking this seam.
    """
    manifest.linux_only()
    required_future_guest_binding()
    guest=Path("/work");producer=guest/"producer";stage_root=Path("/stage/direct");derived_root=Path("/stage/adapter")
    need(tuple(material.roots)==tuple(stage_root/x for x in profile.PARTITIONS),"fixed guest stage mapping required")
    need(type(producer_tree) is str and manifest.COMMIT.fullmatch(producer_tree),"trusted producer tree required")
    stage.no_symlink_chain(producer);stage.no_symlink_chain(derived_root)
    need(runner.run(index.LOCAL_GIT+["rev-parse","HEAD"],producer).strip().decode()==ident["revision"] and runner.run(index.LOCAL_GIT+["rev-parse","HEAD^{tree}"],producer).strip().decode()==producer_tree and not runner.run(index.LOCAL_GIT+["status","--porcelain","--untracked-files=no"],producer),"guest producer checkout differs")
    verified,lock=verify_retained(material,ident,whole=whole)
    output,adapter_receipt=derive_adapter_from_retained(material,ident,whole=whole)
    # Independent exact read-only adapter bytes, no arbitrary caller script.
    actual=set();directories=set()
    for parent,dirs,files in os.walk(derived_root,followlinks=False):
        for name in dirs+files:
            path=Path(parent)/name;rel=path.relative_to(derived_root).as_posix();manifest.path_parts("sources/"+rel)
            need(not path.is_symlink(),"guest adapter link refused")
            (directories if name in dirs else actual).add(rel)
            need(len(actual)+len(directories)<=64,"guest adapter entry cap")
    expected_dirs={"/".join(role.split("/")[:i]) for role in output for i in range(1,len(role.split("/")))}
    need(actual==set(output) and directories==expected_dirs,"guest adapter path set differs")
    for role,raw in output.items():need(review.read_exact_owned(derived_root/role,256*1024)==raw,"guest adapter bytes differ")
    work=producer/"work";cargo_home=guest/"cargo-home";vendor=guest/"cargo-vendor"
    for path in (work,cargo_home,vendor):need(not path.exists() and not path.is_symlink(),"guest material path already exists")
    work.mkdir();cargo_home.mkdir()
    results=[];mpv=work/"mpv"
    for pin in profile.GIT:
        group=next(name for name,roles,_ in profile.GIT_PARTITIONS if pin.role in roles)
        root,receipt,value=verified[group]
        rows=[r for r in receipt["repositories"] if r["role"]==pin.role];need(len(rows)==1 and rows[0]["commit"]==pin.commit and rows[0]["tree"]==pin.tree,"guest Git receipt role")
        dest=mpv if pin.role=="mpv" else mpv/pin.role
        results.append(reconstruct_git(pin,root,rows[0],value,dest,runner))
        need(stage.size(work)<=GUEST_MATERIAL_CAP,"guest material observed cap")
    root,receipt,_=verified[profile.ARCHIVE_PARTITION];wraps=materialize_wraps(root,receipt,mpv)
    root,receipt,_=verified[profile.VENDOR_PARTITION];vendor_result=materialize_vendor(root,receipt,lock,vendor,runner.check)
    review.write_new(cargo_home/"config.toml",output["cargo-home/config.toml"])
    need(stage.size(work)+stage.size(vendor)+stage.size(cargo_home)<=GUEST_MATERIAL_CAP,"guest total material observed cap")
    verify_retained(material,ident,whole=whole)
    need(runner.run(index.LOCAL_GIT+["rev-parse","HEAD"],producer).strip().decode()==ident["revision"] and runner.run(index.LOCAL_GIT+["rev-parse","HEAD^{tree}"],producer).strip().decode()==producer_tree and not runner.run(index.LOCAL_GIT+["status","--porcelain","--untracked-files=no"],producer),"guest producer checkout changed")
    return {"schema":"direct-media-guest-material-observation-v2","plan_sha256":material.plan_sha256,"producer_tree":producer_tree,"git":results,"wraps":wraps,"vendor":vendor_result,
            "adapter_receipt_sha256":sha(output["adapter-receipt.json"]),"actual_guest_material_observed":True,"actual_guest_binding_verified":False,
            "prefix_ready_verified":False,"cargo_vendor_validated":False,"build_executed":False,"source_complete":False,"release_authorized":False}
