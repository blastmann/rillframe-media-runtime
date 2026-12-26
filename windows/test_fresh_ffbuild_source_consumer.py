import copy
import datetime as dt
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile
import fresh_ffbuild_source_consumer as c
import fresh_ffbuild_source_stage as s
import fresh_libiconv_index as idx

def oid(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def fixture_identity():
    env={"GITHUB_ACTIONS":"true","RUNNER_OS":"Linux","GITHUB_REPOSITORY":s.REPOSITORY,
         "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":s.PRODUCER_REF,
         "GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40,"GITHUB_RUN_ID":"42","RILLFRAME_CANDIDATE_VERSION":"0.2.0",
         "SOURCE_ARTIFACT_ID":"99","SOURCE_ARTIFACT_DIGEST":"b"*64,
         "SOURCE_ARTIFACT_NAME":"rillframe-media-windows-source-stage-0.2.0-"+"a"*40,"SOURCE_MANIFEST_SHA256":"c"*64}
    return env,c.request_identity(env)

def zip_bytes(files,extra=None):
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w") as z:
        for n,b in files.items():z.writestr(n,b)
        if extra:z.writestr(*extra)
    return out.getvalue()

def synthetic_group(group=s.BASE_GROUP):
    selected,components,recipe_files=s.source_profile(group)
    _,(ident,pin)=fixture_identity()
    cwd=Path(__file__).parent.parent
    entries=[];data={};profiles=[];repos=[];tracked=0;commit_body=None;shallow=None;metadata=None
    for name,original,canonical,commit,_,dest in selected:
        b=(name+" fixture").encode();path=dest+"/a";blob=oid(b)
        tree=s.tree_hash([("a","100644",blob)])
        if name=="libiconv":
            commit_body=b"tree "+tree.encode()+b"\nparent "+b"3"*40+b"\n\nsynthetic fixture\n"
            commit=hashlib.sha1(idx.raw_object("commit",commit_body)).hexdigest()
            shallow=commit.encode()+b"\n";metadata=idx.metadata(commit_body,shallow,commit,tree)
        profiles.append((name,original,canonical,commit,tree,dest))
        row={"path":"a","git_mode":"100644","git_blob":blob,"bytes":len(b),"sha256":c.sha(b)}
        ref={"original":original,"canonical":canonical,"redirects_followed":False}
        ref.update({"direct_https_fetch":True} if original==canonical else {"original_head_status":302,"canonical_head_status":200})
        repos.append({"name":name,"reference":ref,"commit":commit,"tree":tree,"destination":dest,
                      "tracked_blob_count":1,"tracked_bytes":len(b),"files":[row]})
        data[path]=b;tracked+=len(b)
    for component,n in zip(components,recipe_files,strict=True):
        data[component["staged_recipe"]]=(cwd/"windows"/n).read_bytes()
    for n in ("fresh_ffbuild_source_stage.py","staged_source_manifest.py","fresh_libiconv_index.py"):
        data["tools/"+n]=(cwd/"windows"/n).read_bytes()
    from pathlib import PurePosixPath
    dirs={str(parent) for n in data for parent in PurePosixPath(n).parents if str(parent)!="."}
    for n in dirs:entries.append({"path":n,"role":n.split("/")[0],"kind":"directory","mode":0o755})
    for n,b in data.items():entries.append({"path":n,"role":n.split("/")[0],"kind":"file","mode":0o644,"bytes":len(b),"sha256":c.sha(b)})
    m=s.manifest.manifest_from_entries(ident["producer_revision"],entries);mf=s.manifest.canonical_json(m);pin["manifest_sha256"]=c.sha(mf)
    tar=io.BytesIO()
    with tarfile.open(fileobj=tar,mode="w",format=tarfile.USTAR_FORMAT) as t:
        root=tarfile.TarInfo("stage");root.mode=0o755;root.type=tarfile.DIRTYPE;t.addfile(root)
        for e in entries:
            item=tarfile.TarInfo("stage/"+e["path"]);item.mode=e["mode"]
            if e["kind"]=="directory":item.type=tarfile.DIRTYPE;t.addfile(item)
            else:item.size=e["bytes"];t.addfile(item,io.BytesIO(data[e["path"]]))
    compressed=gzip.compress(tar.getvalue(),mtime=0)
    check=s.verify_tar(io.BytesIO(tar.getvalue()),mf,pin["manifest_sha256"])
    files={"staged.json":mf,"full-git-trees.json":s.manifest.canonical_json({"schema":"fresh-ffbuild-full-git-trees-v1","repositories":repos}),
           "staged-tree.tar.gz":compressed,"stage-verification.json":s.manifest.canonical_json({"fixture":True}),
           "archive-verification.json":s.manifest.canonical_json(check),
           "libiconv.commit-body":commit_body,"libiconv.shallow":shallow,"libiconv-commit-metadata.json":s.manifest.canonical_json(metadata)}
    evidence={n:{"bytes":len(b),"sha256":c.sha(b)} for n,b in files.items()}
    base=profiles[:len(s.PROFILE)]
    png=profiles[3] if group in (s.LIBPNG_GROUP,s.FOUNDATION_GROUP) else s.LIBPNG_SPEC
    xz=profiles[-1] if group in (s.XZ_GROUP,s.FOUNDATION_GROUP) else s.XZ_SPEC
    leaf_b=tuple(profiles[len(s.PROFILE):]) if group==s.LEAF_B_GROUP else s.LEAF_B_SPECS
    leaf_a=tuple(profiles[len(s.PROFILE):]) if group==s.LEAF_A_GROUP else s.LEAF_A_SPECS
    leaf_c=tuple(profiles[len(s.PROFILE):]) if group==s.LEAF_C_GROUP else s.LEAF_C_SPECS
    with patch.object(s,"LEAF_C_SPECS",leaf_c),patch.object(s,"LEAF_A_SPECS",leaf_a),patch.object(s,"PROFILE",tuple(base)),patch.object(s,"LIBPNG_SPEC",png),patch.object(s,"XZ_SPEC",xz),patch.object(s,"LEAF_B_SPECS",leaf_b):
        files["receipt.json"]=s.manifest.canonical_json(s.make_receipt(ident,pin["manifest_sha256"],tracked,evidence,metadata,group=group))
    raw=zip_bytes(files);pin["digest"]=c.sha(raw)
    return ident,pin,profiles,files,data,raw,cwd

class Consumer(unittest.TestCase):
    def test_bound_run_and_artifact_metadata(self):
        env,(ident,pin)=fixture_identity()
        run={"id":42,"run_attempt":1,"head_sha":"a"*40,"head_branch":s.PRODUCER_REF.removeprefix("refs/heads/"),
             "event":"workflow_dispatch","repository":{"id":c.REPO_ID},"head_repository":{"id":c.REPO_ID},"status":"in_progress"}
        c.validate_run(run,ident)
        now=dt.datetime(2026,12,26,tzinfo=dt.timezone.utc)
        d={"id":99,"name":pin["name"],"digest":"sha256:"+pin["digest"],"size_in_bytes":42,
           "expired":False,"expires_at":"2026-12-27T00:00:00Z","workflow_run":{"id":42,"head_sha":"a"*40,
           "head_branch":run["head_branch"],"repository_id":c.REPO_ID,"head_repository_id":c.REPO_ID}}
        self.assertEqual(c.validate_artifact(d,ident,pin,now),42)
        with self.assertRaises(ValueError):c.validate_artifact(d,ident,pin,now,max_bytes=41)
        with self.assertRaises(ValueError):c.validate_artifact(d,ident,pin,now,max_bytes=c.ZIP_CAP+1)
        for k,v in (("id",41),("run_attempt",2),("head_sha","e"*40),("status","completed"),("event","push")):
            with self.assertRaises(ValueError):c.validate_run({**run,k:v},ident)
        for k,v in (("id",98),("expired",True),("size_in_bytes",c.ZIP_CAP+1),("digest","sha256:"+"f"*64),("name","forged")):
            with self.assertRaises(ValueError):c.validate_artifact({**d,k:v},ident,pin,now)
        for field,value in (("SOURCE_ARTIFACT_NAME","other"),("GITHUB_RUN_ATTEMPT","2"),("GITHUB_REF","refs/heads/other"),("SOURCE_ARTIFACT_ID","0")):
            with self.assertRaises(ValueError):c.request_identity({**env,field:value})
    def test_signed_url_only_approved_no_auth(self):
        good="https://productionresultssa12.blob.core.windows.net/actions-results/fixture?sig=synthetic"
        self.assertEqual(c.signed_url(good),good)
        for bad in (good.replace("https:","http:"),good.replace("productionresultssa12","evil"),
                    good.replace("/actions-results/","/other/"),good.replace("https://","https://user@"),good.replace(".net/",".net:443/")):
            with self.assertRaises(ValueError):c.signed_url(bad)
    def test_stage_receipt_and_safe_materialization(self):
        ident,pin,profile,files,data,raw,cwd=synthetic_group()
        with patch.object(s,"PROFILE",tuple(profile)),tempfile.TemporaryDirectory() as d:
            self.assertEqual(c.unzip(raw,pin),files)
            import time
            m,blobs,_,_=c.verify_group(files,ident,pin,cwd,time.monotonic()+10)
            dest=Path(d)/"stage";c.materialize(files["staged-tree.tar.gz"],m,blobs,dest,time.monotonic()+10)
            for n,b in data.items():self.assertEqual((dest/n).read_bytes(),b)
            bad=dict(blobs);bad[next(iter(bad))]="0"*40
            with self.assertRaises(ValueError):c.materialize(files["staged-tree.tar.gz"],m,bad,Path(d)/"bad",time.monotonic()+10)
            for key in ("release_authorized","same_run_build_consumed"):
                changed=dict(files);receipt=json.loads(files["receipt.json"]);receipt[key]=True;changed["receipt.json"]=s.manifest.canonical_json(receipt)
                with self.assertRaises(ValueError):c.verify_group(changed,ident,pin,cwd,time.monotonic()+10)
            for n in ("staged.json","full-git-trees.json","staged-tree.tar.gz","libiconv.commit-body","libiconv.shallow","libiconv-commit-metadata.json"):
                changed=dict(files);changed[n]+=b"x"
                with self.assertRaises((ValueError,json.JSONDecodeError)):c.verify_group(changed,ident,pin,cwd,time.monotonic()+10)
    def test_source_group_selection_not_inferred_from_artifact(self):
        self.assertEqual(s.source_group_from_env({}),s.BASE_GROUP)
        self.assertEqual(s.source_group_from_env({"RILLFRAME_SOURCE_GROUP":s.LIBPNG_GROUP}),s.LIBPNG_GROUP)
        for bad in ("", "other", "base-libpng,extra"):
            with self.assertRaises(ValueError):s.source_group_from_env({"RILLFRAME_SOURCE_GROUP":bad})
    def test_explicit_xz_group_actual_pins_cross_profile_refusal(self):
        self.assertEqual(s.source_group_from_env({"RILLFRAME_SOURCE_GROUP":"base-xz"}),s.XZ_GROUP)
        self.assertEqual(s.source_profile(s.XZ_GROUP)[0][-1],s.XZ_SPEC)
        self.assertEqual(s.XZ_SPEC[3:5],("59fe283691c0d18793e3aad43cdf45ea700a3972","da12aa5e66365d669f31b9b545895733a6ee626d"))
        self.assertEqual(s.XZ_COMPONENT["recipe_sha256"],c.sha((Path(__file__).parent/"xz_ffbuild_recipe.sh").read_bytes()))
        ident,pin,profiles,files,data,raw,cwd=synthetic_group(s.XZ_GROUP)
        receipt=c.load(files["receipt.json"])
        self.assertEqual(receipt["source_group"],s.XZ_GROUP)
        self.assertEqual(receipt["status"],"BASE_XZ_SOURCE_GROUP_STAGED_NOT_CONSUMED")
        self.assertEqual(receipt["source_repository_count"],4)
        self.assertFalse(receipt["build_performed"])
        self.assertFalse(receipt["release_authorized"])
        with patch.object(s,"PROFILE",tuple(profiles[:3])),patch.object(s,"XZ_SPEC",profiles[3]),tempfile.TemporaryDirectory() as d:
            c.verify_group(files,ident,pin,cwd,time.monotonic()+10,group=s.XZ_GROUP)
            for wrong in (s.BASE_GROUP,s.LIBPNG_GROUP):
                with self.assertRaises(ValueError):c.verify_group(files,ident,pin,cwd,time.monotonic()+10,group=wrong)
            changed=dict(files);forged=dict(receipt);forged["source_group"]=s.LIBPNG_GROUP
            changed["receipt.json"]=s.manifest.canonical_json(forged)
            with self.assertRaises(ValueError):c.verify_group(changed,ident,pin,cwd,time.monotonic()+10,group=s.XZ_GROUP)
            changed=dict(files);forged=dict(receipt);forged["build_performed"]=True
            changed["receipt.json"]=s.manifest.canonical_json(forged)
            with self.assertRaises(ValueError):c.verify_group(changed,ident,pin,cwd,time.monotonic()+10,group=s.XZ_GROUP)

    def test_foundation_group_preserved_and_refuses_leaf_cross_profile(self):
        ident,pin,profiles,files,data,raw,cwd=synthetic_group(s.FOUNDATION_GROUP)
        receipt=c.load(files["receipt.json"])
        self.assertEqual(receipt["source_group"],s.FOUNDATION_GROUP)
        self.assertEqual(receipt["status"],"FOUNDATION_SOURCE_GROUP_STAGED_NOT_CONSUMED")
        self.assertEqual([r["component"] for r in receipt["components"]],["zlib","libiconv","libpng","xz"])
        with patch.object(s,"PROFILE",tuple(profiles[:3])),patch.object(s,"LIBPNG_SPEC",profiles[3]),patch.object(s,"XZ_SPEC",profiles[4]):
            c.verify_group(files,ident,pin,cwd,time.monotonic()+10,group=s.FOUNDATION_GROUP)
            with self.assertRaises(ValueError):c.verify_group(files,ident,pin,cwd,time.monotonic()+10,group=s.LEAF_B_GROUP)

    def test_explicit_leaf_b_group_cannot_cross_accept_other_profiles(self):
        ident,pin,profiles,files,data,raw,cwd=synthetic_group(s.LEAF_B_GROUP)
        receipt=c.load(files["receipt.json"])
        self.assertEqual(receipt["source_group"],s.LEAF_B_GROUP)
        self.assertEqual(receipt["status"],"BASE_LEAF_B_SOURCE_GROUP_STAGED_NOT_CONSUMED")
        self.assertEqual(receipt["source_repository_count"],6)
        self.assertFalse(receipt["build_performed"])
        self.assertFalse(receipt["release_authorized"])
        with patch.object(s,"PROFILE",tuple(profiles[:3])),patch.object(s,"LEAF_B_SPECS",tuple(profiles[3:])),tempfile.TemporaryDirectory() as d:
            self.assertEqual(c.unzip(raw,pin),files)
            m,blobs,_,_=c.verify_group(files,ident,pin,cwd,time.monotonic()+10,group=s.LEAF_B_GROUP)
            dest=Path(d)/"stage";c.materialize(files["staged-tree.tar.gz"],m,blobs,dest,time.monotonic()+10)
            for name in ("ogg","gmp","libsamplerate"):
                self.assertEqual((dest/("sources/"+name+"/a")).read_bytes(),data["sources/"+name+"/a"])
            for other in (s.BASE_GROUP,s.LIBPNG_GROUP,s.XZ_GROUP,s.FOUNDATION_GROUP):
                with self.assertRaises(ValueError):c.verify_group(files,ident,pin,cwd,time.monotonic()+10,group=other)
            for key,value in (("source_group",s.XZ_GROUP),("build_performed",True),("release_authorized",True)):
                changed={**files,"receipt.json":s.manifest.canonical_json({**receipt,key:value})}
                with self.assertRaises(ValueError):c.verify_group(changed,ident,pin,cwd,time.monotonic()+10,group=s.LEAF_B_GROUP)
            for name in ("ogg","gmp","libsamplerate"):
                doc=c.load(files["full-git-trees.json"]);next(x for x in doc["repositories"] if x["name"]==name)["commit"]="0"*40
                changed={**files,"full-git-trees.json":s.manifest.canonical_json(doc)}
                with self.assertRaises(ValueError):c.verify_group(changed,ident,pin,cwd,time.monotonic()+10,group=s.LEAF_B_GROUP)

    def test_explicit_leaf_a_group_cannot_cross_accept_other_profiles(self):
        ident,pin,profiles,files,data,raw,cwd=synthetic_group(s.LEAF_A_GROUP)
        receipt=c.load(files["receipt.json"])
        self.assertEqual(receipt["source_group"],s.LEAF_A_GROUP)
        self.assertEqual(receipt["status"],"BASE_LEAF_A_SOURCE_GROUP_STAGED_NOT_CONSUMED")
        self.assertEqual(receipt["source_repository_count"],7)
        self.assertFalse(receipt["build_performed"])
        self.assertFalse(receipt["release_authorized"])
        with patch.object(s,"PROFILE",tuple(profiles[:3])),patch.object(s,"LEAF_A_SPECS",tuple(profiles[3:])),tempfile.TemporaryDirectory() as d:
            self.assertEqual(c.unzip(raw,pin),files)
            m,blobs,_,_=c.verify_group(files,ident,pin,cwd,time.monotonic()+10,group=s.LEAF_A_GROUP)
            dest=Path(d)/"stage";c.materialize(files["staged-tree.tar.gz"],m,blobs,dest,time.monotonic()+10)
            for name in ("brotli","zstd","fribidi","libunibreak"):
                self.assertEqual((dest/("sources/"+name+"/a")).read_bytes(),data["sources/"+name+"/a"])
            for other in (s.BASE_GROUP,s.LIBPNG_GROUP,s.XZ_GROUP,s.FOUNDATION_GROUP):
                with self.assertRaises(ValueError):c.verify_group(files,ident,pin,cwd,time.monotonic()+10,group=other)
            for key,value in (("source_group",s.XZ_GROUP),("build_performed",True),("release_authorized",True)):
                changed={**files,"receipt.json":s.manifest.canonical_json({**receipt,key:value})}
                with self.assertRaises(ValueError):c.verify_group(changed,ident,pin,cwd,time.monotonic()+10,group=s.LEAF_A_GROUP)
            for name in ("brotli","zstd","fribidi","libunibreak"):
                doc=c.load(files["full-git-trees.json"]);next(x for x in doc["repositories"] if x["name"]==name)["commit"]="0"*40
                changed={**files,"full-git-trees.json":s.manifest.canonical_json(doc)}
                with self.assertRaises(ValueError):c.verify_group(changed,ident,pin,cwd,time.monotonic()+10,group=s.LEAF_A_GROUP)

    def test_explicit_leaf_c_group_cannot_cross_accept_other_profiles(self):
        ident,pin,profiles,files,data,raw,cwd=synthetic_group(s.LEAF_C_GROUP)
        receipt=c.load(files["receipt.json"])
        self.assertEqual(receipt["source_group"],s.LEAF_C_GROUP)
        self.assertEqual(receipt["status"],"BASE_LEAF_C_SOURCE_GROUP_STAGED_NOT_CONSUMED")
        self.assertEqual(receipt["source_repository_count"],5)
        self.assertFalse(receipt["build_performed"])
        self.assertFalse(receipt["release_authorized"])
        with patch.object(s,"PROFILE",tuple(profiles[:3])),patch.object(s,"LEAF_C_SPECS",tuple(profiles[3:])),tempfile.TemporaryDirectory() as d:
            self.assertEqual(c.unzip(raw,pin),files)
            m,blobs,_,_=c.verify_group(files,ident,pin,cwd,time.monotonic()+10,group=s.LEAF_C_GROUP)
            dest=Path(d)/"stage";c.materialize(files["staged-tree.tar.gz"],m,blobs,dest,time.monotonic()+10)
            for name in ("lcms2","libxml2"):
                self.assertEqual((dest/("sources/"+name+"/a")).read_bytes(),data["sources/"+name+"/a"])
            for other in (s.BASE_GROUP,s.LIBPNG_GROUP,s.XZ_GROUP,s.FOUNDATION_GROUP):
                with self.assertRaises(ValueError):c.verify_group(files,ident,pin,cwd,time.monotonic()+10,group=other)
            for key,value in (("source_group",s.XZ_GROUP),("build_performed",True),("release_authorized",True)):
                changed={**files,"receipt.json":s.manifest.canonical_json({**receipt,key:value})}
                with self.assertRaises(ValueError):c.verify_group(changed,ident,pin,cwd,time.monotonic()+10,group=s.LEAF_C_GROUP)
            for name in ("lcms2","libxml2"):
                doc=c.load(files["full-git-trees.json"]);next(x for x in doc["repositories"] if x["name"]==name)["commit"]="0"*40
                changed={**files,"full-git-trees.json":s.manifest.canonical_json(doc)}
                with self.assertRaises(ValueError):c.verify_group(changed,ident,pin,cwd,time.monotonic()+10,group=s.LEAF_C_GROUP)

    def test_explicit_libpng_group_cannot_cross_accept_base_profile(self):
        import time
        ident,pin,profiles,files,data,raw,cwd=synthetic_group(s.LIBPNG_GROUP)
        receipt=json.loads(files["receipt.json"])
        self.assertEqual(receipt["schema"],"rillframe-windows-fresh-source-group-v3")
        self.assertEqual(receipt["source_group"],s.LIBPNG_GROUP)
        self.assertEqual(receipt["source_repository_count"],4)
        self.assertEqual([x["component"] for x in receipt["components"]],["zlib","libiconv","libpng"])
        self.assertFalse(receipt["release_authorized"])
        with patch.object(s,"PROFILE",tuple(profiles[:3])),patch.object(s,"LIBPNG_SPEC",profiles[3]),tempfile.TemporaryDirectory() as d:
            m,blobs,_,_=c.verify_group(files,ident,pin,cwd,time.monotonic()+10,group=s.LIBPNG_GROUP)
            self.assertIn("sources/libpng/a",blobs)
            dest=Path(d)/"stage";c.materialize(files["staged-tree.tar.gz"],m,blobs,dest,time.monotonic()+10)
            self.assertEqual((dest/"sources/libpng/a").read_bytes(),data["sources/libpng/a"])
            self.assertEqual((dest/"recipes/25-libpng.sh").read_bytes(),data["recipes/25-libpng.sh"])
            with self.assertRaises(ValueError):c.verify_group(files,ident,pin,cwd,time.monotonic()+10)
            for key,value in (("source_group",s.BASE_GROUP),("schema","rillframe-windows-fresh-source-group-v2"),
                              ("source_repository_count",3),("same_run_build_consumed",True)):
                changed=dict(files);changed["receipt.json"]=s.manifest.canonical_json({**receipt,key:value})
                with self.assertRaises(ValueError):c.verify_group(changed,ident,pin,cwd,time.monotonic()+10,group=s.LIBPNG_GROUP)
            bad=json.loads(files["full-git-trees.json"]);bad["repositories"][-1]["commit"]="0"*40
            changed={**files,"full-git-trees.json":s.manifest.canonical_json(bad)}
            with self.assertRaises(ValueError):c.verify_group(changed,ident,pin,cwd,time.monotonic()+10,group=s.LIBPNG_GROUP)
        base_ident,base_pin,base_profiles,base_files,_,_,base_cwd=synthetic_group()
        with patch.object(s,"PROFILE",tuple(base_profiles)):
            with self.assertRaises(ValueError):c.verify_group(base_files,base_ident,base_pin,base_cwd,time.monotonic()+10,group=s.LIBPNG_GROUP)
        for wrong in (None,"arbitrary",{"profile":"base"}):
            with self.assertRaises(ValueError):s.source_profile(wrong)
    @unittest.skipUnless(os.name=="posix","Actual safe symlink materialization on hosted Linux")
    def test_materialize_verified_internal_symlink_last(self):
        import time
        entries=[];data={}
        for role in ("sources","recipes","tools"):
            entries.append({"path":role,"role":role,"kind":"directory","mode":0o755})
            n=role+"/a";data[n]=b"fixture"
            entries.append({"path":n,"role":role,"kind":"file","mode":0o644,"bytes":7,"sha256":c.sha(data[n])})
        entries.append({"path":"sources/link","role":"sources","kind":"symlink","mode":0o777,
                        "target":"a","bytes":1,"sha256":c.sha(b"a")})
        m=s.manifest.manifest_from_entries("a"*40,entries);mf=s.manifest.canonical_json(m)
        t=io.BytesIO()
        with tarfile.open(fileobj=t,mode="w",format=tarfile.USTAR_FORMAT) as tar:
            root=tarfile.TarInfo("stage");root.type=tarfile.DIRTYPE;root.mode=0o755;tar.addfile(root)
            for e in entries:
                item=tarfile.TarInfo("stage/"+e["path"]);item.mode=e["mode"]
                if e["kind"]=="directory":item.type=tarfile.DIRTYPE;tar.addfile(item)
                elif e["kind"]=="symlink":item.type=tarfile.SYMTYPE;item.linkname=e["target"];tar.addfile(item)
                else:item.size=e["bytes"];tar.addfile(item,io.BytesIO(data[e["path"]]))
        s.verify_tar(io.BytesIO(t.getvalue()),mf,c.sha(mf))
        archive=gzip.compress(t.getvalue(),mtime=0)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"stage"
            c.materialize(archive,m,{"sources/a":oid(data["sources/a"]),"sources/link":oid(b"a")},root,time.monotonic()+10)
            self.assertEqual(os.readlink(root/"sources/link"),"a")
            self.assertEqual((root/"sources/link").read_bytes(),b"fixture")
    def test_reject_zip_extra_duplicate_and_digest_mismatch(self):
        _,pin,_,files,_,raw,_=synthetic_group()
        with self.assertRaises(ValueError):c.unzip(raw,{**pin,"digest":"0"*64})
        bad=zip_bytes(files,("extra",b"x"))
        with self.assertRaises(ValueError):c.unzip(bad,{**pin,"digest":c.sha(bad)})
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore");bad=zip_bytes(files,("receipt.json",b"x"))
        with self.assertRaises(ValueError):c.unzip(bad,{**pin,"digest":c.sha(bad)})
    def test_zip_rejects_crafted_nul_filename_and_unsupported_compression(self):
        _,pin,_,files,_,_,_=synthetic_group()
        renamed=dict(files);renamed["receipt.jsonX"]=renamed.pop("receipt.json")
        bad=zip_bytes(renamed).replace(b"receipt.jsonX",b"receipt.json\0")
        with zipfile.ZipFile(io.BytesIO(bad)) as z:
            member=next(r for r in z.infolist() if r.filename=="receipt.json")
            self.assertNotEqual(member.orig_filename,member.filename)
        with self.assertRaises(ValueError):c.unzip(bad,{**pin,"digest":c.sha(bad)})
        out=io.BytesIO()
        with zipfile.ZipFile(out,"w",compression=zipfile.ZIP_BZIP2) as z:
            for n,b in files.items():z.writestr(n,b)
        bad=out.getvalue()
        with self.assertRaises(ValueError):c.unzip(bad,{**pin,"digest":c.sha(bad)})
        # Both allowed formats still decode exact member bytes.
        for fmt in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):
            out=io.BytesIO()
            with zipfile.ZipFile(out,"w",compression=fmt) as z:
                for n,b in files.items():z.writestr(n,b)
            raw=out.getvalue();self.assertEqual(c.unzip(raw,{**pin,"digest":c.sha(raw)}),files)
if __name__=="__main__":unittest.main()
