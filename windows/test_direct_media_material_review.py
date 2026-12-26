import gzip
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import direct_media_material_review as review
import direct_media_profile as profile


def archive(entries, *, fmt=tarfile.USTAR_FORMAT, tail=b""):
    raw=io.BytesIO()
    with tarfile.open(fileobj=raw,mode="w",format=fmt) as t:
        for name,kind,body in entries:
            i=tarfile.TarInfo(name);i.mode=0o644
            if kind=="dir":i.type=tarfile.DIRTYPE;i.mode=0o755
            elif kind=="link":i.type=tarfile.SYMTYPE;i.linkname="inside"
            else:i.size=len(body)
            t.addfile(i,io.BytesIO(body) if kind=="file" else None)
    return gzip.compress(raw.getvalue()+tail,mtime=0)


class MaterialReview(unittest.TestCase):
    def test_identity_exact_branch_and_default_off(self):
        env={"GITHUB_ACTIONS":"true","RUNNER_OS":"Linux","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":review.REPO,"GITHUB_REF":review.REF,
             "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_WORKFLOW_REF":f"{review.REPO}/{review.WORKFLOW}@{review.REF}",
             "RILLFRAME_DIRECT_REVIEW":"true","GITHUB_SHA":"a"*40,"GITHUB_RUN_ID":"123","RILLFRAME_CANDIDATE_VERSION":"0.2.1"}
        self.assertEqual(review.identity(env)["run_id"],123)
        for k,v in (("GITHUB_REF","refs/heads/main"),("GITHUB_REPOSITORY","external/repo"),("GITHUB_RUN_ATTEMPT","2"),("RILLFRAME_DIRECT_REVIEW","false"),("GITHUB_RUN_ID","+1"),("RILLFRAME_CANDIDATE_VERSION","0.2.1/../"),("RUNNER_ENVIRONMENT","self-hosted")):
            with self.assertRaises(ValueError):review.identity(dict(env,**{k:v}))

    def test_redirect_fixed_exact_origins(self):
        cpp=profile.CPP_ARCHIVE[1];url="https://codeload.github.com/microsoft/cppwinrt/tar.gz/refs/tags/2.0.250303.1"
        self.assertTrue(review.allowed_redirect(cpp,url));self.assertFalse(review.allowed_redirect(cpp,url+"?x=1"))
        source=f"https://github.com/mesonbuild/wrapdb/releases/download/{profile.WRAPDB['tag']}/mujs.wrap"
        cdn="https://release-assets.githubusercontent.com/github-production-release-asset/123/a?sig=abc"
        self.assertTrue(review.allowed_redirect(source,cdn))
        for bad in (cdn.replace("https:","http:"),cdn.replace("release-assets.githubusercontent.com","evil.invalid"),cdn.replace("release-assets.githubusercontent.com","x@release-assets.githubusercontent.com"),cdn+"#fragment",cdn.split("?")[0]):
            self.assertFalse(review.allowed_redirect(source,bad))
        self.assertFalse(review.allowed_redirect("https://static.crates.io/crates/a/a-1.0.0.crate",cdn))

    def test_tar_regular_observation_no_extraction(self):
        entries=[("root", "dir", b""),("root/a", "file", b"hello"),("root/dir/b", "file", b"world")]
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"fixture.tar.gz"
            for fmt in (tarfile.USTAR_FORMAT,tarfile.GNU_FORMAT):
                p.write_bytes(archive(entries,fmt=fmt));r=review.tar_inventory(p,"root",65536)
                self.assertEqual(r["entry_count"],3);self.assertEqual(r["payload_bytes"],10)
                self.assertEqual(r,review.tar_inventory(p,"root",65536));self.assertEqual(list(Path(d).iterdir()),[p])

    def test_tar_rejects_duplicate_alias_escape_link_and_extra(self):
        base=[("root/a","file",b"x")]
        cases=[archive(base+base),archive(base+[("root/A","file",b"y")]),archive([("root/A/a","file",b"x"),("root/a/b","file",b"y")]),
               archive(base+[("root/a/b","file",b"y")]),archive([("root/a/b","file",b"y"),("root/a","file",b"x")]),archive([("root/../escape","file",b"x")]),
               archive([("other/a","file",b"x")]),archive([("root/x","link",b"")]),archive(base,tail=b"nonzero"),
               archive([("root/"+"x"*200,"file",b"x")],fmt=tarfile.PAX_FORMAT),archive([("root/"+"x"*200+"/../bad","file",b"x")],fmt=tarfile.GNU_FORMAT)]
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"fixture.tar.gz"
            for raw in cases:
                p.write_bytes(raw)
                with self.assertRaises(ValueError):review.tar_inventory(p,"root",65536)
            p.write_bytes(archive(base))
            with self.assertRaises(ValueError):review.tar_inventory(p,"root",512)
            p.write_bytes(archive([("root/"+"x"*200,"file",b"ok")],fmt=tarfile.GNU_FORMAT))
            self.assertEqual(review.tar_inventory(p,"root",65536)["payload_bytes"],2)
            # A single exact Git archive PAX global comment is not a path override.
            buf=io.BytesIO()
            with tarfile.open(fileobj=buf,mode="w",format=tarfile.PAX_FORMAT,pax_headers={"comment":"a"*40}) as t:
                info=tarfile.TarInfo("root/a");info.size=1;t.addfile(info,io.BytesIO(b"x"))
            p.write_bytes(gzip.compress(buf.getvalue()))
            self.assertEqual(review.tar_inventory(p,"root",65536,expected_git_comment="a"*40)["git_archive_comment"],"a"*40)
            with self.assertRaises(ValueError):review.tar_inventory(p,"root",65536,expected_git_comment="b"*40)
            with self.assertRaises(ValueError):review.tar_inventory(p,"root",65536)

    def test_archive_path_no_quadratic_descendant_scan(self):
        inv=review.PathInventory("root")
        for i in range(1000):inv.add(f"root/dir/{i}","file")
        with self.assertRaises(ValueError):inv.add("root/dir","file")
        inv.add("root/dir","directory")
        with self.assertRaises(ValueError):inv.add("root/DIR","directory")

    def test_download_bounded_mock_no_network(self):
        class Response(io.BytesIO):
            status=200
            def __init__(self,raw,url):super().__init__(raw);self.url=url;self.headers={}
            def geturl(self):return self.url
        class Opener:
            def __init__(self,raw):self.raw=raw
            def open(self,request,timeout):return Response(self.raw,request.full_url)
        url="https://static.crates.io/crates/example/example-1.0.0.crate";data=b"tiny"
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"fixture"
            with patch.object(review.urllib.request,"build_opener",return_value=Opener(data)):
                self.assertEqual(review.download(url,p,4,hashlib.sha256(data).hexdigest(),lambda:None),4)
            self.assertEqual(p.read_bytes(),data)
            with patch.object(review.urllib.request,"build_opener",return_value=Opener(data+b"!")):
                with self.assertRaises(ValueError):review.download(url,Path(d)/"overflow",4,hashlib.sha256(data).hexdigest(),lambda:None)
            self.assertLessEqual((Path(d)/"overflow").stat().st_size,4)
            with patch.object(review.urllib.request,"build_opener",return_value=Opener(data)):
                with self.assertRaises(ValueError):review.download(url,Path(d)/"bad",4,"0"*64,lambda:None)


    def test_same_run_receipt_requires_all_five_partitions(self):
        import json
        ident={"revision":"a"*40,"run_id":123,"run_attempt":1,"candidate_version":"0.2.1","repository":review.REPO,"ref":review.REF}
        class Runner:
            def __init__(self,scratch,output):self.scratch=scratch;self.output=output
            def run(self,args,cwd):return (ident["revision"]+"\n").encode() if "rev-parse" in args else b""
        def git(name,runner,cwd,revision):return {"partition":name},b"lock" if name=="direct-libs" else None
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);cwd=base/"checkout";cwd.mkdir();temp=base/"scratch";temp.mkdir()
            with patch.object(review.stage,"Runner",Runner), patch.object(review,"git_partition",side_effect=git), patch.object(review,"wraps_partition",return_value={"partition":profile.ARCHIVE_PARTITION}), patch.object(review,"vendor_partition",return_value={"partition":profile.VENDOR_PARTITION}) as vendor, patch.object(profile,"canonical_plan",return_value=b"plan"):
                review.run_review(cwd,temp,ident)
            self.assertEqual(vendor.call_args.args[-1],b"lock")
            out=temp/"rillframe-direct-media-material-review";files=list(out.iterdir());self.assertEqual([x.name for x in files],[review.RECEIPT]);self.assertEqual(list(temp.iterdir()),[out])
            receipt=json.loads(files[0].read_bytes());self.assertEqual(receipt["schema"],"direct-media-material-review-v2");self.assertEqual(tuple(x["partition"] for x in receipt["partitions"]),profile.PARTITIONS);self.assertTrue(receipt["same_run_direct_material_observed"])
            for field in ("raw_material_uploaded","all_required_inputs_verified","vendor_extracted_or_cargo_validated","build_executed","source_correspondence_verified","notice_policy_approved","relink_verified","release_authorized"):
                self.assertIs(receipt[field],False)
            failure=base/"failure";failure.mkdir()
            with patch.object(review.stage,"Runner",Runner), patch.object(review,"git_partition",side_effect=git), patch.object(review,"wraps_partition",side_effect=ValueError("refused")):
                with self.assertRaises(ValueError):review.run_review(cwd,failure,ident)
            self.assertEqual(list((failure/"rillframe-direct-media-material-review").iterdir()),[])


    def test_vendor_refusal_fixed_category_and_no_raw_error(self):
        import json, urllib.error
        package={"name":"public-crate","version":"1.2.3","sha256":"a"*64,"url":"https://secret.invalid/private"}
        secret="C:/private/path TOKEN=never-log"
        reasons=((ValueError("direct material HTTP status"),"http_status_refused"),
                 (ValueError("direct material redirect refused"),"redirect_refused"),
                 (ValueError("direct material content length cap"),"compressed_cap"),
                 (ValueError("tar expanded cap"),"expanded_cap"),
                 (ValueError("unsupported tar entry"),"archive_entry_type"),
                 (ValueError("tar member mode"),"archive_mode"),
                 (ValueError("archive root differs"),"archive_root"),
                 (ValueError("GNU long name header differs"),"archive_longname"),
                 (ValueError("subrandr lock schema differs"),"lock_schema"),
                 (ValueError("material file identity"),"physical_identity_mismatch"),
                 (urllib.error.URLError(secret),"network_refused"),
                 (OSError(secret),"physical_io_refused"),
                 (ValueError(secret),"validation_refused"))
        for exc,expected in reasons:
            record=review.vendor_failure_record("archive_inventory",2,package,1,10,20,3,exc)
            self.assertEqual(record["reason"],expected)
            self.assertEqual(record["package"],{"ordinal":2,"name":"public-crate","version":"1.2.3","sha256":"a"*64})
            raw=json.dumps(record);self.assertNotIn(secret,raw);self.assertNotIn("secret.invalid",raw)
        invalid=review.vendor_failure_record("private-phase",2,dict(package,name=secret),-1,"secret",3,4,ValueError(secret))
        self.assertIsNone(invalid["package"]);self.assertIsNone(invalid["completed_crates"]);self.assertIsNone(invalid["compressed_bytes"]);self.assertEqual(invalid["phase"],"unknown")

    def test_vendor_actual_second_archive_refusal_records_exact_progress(self):
        import time
        first=archive([("first-1.0.0/file","file",b"x")]);second=archive([("second-1.0.0/link","link",b"")]);blobs=(first,second)
        names=("first","second")
        crates=[{"name":n,"version":"1.0.0","sha256":hashlib.sha256(b).hexdigest(),"url":"https://static.crates.io/crates/"+n} for n,b in zip(names,blobs)]
        crates.extend({"name":f"z{i:03d}","version":"1.0.0","sha256":"0"*64,"url":"never"} for i in range(253))
        class Runner:
            deadline=time.monotonic()+20
            def check(self):pass
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/"sources").mkdir();(root/"recipes").mkdir()
            def receive(url,dest,cap,digest,check):
                raw=blobs[0] if url.endswith("first") else blobs[1];dest.write_bytes(raw);return len(raw)
            with patch.object(profile,"material_plan",return_value={"partitions":[{"name":profile.VENDOR_PARTITION,"crates":crates}]}),patch.object(review,"setup_stage",return_value=root),patch.object(review,"download",side_effect=receive):
                with self.assertRaises(review.VendorRefused) as raised:
                    review.vendor_partition(Runner(),root,"a"*40,b"lock")
            record=raised.exception.record;self.assertEqual(record["phase"],"archive_inventory");self.assertEqual(record["reason"],"archive_entry_type")
            self.assertEqual(record["package"]["ordinal"],2);self.assertEqual(record["package"]["name"],"second");self.assertEqual(record["package"]["sha256"],crates[1]["sha256"])
            self.assertEqual(record["completed_crates"],1);self.assertEqual(record["compressed_bytes"],len(first)+len(second));self.assertEqual(record["entry_count"],1)
            self.assertEqual(str(raised.exception),"direct material vendor refused")

    def test_fixed_vendor_chunks_exact_coverage_and_reject_plan_drift(self):
        crates=[{"name":f"crate{i:03d}","version":"1.0.0"} for i in range(1,256)]
        groups=review.vendor_chunk_plan(crates)
        self.assertEqual(tuple((a,b) for a,b,_ in groups),((1,128),(129,192),(193,224),(225,255)))
        self.assertEqual([p for _,_,g in groups for p in g],crates)
        for bad in (crates[:-1],crates+[crates[-1]],crates[:128]+[crates[127]]+crates[129:],list(reversed(crates))):
            with self.assertRaises(ValueError):review.vendor_chunk_plan(bad)
        with patch.object(review,"VENDOR_CHUNKS",((1,128),(128,255))):
            with self.assertRaises(ValueError):review.vendor_chunk_plan(crates)

    def test_all_chunks_keep_caps_and_global_exact_inventory(self):
        # Synthetic byte-sized fixture; no real archive, network or large
        # payload. Simulate each archive consuming bounded expanded work.
        import time
        raw=b"x";digest=hashlib.sha256(raw).hexdigest()
        crates=[{"name":f"crate{i:03d}","version":"1.0.0","sha256":digest,"url":str(i)} for i in range(1,256)]
        plan={"partitions":[{"name":profile.VENDOR_PARTITION,"crates":crates}]}
        class Runner:
            deadline=time.monotonic()+20
            def check(self):pass
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            def setup(*_):
                (root/"sources").mkdir(exist_ok=True);(root/"recipes").mkdir(exist_ok=True)
                return root
            def receive(url,dest,cap,digest,check):
                self.assertGreaterEqual(cap,1);dest.write_bytes(raw);return 1
            seen=[]
            def inspect(dest,name,cap,check):
                seen.append(cap)
                self.assertGreaterEqual(cap,1)
                return {"expanded_bytes":1,"entry_count":1}
            with patch.object(profile,"material_plan",return_value=plan),patch.object(profile,"VENDOR_UNPACKED_CAP",128),patch.object(review,"setup_stage",side_effect=setup),patch.object(review,"download",side_effect=receive),patch.object(review,"tar_inventory",side_effect=inspect),patch.object(review,"rehash_stage",return_value={}):
                result=review.vendor_partition(Runner(),root,"a"*40,b"lock")
            self.assertEqual([seen[i-1] for i in (1,128,129,192,193,224,225,255)],[128,1,128,65,128,97,128,98])
            self.assertEqual(result["expanded_bytes"],255);self.assertEqual(result["compressed_bytes"],255)
            self.assertEqual(result["aggregate_expanded_cap"],512)
            self.assertEqual([g["expanded_bytes"] for g in result["chunks"]],[128,64,32,31])
            self.assertEqual([g["crate_count"] for g in result["chunks"]],[128,64,32,31])
            self.assertEqual(sum(g["entry_count"] for g in result["chunks"]),255)
            expected=[{"name":p["name"],"version":p["version"],"sha256":digest,"bytes":1,"expanded_bytes":1,"entry_count":1} for p in crates]
            self.assertEqual(result["crate_inventory_sha256"],review.sha(review.canonical(expected)))
            for group in result["chunks"]:
                self.assertEqual(group["crate_inventory_sha256"],review.sha(review.canonical(expected[group["first_ordinal"]-1:group["last_ordinal"]])))
            self.assertTrue(result["archive_bytes_verified"]);self.assertFalse(result["vendor_extracted_or_cargo_validated"])

    def test_chunk_refusal_never_carries_excess_into_next_chunk(self):
        import time
        raw=b"x";digest=hashlib.sha256(raw).hexdigest()
        crates=[{"name":f"crate{i:03d}","version":"1.0.0","sha256":digest,"url":str(i)} for i in range(1,256)]
        plan={"partitions":[{"name":profile.VENDOR_PARTITION,"crates":crates}]}
        class Runner:
            deadline=time.monotonic()+20
            def check(self):pass
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/"sources").mkdir();(root/"recipes").mkdir()
            def receive(url,dest,cap,digest,check):dest.write_bytes(raw);return 1
            def inspect(dest,name,cap,check):
                if name.startswith("crate129"):return {"expanded_bytes":128,"entry_count":1}
                return {"expanded_bytes":1,"entry_count":1}
            with patch.object(profile,"material_plan",return_value=plan),patch.object(profile,"VENDOR_UNPACKED_CAP",128),patch.object(review,"setup_stage",return_value=root),patch.object(review,"download",side_effect=receive) as downloader,patch.object(review,"tar_inventory",side_effect=inspect),patch.object(review,"rehash_stage") as rehash:
                with self.assertRaises(review.VendorRefused) as err:review.vendor_partition(Runner(),root,"a"*40,b"lock")
            self.assertEqual(downloader.call_count,130);self.assertEqual(err.exception.record["package"]["ordinal"],130)
            self.assertEqual(err.exception.record["completed_crates"],129)
            self.assertEqual(err.exception.record["reason"],"expanded_cap")
            rehash.assert_not_called()


if __name__=="__main__":unittest.main()
