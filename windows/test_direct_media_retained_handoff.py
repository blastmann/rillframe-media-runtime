import copy
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import direct_media_retained_handoff as h
import direct_media_material_review as review
import direct_media_profile as profile


def tiny_archive(root, files):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as t:
        directory=tarfile.TarInfo(root);directory.type=tarfile.DIRTYPE;directory.mode=0o755;t.addfile(directory)
        for name,data in files.items():
            item=tarfile.TarInfo(root+"/"+name);item.mode=0o644;item.size=len(data);t.addfile(item,io.BytesIO(data))
    return gzip.compress(stream.getvalue(),mtime=0)


def vendor_receipt(rows):
    def sums(group):
        return {"compressed_bytes":sum(x["bytes"] for x in group),
                "expanded_bytes":sum(x["expanded_bytes"] for x in group),
                "entry_count":sum(x["entry_count"] for x in group),
                "crate_inventory_sha256":h.sha(h.canonical(group))}
    chunks=[{"first_ordinal":a,"last_ordinal":b,"crate_count":b-a+1,**sums(rows[a-1:b])}
            for a,b in review.VENDOR_CHUNKS]
    total=sums(rows)
    return {"partition":profile.VENDOR_PARTITION,"manifest_sha256":"a"*64,"entry_count":266,
            "crate_count":255,"compressed_bytes":total["compressed_bytes"],"expanded_bytes":total["expanded_bytes"],
            "entry_count_observed":total["entry_count"],"crate_inventory_sha256":total["crate_inventory_sha256"],
            "archive_bytes_verified":True,"vendor_extracted_or_cargo_validated":False,
            "inventory_policy":review.VENDOR_POLICY,"per_crate_expanded_cap":profile.VENDOR_UNPACKED_CAP,
            "per_chunk_expanded_cap":profile.VENDOR_UNPACKED_CAP,
            "aggregate_expanded_cap":len(review.VENDOR_CHUNKS)*profile.VENDOR_UNPACKED_CAP,
            "aggregate_compressed_cap":profile.VENDOR_COMPRESSED_CAP,"aggregate_entry_cap":review.MAX_VENDOR_ENTRIES,
            "chunks":chunks}


class RetainedHandoff(unittest.TestCase):
    def test_safe_manual_tar_extraction_exact_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);archive=root/"src.tar.gz";archive.write_bytes(tiny_archive("pkg",{"Cargo.toml":b"fixture","dir/file":b"abc"}))
            inventory=review.tar_inventory(archive,"pkg",65536)
            dest=root/"extracted";rows=h.extract_verified_tar(archive.read_bytes(),dest,"pkg",inventory)
            self.assertEqual(h.sha(h.canonical(rows)),inventory["inventory_sha256"])
            self.assertEqual((dest/"Cargo.toml").read_bytes(),b"fixture");self.assertEqual((dest/"dir/file").read_bytes(),b"abc")
            with self.assertRaises(ValueError):h.extract_verified_tar(archive.read_bytes(),dest,"pkg",inventory)
            bad=dict(inventory,inventory_sha256="0"*64)
            with self.assertRaises(ValueError):h.extract_verified_tar(archive.read_bytes(),root/"bad", "pkg",bad)

    def test_extraction_reserved_and_path_collision_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);archive=root/"src.tar.gz"
            archive.write_bytes(tiny_archive("pkg",{".cargo-checksum.json":b"forged"}))
            inventory=review.tar_inventory(archive,"pkg",65536)
            with self.assertRaises(ValueError):h.extract_verified_tar(archive.read_bytes(),root/"reserved","pkg",inventory)
            archive.write_bytes(tiny_archive("pkg",{"../escape":b"x"}))
            with self.assertRaises(ValueError):review.tar_inventory(archive,"pkg",65536)
            self.assertFalse((root/"escape").exists())

    def test_vendor_checksum_root_casefold_alias_and_directory_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);archive=root/"src.tar.gz"
            for i,(name,is_dir) in enumerate(((".CARGO-CHECKSUM.JSON",False),
                                             (".cargo-checksum.json",True),
                                             (".CARGO-CHECKSUM.JSON",True),
                                             (".CARGO-CHECKSUM.JSON/descendant",False))):
                stream=io.BytesIO()
                with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as t:
                    item=tarfile.TarInfo("pkg/"+name);item.mode=0o755 if is_dir else 0o644
                    if is_dir:item.type=tarfile.DIRTYPE;t.addfile(item)
                    else:item.size=1;t.addfile(item,io.BytesIO(b"x"))
                    good=tarfile.TarInfo("pkg/Cargo.toml");good.mode=0o644;good.size=1;t.addfile(good,io.BytesIO(b"x"))
                archive.write_bytes(gzip.compress(stream.getvalue(),mtime=0))
                inventory=review.tar_inventory(archive,"pkg",65536)
                dest=root/f"alias{i}"
                with self.assertRaisesRegex(ValueError,"reserved vendor manifest"):
                    h.extract_verified_tar(archive.read_bytes(),dest,"pkg",inventory)
                self.assertEqual(list(dest.iterdir()),[])

    def test_exact_synthetic_255_vendor_directory_checksums(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/"sources").mkdir();plan=[];rows=[];compressed=expanded=entries=0
            for i in range(255):
                name=f"tiny{i:03d}";version="1.0.0";dirname=name+"-"+version
                files={"Cargo.toml":f'[package]\nname="{name}"\nversion="{version}"\n'.encode(),"src/lib.rs":b"// synthetic\n"}
                raw=tiny_archive(dirname,files);path=root/"sources"/(dirname+".crate");path.write_bytes(raw);digest=h.sha(raw)
                p={"name":name,"version":version,"sha256":digest};plan.append(p)
                inv=review.tar_inventory(path,dirname,65536);rows.append({**p,"bytes":len(raw),**inv});compressed+=len(raw);expanded+=inv["expanded_bytes"];entries+=inv["entry_count"]
            receipt=vendor_receipt(rows)
            with patch.object(profile,"material_plan",return_value={"partitions":[{"name":profile.VENDOR_PARTITION,"crates":plan}]}):
                out=h.materialize_vendor(root,receipt,b"lock",root/"vendor")
            self.assertEqual(out["crate_count"],255);self.assertFalse(out["cargo_validated"]);self.assertEqual(out["vendor_chunks"],receipt["chunks"])
            checksum=json.loads((root/"vendor/tiny000-1.0.0/.cargo-checksum.json").read_bytes());self.assertEqual(checksum["package"],plan[0]["sha256"]);self.assertEqual(checksum["files"]["src/lib.rs"],h.sha(b"// synthetic\n"))
            self.assertEqual(len(list((root/"vendor").iterdir())),255)
            # Valid-looking unique digest tamper must fail actual second inventory
            # at the first completed chunk, never proceed to later chunk.
            bad=copy.deepcopy(receipt);bad["chunks"][0]["crate_inventory_sha256"]="f"*64
            with patch.object(profile,"material_plan",return_value={"partitions":[{"name":profile.VENDOR_PARTITION,"crates":plan}]}):
                with self.assertRaisesRegex(ValueError,"chunk inventory differs"):
                    h.materialize_vendor(root,bad,b"lock",root/"tampered")
            self.assertEqual(len(list((root/"tampered").iterdir())),128)

    def test_exact_retained_schema_refuses_v1_and_wrong_run(self):
        ident={"repository":review.REPO,"ref":review.REF,"revision":"a"*40,"run_id":123,"run_attempt":1,"candidate_version":"0.2.7"}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);roots=[];receipts=[];manifest_raw=h.canonical({"entries":[{"synthetic":True}],"counts":{"symlinks":0,"file_bytes":0}})
            for name in profile.PARTITIONS:
                p=root/name;p.mkdir();roots.append(p)
                receipt={"partition":name,"manifest_sha256":h.sha(manifest_raw),"entry_count":1}
                if name in tuple(x[0] for x in profile.GIT_PARTITIONS):receipt["repositories"]=[]
                elif name==profile.ARCHIVE_PARTITION:receipt["assets"]=[]
                else:
                    rows=[{"name":str(i),"bytes":1,"expanded_bytes":512,"entry_count":1} for i in range(255)]
                    receipt.update(vendor_receipt(rows),manifest_sha256=h.sha(manifest_raw),entry_count=1)
                receipts.append(receipt)
            lockdir=roots[1]/"sources/subrandr";lockdir.mkdir(parents=True);(lockdir/"Cargo.lock").write_bytes(b"lock")
            material=h.Retained(ident,tuple(roots),tuple(receipts),h.sha(b"plan"))
            with patch.object(h.manifest,"capture",return_value=manifest_raw),patch.object(profile,"canonical_plan",return_value=b"plan"):
                self.assertEqual(tuple(h.verify_retained(material,ident)[0]),profile.PARTITIONS)
                with self.assertRaises(ValueError):h.verify_retained(material,dict(ident,run_id=124))
                with self.assertRaises(ValueError):h.verify_retained(h.Retained(ident,tuple(roots),tuple(receipts),h.sha(b"plan"),"direct-media-retained-v1"),ident)
                changed=list(receipts);changed[-1]={k:v for k,v in changed[-1].items() if k not in {"chunks","inventory_policy","per_crate_expanded_cap","per_chunk_expanded_cap","aggregate_expanded_cap","aggregate_compressed_cap","aggregate_entry_cap"}}
                with self.assertRaises(ValueError):h.verify_retained(h.Retained(ident,tuple(roots),tuple(changed),h.sha(b"plan")),ident)
                with self.assertRaises(ValueError):h.verify_retained(h.Retained(ident,tuple(roots[:-1]+[roots[0]]),tuple(receipts),h.sha(b"plan")),ident)

    def test_v2_vendor_receipt_rejects_wrong_shape_bounds_and_duplicate_chunks(self):
        rows=[{"name":str(i),"bytes":1,"expanded_bytes":512,"entry_count":1} for i in range(255)]
        valid=vendor_receipt(rows)
        self.assertEqual(h.validate_vendor_receipt(valid),valid["chunks"])
        changes=[
            lambda x:x.update(inventory_policy="fixed-lock-ordinal-inventory-v1"),
            lambda x:x.update(crate_count=True),
            lambda x:x.update(aggregate_expanded_cap=2**63),
            lambda x:x.update(compressed_bytes=x["compressed_bytes"]+1),
            lambda x:x.update(entry_count_observed=200001),
            lambda x:x["chunks"].pop(),
            lambda x:x["chunks"][1].update(first_ordinal=128),
            lambda x:x["chunks"][1].update(crate_inventory_sha256=x["chunks"][0]["crate_inventory_sha256"]),
            lambda x:x["chunks"][2].update(expanded_bytes=profile.VENDOR_UNPACKED_CAP+1),
            lambda x:x["chunks"][2].update(crate_inventory_sha256="bad"),
            lambda x:x["chunks"][2].update(unknown=True),
            lambda x:x.update(archive_bytes_verified=1),
        ]
        for change in changes:
            with self.subTest(change=change):
                wrong=copy.deepcopy(valid);change(wrong)
                with self.assertRaises(ValueError):h.validate_vendor_receipt(wrong)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);wrong=copy.deepcopy(valid);wrong["chunks"].pop()
            with self.assertRaises(ValueError):h.materialize_vendor(root,wrong,b"lock",root/"never")
            self.assertFalse((root/"never").exists())

    def test_direct_index_and_future_binding_nonacceptance(self):
        oid=b"a"*40;raw=b"100644 "+oid+b" 0\tfolder/file\0"
        self.assertEqual(h.parse_index(raw),{"folder/file":("100644","a"*40)})
        for bad in (raw+raw,b"120000 "+oid+b" 0\tfile\0",b"100644 "+oid+b" 1\tfile\0",b"100644 "+oid+b" 0\t../file\0"):
            with self.assertRaises(ValueError):h.parse_index(bad)
        contract=h.required_future_guest_binding()
        self.assertEqual(contract["same_run_partition_receipt_schema_required"],review.RECEIPT_SCHEMA)
        self.assertEqual(contract["retained_handoff_schema_required"],"direct-media-retained-v2")
        self.assertEqual(contract["required_vendor_chunk_ranges"],[list(x) for x in review.VENDOR_CHUNKS])
        with patch.object(h.adapter,"material_handoff_contract",return_value={**contract,"same_run_partition_receipt_schema_required":"direct-media-material-review-v1"}):
            with self.assertRaises(ValueError):h.required_future_guest_binding()
        self.assertFalse(contract["actual_guest_binding_verified"]);self.assertFalse(contract["prefix_ready_verified"]);self.assertFalse(contract["actual_vendor_v1_ready"]);self.assertFalse(contract["actual_vendor_v2_guest_ready"]);self.assertFalse(contract["target_execution_authorized"])


    @unittest.skipUnless(__import__("os").name=="posix","actual local Git index and file mode proof requires POSIX")
    def test_real_tiny_local_git_reconstruction_no_network(self):
        from dataclasses import replace
        import json
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);staged=root/"stage";source=staged/"sources/mpv";source.mkdir(parents=True)
            raw=b"hello\n";path=source/"file";path.write_bytes(raw);path.chmod(0o644)
            oid=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest();tree=h.stage.tree_hash([("file","100644",oid)])
            body=f"tree {tree}\nparent {'1'*40}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nfixture\n".encode();commit=hashlib.sha1(h.index.raw_object("commit",body)).hexdigest();shallow=(commit+"\n").encode()
            pin=replace(profile.GIT[0],tree=tree,commit=commit,blobs=1,observed_bytes=len(raw),byte_cap=len(raw));meta_root=staged/"recipes/mpv-git-metadata";meta_root.mkdir(parents=True);(meta_root/"commit-body").write_bytes(body);(meta_root/"shallow").write_bytes(shallow)
            info=h.index.commit_object(body,commit,tree);meta={"schema":"direct-media-git-metadata-v1","role":"mpv","commit_object":info,"shallow_boundary":h.index.shallow_identity(shallow,commit,info["parents"],True),"metadata_from_same_fetch":True,"index_reconstructed":False};(meta_root/"metadata.json").write_bytes(h.canonical(meta))
            files=[{"path":"file","git_mode":"100644","git_blob":oid,"bytes":len(raw),"sha256":h.sha(raw)}]
            receipt={"blob_bytes":len(raw),"blob_inventory_sha256":h.sha(h.canonical(files)),"metadata_sha256":h.sha(h.canonical(meta))}
            value={"entries":[{"path":"sources/mpv/file","kind":"file","mode":0o644,"bytes":len(raw),"sha256":h.sha(raw)}]}
            scratch=root/"scratch";output=root/"output";scratch.mkdir();output.mkdir();runner=h.stage.Runner(scratch,output)
            result=h.reconstruct_git(pin,staged,receipt,value,root/"work",runner)
            self.assertEqual(result["commit"],commit);self.assertTrue(result["authentic_index_reconstructed"]);self.assertEqual((root/"work/file").read_bytes(),raw)


if __name__=="__main__":unittest.main()
