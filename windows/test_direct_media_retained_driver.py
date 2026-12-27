import copy
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import direct_media_retained_driver as d
import direct_media_profile as profile
import direct_media_material_review as review

class Driver(unittest.TestCase):
    def test_identity_exact_opt_in(self):
        env={"GITHUB_ACTIONS":"true","RUNNER_OS":"Linux","RUNNER_ENVIRONMENT":"github-hosted",
             "GITHUB_REPOSITORY":review.REPO,"GITHUB_REF":review.REF,"GITHUB_EVENT_NAME":"workflow_dispatch",
             "GITHUB_RUN_ATTEMPT":"1","GITHUB_WORKFLOW_REF":f"{review.REPO}/{review.WORKFLOW}@{review.REF}",
             "RILLFRAME_DIRECT_REVIEW":"true","RILLFRAME_DIRECT_MATERIALIZE":"true","RILLFRAME_DIRECT_CARGO_METADATA":"false",
             "GITHUB_SHA":"a"*40,"GITHUB_RUN_ID":"123","RILLFRAME_CANDIDATE_VERSION":"0.2.9"}
        self.assertFalse(d.identity(env)[1])
        self.assertTrue(d.identity({**env,"RILLFRAME_DIRECT_CARGO_METADATA":"true"})[1])
        for k,v in (("RILLFRAME_DIRECT_MATERIALIZE","false"),("RILLFRAME_DIRECT_CARGO_METADATA",""),("GITHUB_REF","refs/heads/main"),("GITHUB_RUN_ATTEMPT","2")):
            with self.assertRaises(ValueError):d.identity({**env,k:v})
    def test_exact_boundary_and_negative_mutations(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp);paths={p:base/str(i) for i,p in enumerate(d.TARGETS)}
            for p in paths.values():p.mkdir()
            cid="a"*64;dig="b"*64;user="1001:1001"
            row={"Id":cid,"Image":d.host.CONFIG,"State":{"Status":"created","Running":False},
                 "Config":{"User":user,"Entrypoint":["/usr/bin/python3"],"Cmd":["-B","/runner/windows/direct_media_retained_driver.py","guest",dig,"no-cargo"],"Env":[]},
                 "HostConfig":{"NetworkMode":"none","ReadonlyRootfs":True,"Privileged":False,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges"],"LogConfig":{"Type":"none"},"Memory":d.MEMORY,"MemorySwap":d.MEMORY,"NanoCpus":2_000_000_000,"PidsLimit":128,"ShmSize":d.SHM,"Tmpfs":d.TMPFS,"PublishAllPorts":False,"PidMode":"","IpcMode":"private"},
                 "Mounts":[{"Destination":t,"Source":str(p.resolve()),"Type":"bind","RW":False,"Propagation":"rprivate"} for t,p in paths.items()]}
            self.assertEqual(d.exact_boundary([row],cid,user,paths,dig,False)["writable_host_bind_count"],0)
            mutations=[lambda r:r["Mounts"][0].update(RW=True),lambda r:r["Mounts"].pop(),lambda r:r["Mounts"].append(dict(r["Mounts"][0])),
                       lambda r:r["Mounts"][0].update(Source="wrong"),lambda r:r["HostConfig"].update(NetworkMode="host"),
                       lambda r:r["HostConfig"].update(MemorySwap=-1),lambda r:r["HostConfig"].update(PidsLimit=0),
                       lambda r:r["HostConfig"].update(Tmpfs={}),lambda r:r["Config"]["Env"].append("GH_TOKEN=fake"),
                       lambda r:r["Config"]["Cmd"].append("build"),lambda r:r["State"].update(Status="running")]
            for mutate in mutations:
                bad=copy.deepcopy(row);mutate(bad)
                with self.assertRaises(ValueError):d.exact_boundary([bad],cid,user,paths,dig,False)
    def test_mounts_require_exact_readonly_and_no_nested(self):
        keys={p:{"dev":i+1,"ino":i+10,"mode":0o40755} for i,p in enumerate(d.TARGETS)}
        targets=(*d.TARGETS,*d.MOUNT_CAPS,"/","/dev/shm")
        rows=[]
        for i,t in enumerate(targets):
            ro=t in d.TARGETS or t=="/";device=f"0:{keys[t]['dev']}" if t in keys else f"1:{i}"
            rows.append(f"{i+1} 0 {device} / {t} {'ro' if ro else 'rw'} - {'ext4' if ro else 'tmpfs'} none rw")
        with patch.object(d.os,"major",return_value=0,create=True),patch.object(d.os,"minor",side_effect=lambda n:n,create=True):
            raw="\n".join(rows)
            self.assertEqual(set(d.guest_mounts(raw,keys)),set(targets))
            for bad in (raw.replace("/stage/direct/core ro","/stage/direct/core rw"),raw+"\n90 1 0:99 / /stage/direct/core/child ro - ext4 none ro",raw.replace("0:1 / /stage/direct/core","0:99 / /stage/direct/core"),"\n".join(rows[1:])):
                with self.assertRaises(ValueError):d.guest_mounts(bad,keys)
    def test_small_tree_rehash_and_no_extra(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"tree";files=d.put_tree(root,{"sub/a":b"a","b":b"b"})
            self.assertEqual(d.exact_small_tree(root,files),files)
            (root/"sub"/"a").write_bytes(b"x")
            with self.assertRaises(ValueError):d.exact_small_tree(root,files)
            (root/"sub"/"a").write_bytes(b"a");(root/"unexpected").mkdir()
            with self.assertRaises(ValueError):d.exact_small_tree(root,files)
    def test_no_cargo_default_does_not_invoke(self):
        self.assertEqual(d.cargo_metadata(None,False,b"lock"),{"status":"NOT_RUN","metadata_verified":False})
    def test_receipt_exact_scope_and_binding(self):
        from test_direct_media_retained_handoff import vendor_receipt
        v=vendor_receipt([{"name":str(i),"bytes":1,"expanded_bytes":512,"entry_count":1} for i in range(255)])
        parts=[{"partition":p} for p in profile.PARTITIONS[:-2]]+[{"partition":profile.ARCHIVE_PARTITION,"assets":[]},v]
        doc={"identity":{"revision":"a"*40},"producer":{"tree":"b"*40,"tracked_count":7},"partitions":parts,
             "plan_sha256":"c"*64,"adapter":{"adapter-receipt.json":{"sha256":"d"*64}},"cargo_metadata_requested":False}
        git=[{"role":p.role,"commit":p.commit,"tree":p.tree,"index_sha256":"e"*64,"authentic_index_reconstructed":True} for p in profile.GIT]
        m={"schema":"direct-media-guest-material-observation-v2","plan_sha256":doc["plan_sha256"],"producer_tree":"b"*40,
           "git":git,"wraps":{"assets_sha256":d.sha(d.canonical([])),"cppwinrt_extracted":True,"mujs_cache_verified":True},
           "vendor":{"crate_count":255,"vendor_checksum_manifests_sha256":"e"*64,"archive_inventory_sha256":v["crate_inventory_sha256"],
                     "vendor_inventory_policy":review.VENDOR_POLICY,"vendor_chunks":v["chunks"],"vendor_extracted":True,"cargo_validated":False},
           "adapter_receipt_sha256":"d"*64,"actual_guest_material_observed":True,**{k:False for k in ("actual_guest_binding_verified","prefix_ready_verified","cargo_vendor_validated","build_executed","source_complete","release_authorized")}}
        dig="f"*64
        r={"schema":"direct-retained-guest-receipt-v1","input_sha256":dig,"mounts_sha256":"a"*64,"physical_bind_roots_verified":True,
           "producer":{"tree":"b"*40,"head":"a"*40,"tracked_count":7,"index_sha256":"c"*64,"authentic_index_reconstructed":True},
           "materialization":m,"cargo_metadata":{"status":"NOT_RUN","metadata_verified":False},
           "scratch_monitor":{"schema":"direct-retained-scratch-monitor-v1","mount_caps":d.MOUNT_CAPS,"aggregate_allocated_cap":sum(d.MOUNT_CAPS.values()),"peak_observed_allocated_bytes":1,"live_samples":2,"drained_commands":1,"quiescent_command_checks":2,"final_logical_bytes":1,"continuous_logical_byte_bound_verified":False},**{k:False for k in d.NEGATIVE}}
        self.assertEqual(d.validate_guest(d.canonical(r),doc,dig),r)
        for mutate in (lambda x:x.update(release_authorized=True),lambda x:x["materialization"]["git"].pop(),lambda x:x["materialization"]["vendor"].update(archive_inventory_sha256="b"*64),lambda x:x["scratch_monitor"].update(peak_observed_allocated_bytes=2**63),lambda x:x["cargo_metadata"].update(metadata_verified=True),lambda x:x["producer"].update(tree="c"*40),lambda x:x["materialization"]["vendor"]["vendor_chunks"][0].update(first_ordinal=True)):
            bad=copy.deepcopy(r);mutate(bad)
            with self.assertRaises(ValueError):d.validate_guest(d.canonical(bad),doc,dig)

    def test_producer_manifest_all_three_roles_and_exact_tool_marker(self):
        from test_staged_source_manifest import directory,file
        ident={"revision":"a"*40};tree="b"*40;b=b"synthetic driver"
        marker=d.producer_tool_marker(ident["revision"],tree,d.material(b))
        rows=[directory(role) for role in d.manifest.ROLES]+[directory("sources/producer"),directory("sources/producer/windows"),
              file(d.PRODUCER_DRIVER,b),file("recipes/commit-body"),file("recipes/shallow"),file(d.PRODUCER_MARKER,marker)]
        proof={"tree":tree,"tracked_count":1,"tracked_bytes":len(b),"tool_marker":d.material(marker)}
        full=d.manifest.manifest_from_entries(ident["revision"],rows)
        self.assertEqual(d.producer_manifest_rows(full,proof,ident,marker),[file(d.PRODUCER_DRIVER,b)])
        # RED counterpart: a tools directory without any regular tool file
        # is rejected by the real manifest validator, not just by this seam.
        old=d.manifest.manifest_from_entries(ident["revision"],rows[:-1])
        with self.assertRaises(ValueError):d.manifest.validate_manifest(old)
        for bad in (rows[:-1]+[file(d.PRODUCER_MARKER,b"forged")],rows+[file("tools/extra")],rows+[directory("sources/producer/extra")]):
            with self.assertRaises(ValueError):d.producer_manifest_rows(d.manifest.manifest_from_entries(ident["revision"],bad),proof,ident,marker)
        with self.assertRaises(ValueError):d.producer_manifest_rows(full,proof,ident,b"forged")

    @unittest.skipUnless(os.name=="posix","actual Linux local index fixture")
    def test_tiny_producer_exact_staged_and_reconstructed(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp);st=base/"stage";st.mkdir()
            for role in d.manifest.ROLES:(st/role).mkdir()
            src=st/"sources/producer/windows";src.mkdir(parents=True);b=b"fixture\n";(st/d.PRODUCER_DRIVER).write_bytes(b);(st/d.PRODUCER_DRIVER).chmod(0o644)
            oid=hashlib.sha1(d.index.raw_object("blob",b)).hexdigest();tree=d.stage.tree_hash([("windows/direct_media_retained_driver.py","100644",oid)])
            body=f"tree {tree}\nparent {'1'*40}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nfixture\n".encode()
            head=hashlib.sha1(d.index.raw_object("commit",body)).hexdigest()
            (st/"recipes/commit-body").write_bytes(body);(st/"recipes/shallow").write_bytes((head+"\n").encode())
            marker=d.producer_tool_marker(head,tree,d.material(b));(st/d.PRODUCER_MARKER).write_bytes(marker)
            raw=d.manifest.capture(str(st),head);proof={"tree":tree,"manifest_sha256":d.sha(raw),"tracked_count":1,"tracked_bytes":len(b),"tool_marker":d.material(marker)}
            scratch=base/"scratch";out=base/"out";scratch.mkdir();out.mkdir();runner=d.stage.Runner(scratch,out)
            result=d.reconstruct_producer(st,proof,{"revision":head},base/"work",runner)
            self.assertEqual(result["head"],head);self.assertTrue(result["authentic_index_reconstructed"]);self.assertEqual((base/"work/windows/direct_media_retained_driver.py").read_bytes(),b)

    def test_workflow_default_off_and_no_target_upload(self):
        path=Path(__file__).resolve().parent.parent/"docs/experiments/workflows/windows-direct-media-material-review.yml"
        raw=path.read_text()
        self.assertIn("materialize_retained:",raw);self.assertIn("verify_cargo_metadata:",raw)
        self.assertIn("&& inputs.review_direct_material && !inputs.materialize_retained && !inputs.verify_cargo_metadata",raw)
        self.assertIn("&& inputs.materialize_retained && !inputs.review_direct_material",raw)
        self.assertIn("path: ${{ runner.temp }}/rillframe-direct-retained-proof/direct-retained-materialization-proof.json",raw)
        self.assertNotIn("contents: write",raw)

if __name__=="__main__":unittest.main()
