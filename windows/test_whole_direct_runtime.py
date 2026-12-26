"""Offline boundary fixtures; no Docker, network, compiler or native target."""
import copy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import direct_media_retained_handoff as handoff
import direct_media_material_review as review
import fresh_whole_prefix as whole
import whole_direct_runtime as d

IMAGE="sha256:"+"2"*64
CID="3"*64
ENV={"GITHUB_ACTIONS":"true","RUNNER_OS":"Linux","RUNNER_ENVIRONMENT":"github-hosted",
     "GITHUB_REPOSITORY":whole.REPO,"GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch",
     "GITHUB_RUN_ID":"123","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40,"RILLFRAME_CANDIDATE_VERSION":"0.6.0",
     "GITHUB_WORKFLOW_REF":whole.WORKFLOW,"RILLFRAME_FRESH_WHOLE_PREFIX":"true"}


class WholeDirect(unittest.TestCase):
    def test_whole_identity_distinct_from_old_proof(self):
        ident=handoff.expected_identity(ENV,whole=True)
        self.assertEqual(ident["ref"],"refs/heads/main")
        self.assertEqual(ident["run_id"],123)
        with self.assertRaises(ValueError):handoff.expected_identity(ENV)
        for change in ({"GITHUB_REF":review.REF},{"GITHUB_RUN_ATTEMPT":"2"},{"RUNNER_ENVIRONMENT":"self-hosted"},
                       {"GITHUB_WORKFLOW_REF":review.REPO+"/"+review.WORKFLOW+"@"+review.REF},{"RILLFRAME_FRESH_WHOLE_PREFIX":"false"}):
            with self.assertRaises(ValueError):handoff.expected_identity(dict(ENV,**change),whole=True)

    def test_exact_container_image_env_and_mounts(self):
        env=d.direct_env(ENV,IMAGE);self.assertEqual(env["CARGO_NET_OFFLINE"],"true")
        self.assertNotIn("GITHUB_TOKEN",d.direct_env(dict(ENV,GITHUB_TOKEN="redact"),IMAGE))
        image_env={"PATH":"/opt/bin:/usr/bin","CC":"cross-gcc"}
        with TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();paths={t:root/str(i) for i,t in enumerate(d.TARGETS)}
            for p in paths.values():p.mkdir()
            cfg={"Entrypoint":["/usr/bin/python3"],"Cmd":["-B",d.ENTRY,"guest","d"*64],"WorkingDir":"/","User":"0:0","Env":[f"{k}={v}" for k,v in {**image_env,**env}.items()]}
            h={"NetworkMode":"none","Privileged":False,"ReadonlyRootfs":False,"CapDrop":["ALL"],"CapAdd":None,
               "SecurityOpt":["no-new-privileges"],"LogConfig":{"Type":"none"},"Devices":[],"DeviceRequests":None,
               "PidMode":"","IpcMode":"private","PortBindings":{},"PublishAllPorts":False,"PidsLimit":1024}
            info={"Id":CID,"Image":IMAGE,"State":{"Status":"created","Running":False},"Config":cfg,"HostConfig":h,
                  "Mounts":[{"Destination":t,"Source":str(p),"Type":"bind","RW":False,"Propagation":"rprivate"} for t,p in paths.items()]}
            d.inspect_boundary(info,CID,IMAGE,paths,env,"d"*64,image_env)
            mutations=[lambda r:r["HostConfig"].update(NetworkMode="bridge"),lambda r:r["Mounts"][0].update(RW=True),
                       lambda r:r["Mounts"].append({"Destination":"/opt/ffbuild","Source":"elsewhere","Type":"bind","RW":False,"Propagation":"rprivate"}),
                       lambda r:r["Config"]["Env"].append("GH_TOKEN=bad"),lambda r:r["Config"]["Env"].append("PATH=bad"),
                       lambda r:r.update(Image="sha256:"+"4"*64),lambda r:r["Config"].update(Cmd=["bash"])]
            for mutate in mutations:
                bad=copy.deepcopy(info);mutate(bad)
                with self.assertRaises(ValueError):d.inspect_boundary(bad,CID,IMAGE,paths,env,"d"*64,image_env)

    def test_copyout_exact_members_and_caps(self):
        ident=handoff.expected_identity(ENV,whole=True)
        rows={n:{"bytes":1,"sha256":"f"*64} for n in d.FILES}
        doc={"identity":ident,"image":IMAGE,"members":rows}
        self.assertEqual(d.validate_copyout(doc,ident,IMAGE),rows)
        for mutate in (lambda x:x["members"].pop("prefix-before.json"),lambda x:x["members"].update({"extra":{"bytes":1,"sha256":"f"*64}}),
                       lambda x:x["members"]["out/runtime/libmpv-2.dll"].update(bytes=3*whole.GIB),lambda x:x.update(image="bad")):
            bad=copy.deepcopy(doc);mutate(bad)
            with self.assertRaises(ValueError):d.validate_copyout(bad,ident,IMAGE)

    def test_copyout_source_ancestry_checked_before_hashing(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            for name in d.FILES:
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b"x")
            with patch.object(d.stage,"no_symlink_chain",side_effect=ValueError("ancestor alias")),patch.object(whole,"file_identity") as identity:
                with self.assertRaises(ValueError):d.copyout_identity(root,dict(ENV,RILLFRAME_FRESH_PREFIX_IMAGE_ID=IMAGE))
                identity.assert_not_called()
            with patch.object(d.stage,"no_symlink_chain",wraps=d.stage.no_symlink_chain) as chain:
                result=d.copyout_identity(root,dict(ENV,RILLFRAME_FRESH_PREFIX_IMAGE_ID=IMAGE))
                self.assertEqual(set(result["members"]),set(d.FILES))
                self.assertEqual(chain.call_count,1+len(d.FILES))

    def test_public_default_unchanged_and_fixed_opt_in(self):
        root=Path(__file__).resolve().parent.parent
        script=(root/"windows/fresh_whole_prefix.py").read_text();workflow=(root/".github/workflows/windows-whole-fresh-prefix.yml").read_text()
        self.assertIn('if args==["run"]:run()',script)
        self.assertIn("direct_offline_runtime=False",script)
        self.assertNotIn("direct_offline_runtime",workflow)
        self.assertIn("python3 -B windows/test_whole_direct_runtime.py",workflow)
        self.assertIn("if: inputs.enable_direct_offline_local_review == false",workflow)
        self.assertIn("if: inputs.enable_direct_offline_local_review == true",workflow)
        self.assertIn("windows/fresh_whole_prefix.py run-direct-offline-review",workflow)
        # Explicit protected Python call may now reach the hosted gate with
        # both options; the default CLI still supplies neither. Invalid types
        # refuse before any work, and this fixture executes no producer.
        with patch.object(whole,"hosted",side_effect=ValueError("hosted gate")) as hosted:
            with self.assertRaisesRegex(ValueError,"hosted gate"):
                whole.run(direct_offline_runtime=True,local_handoff_review=lambda *_:None)
            hosted.assert_called_once()
        with patch.object(whole,"hosted") as hosted:
            with self.assertRaises(ValueError):whole.run(direct_offline_runtime="true")
            hosted.assert_not_called()


if __name__=="__main__":unittest.main()
