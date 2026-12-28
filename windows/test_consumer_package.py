import hashlib
import io
import lzma
from pathlib import Path, PurePosixPath
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import consumer_package as c
import whole_candidate_handoff as h
import fresh_whole_prefix as whole
import staged_source_manifest as manifest
import source_archive_member_manifest as archive
import public_source_policy as policy


class PackageFixtures(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name).resolve()

    def put(self,name,raw):
        dest=self.root/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw);return dest

    def tar(self,name, *, bad_link=False):
        path=self.root/name
        with tarfile.open(path,"w:xz",format=tarfile.GNU_FORMAT) as z:
            for n,b in (("src/main.c",b"int main(void){}"),("src/.git/config",b"private"),(".git/HEAD",b"ref"),("src/.gitmodules",b"pinned submodule"),("src/.env",b"private untracked"),("src/nested.data",b"PK\x03\x04nested archive")):
                info=tarfile.TarInfo(n);info.mode=0o644;info.size=len(b);z.addfile(info,io.BytesIO(b))
            info=tarfile.TarInfo("src/link");info.type=tarfile.SYMTYPE;info.linkname="../.git/HEAD" if bad_link else "main.c";info.mode=0o777;z.addfile(info)
        return path

    def witness(self,path):
        rows=archive.checked_manifest(path,h.file_identity(path)["sha256"])["members"]
        return {"schema":policy.SCHEMA,"status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION","source_rights_reviewed":False,
                "complete_corresponding_source_verified":False,"tracked_selection_complete":False,"stage":"fixture","download_command_sha256":"a"*64,
                "selected":[r for r in rows if r["path"] in ("src/main.c","src/.gitmodules","src/link")]}

    def test_source_filter_preserves_nonadmin_and_rejects_escape(self):
        source=self.tar("source.tar.xz");dest=self.root/"clean.tar.xz"
        result=c.source_without_git(source,h.file_identity(source),dest,self.witness(source))
        self.assertEqual(result["excluded_git_admin_members"],2);self.assertEqual(result["members"],3)
        self.assertEqual(result["excluded_other_members"],2)
        self.assertEqual(result["unknown_payload_member_count"],2)
        with tarfile.open(dest,"r:xz") as z:
            self.assertEqual(set(z.getnames()),{"src/main.c","src/.gitmodules","src/link"})
            self.assertEqual(z.extractfile("src/main.c").read(),b"int main(void){}")
            self.assertEqual(z.getmember("src/link").linkname,"main.c")
        bad=self.tar("bad.tar.xz",bad_link=True)
        with self.assertRaisesRegex(ValueError,"Git-admin source link"):
            c.source_without_git(bad,h.file_identity(bad),self.root/"bad-clean.tar.xz",self.witness(bad))

    def test_reviewed_vendor_count_propagates_through_actual_source_filter_and_capture(self):
        stage="99-librsvg"
        origin,commit,tree,download,_,packages=c.notice_policy.VENDOR_NOTICE_PROFILES[stage]
        license_raw=b"synthetic ordinary license\n";lock_raw=b"synthetic locked registry fixture\n"
        docs={f"vendor/crate-{i//2:04d}/LICENSE-{'MIT' if i%2 else 'APACHE'}":license_raw for i in range(518)}
        source=self.root/"vendor.tar.xz"
        with tarfile.open(source,"w:xz",format=tarfile.PAX_FORMAT) as z:
            for name,raw in {**docs,"Cargo.lock":lock_raw}.items():
                info=tarfile.TarInfo(name);info.mode=0o644;info.size=len(raw);z.addfile(info,io.BytesIO(raw))
        identity=h.file_identity(source);members=archive.checked_manifest(source,identity["sha256"])["members"]
        witness={"schema":policy.SCHEMA,"status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION","source_rights_reviewed":False,
                 "complete_corresponding_source_verified":False,"tracked_selection_complete":True,
                 "stage":stage,"download_command_sha256":download,"public_origin":origin,
                 "git_repository":{"relative_repository":".","commit":commit,"tree":tree},
                 "locked_vendor_members_verified":True,"selected":members,"excluded":[]}
        # Synthetic lock content is explicit in this fixture only; the real
        # profile's lock digest is tested against checked-in source pins.
        with patch.dict(c.notice_policy.VENDOR_NOTICE_PROFILES,{stage:(origin,commit,tree,download,whole.sha(lock_raw),packages)}):
            captured={};dest=self.root/"filtered.tar.xz"
            result=c.source_without_git(source,identity,dest,witness,captured)
        self.assertEqual(result["unknown_payload_member_count"],0)
        self.assertEqual(result["members"],519)
        self.assertEqual({k:v[0] for k,v in captured["files"].items()},docs)
        self.assertTrue(all(v[1]["relative_path"]==k for k,v in captured["files"].items()))
        with tarfile.open(dest,"r:xz") as z:
            self.assertEqual(set(z.getnames()),set(docs)|{"Cargo.lock"})
            self.assertEqual(z.extractfile("Cargo.lock").read(),lock_raw)

    def test_pinned_embedded_notice_prefix_keeps_complete_witnessed_header(self):
        stage="50-kvazaar";origin="https://public.example/fixture.git";commit="c"*40;download="d"*64
        root="greatest";name=root+"/greatest.h"
        prefix=b"/* Copyright synthetic fixture; permission text. */"
        raw=prefix+b"x"*(c.notice_policy.MAX_NOTICE+1-len(prefix))
        expected=(len(raw),whole.sha(raw),len(prefix),whole.sha(prefix))
        source=self.root/"embedded.tar.xz"
        def make_tar(path,data):
            with tarfile.open(path,"w:xz",format=tarfile.PAX_FORMAT) as z:
                info=tarfile.TarInfo(name);info.mode=0o644;info.size=len(data);z.addfile(info,io.BytesIO(data))
        make_tar(source,raw);identity=h.file_identity(source)
        witness={"schema":policy.SCHEMA,"status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION","source_rights_reviewed":False,
                 "complete_corresponding_source_verified":False,"tracked_selection_complete":True,"stage":stage,
                 "download_command_sha256":download,"explicit_source_roots":{root:{"public_origin":origin,"actual_commit":commit}},
                 "selected":archive.checked_manifest(source,identity["sha256"])["members"],"excluded":[]}
        profile=(download,{root:(origin,commit,{"greatest.h":expected})})
        with patch.dict(c.notice_policy.EMBEDDED_NOTICE_PROFILES,{stage:profile}):
            selected,roots=c.notice_policy.selected_notices(witness);record=selected[name]
            self.assertEqual(c.notice_policy.notice_size(record),len(prefix))
            captured={};dest=self.root/"filtered-embedded.tar.xz"
            self.assertEqual(c.source_without_git(source,identity,dest,witness,captured)["unknown_payload_member_count"],0)
            self.assertEqual(captured["files"][name],(prefix,record))
            with tarfile.open(dest,"r:xz") as z:self.assertEqual(z.extractfile(name).read(),raw)
            self.assertGreater(len(raw),c.notice_policy.MAX_NOTICE)
            notice={"source_path":name,"source":record["source"],"source_root":record["root"],"relative_path":record["relative_path"],
                    "bytes":len(prefix),"sha256":whole.sha(prefix),"embedded":record["embedded"]}
            c.notice_policy.verify_embedded_notice_index(stage,{"source_roots":roots,"notices":[notice]})
            for bad in ([],[{**notice,"sha256":"0"*64}],[{**notice,"embedded":{**notice["embedded"],"offset":1}}],[notice,notice]):
                with self.assertRaises(ValueError):c.notice_policy.verify_embedded_notice_index(stage,{"source_roots":roots,"notices":bad})
            # Even unchanged prefix with changed trailing source bytes fails
            # the full-member pin, not just the prefix hash.
            altered=self.root/"changed.tar.xz";make_tar(altered,raw[:-1]+b"y")
            with self.assertRaisesRegex(ValueError,"pinned embedded notice capture differs"):
                c.source_without_git(altered,h.file_identity(altered),self.root/"changed-filtered.tar.xz",witness,{})
            with self.assertRaisesRegex(ValueError,"pinned embedded notice capture request"):
                archive.checked_manifest(source,identity["sha256"],filtered_tar=io.BytesIO(),allowed_paths={name},capture_paths={name},captured={},
                    capture_prefixes={name:{**record["embedded"],"offset":1}})

    def test_chained_source_symlink_cannot_escape(self):
        rows={"dir":{"path":"dir","type":"directory","link_target":None},
              "dir/ln":{"path":"dir/ln","type":"symlink","link_target":".."},
              "dir/link":{"path":"dir/link","type":"symlink","link_target":"ln/../outside"}}
        c.safe_source_link(rows["dir/ln"],rows)
        with self.assertRaisesRegex(ValueError,"escaping"):
            c.safe_source_link(rows["dir/link"],rows)

    def test_runtime_zip_consumer_contract_excludes_raw_link_receipt(self):
        root=self.root/"runtime";root.mkdir();run={"recipe_revision":"a"*40,"run_id":42,"run_attempt":1,"candidate_version":"0.6.0","fresh_local_image_id":"sha256:"+"b"*64}
        rows={}
        config=b"#define CONFIG_GPL 0\n#define CONFIG_NONFREE 0\n#define CONFIG_VERSION3 1\n#define CONFIG_LCMS2 1\n#define CONFIG_VULKAN 1\n"
        for name in sorted(c.RUNTIME_ALLOWED|{"build/link-material-preservation.json","licenses/mpv/COPYING"}):
            raw=(config if name=="build/config.h" else (run["recipe_revision"]+"\n").encode() if name=="build/recipe.txt" else name.encode())
            rows["out/"+name]=h.file_identity(self.put("runtime/out/"+name,raw))
        runtime={"members":rows,"runtime_binary_sha256":rows["out/runtime/libmpv-2.dll"]["sha256"]}
        self.put("runtime/"+h.RUNTIME_RECEIPT,whole.canonical(runtime))
        dest=self.root/"runtime.zip";receipt=c.stage_runtime_zip(root,runtime,run,"c"*64,dest)
        with zipfile.ZipFile(dest) as z:
            self.assertTrue(c.RUNTIME_ALLOWED<=set(z.namelist()))
            self.assertNotIn("build/link-material-preservation.json",z.namelist())
            self.assertEqual(whole.sha(z.read("SHA256SUMS")),receipt["checksums_sha256"])
            for line in z.read("SHA256SUMS").decode().splitlines():
                digest,name=line.split("  ./");self.assertEqual(whole.sha(z.read(name)),digest)
            self.assertEqual(z.read("runtime/libmpv-2.dll"),b"runtime/libmpv-2.dll")
        toolchain={"licenses/toolchain/"+name:(path,h.file_identity(path)) for name in (*c.tc.PINS,"same-image.json")
                   for path in [self.put("toolchain/"+name,name.encode())]}
        extra_dest=self.root/"runtime-with-toolchain.zip"
        c.stage_runtime_zip(root,runtime,run,"c"*64,extra_dest,toolchain)
        with zipfile.ZipFile(extra_dest) as z:
            self.assertTrue(set(toolchain)<=set(z.namelist()))
            for line in z.read("SHA256SUMS").decode().splitlines():
                digest,name=line.split("  ./");self.assertEqual(whole.sha(z.read(name)),digest)
        with self.assertRaisesRegex(ValueError,"toolchain notice entry coverage"):
            c.stage_runtime_zip(root,runtime,run,"c"*64,self.root/"bad-toolchain.zip",{})
        self.assertFalse("release_authorized" in receipt)
        with self.assertRaisesRegex(ValueError,"CONFIG_GPL"):
            c.check_runtime_config(config.replace(b"GPL 0",b"GPL 1"))
        with self.assertRaisesRegex(ValueError,"CONFIG_VERSION3"):
            c.check_runtime_config(config.replace(b"VERSION3 1",b"VERSION3 0"))
        with self.assertRaisesRegex(ValueError,"missing required"):
            c.runtime_names({n:r for n,r in rows.items() if not n.endswith("COPYING.LGPLv3")})
        with self.assertRaisesRegex(ValueError,"ZIP path"):
            c.runtime_names({**rows,"out/licenses/mpv/with space":{}})

    def test_direct_source_partition_becomes_ordinary_tar(self):
        entries=[];rows={};root=self.root/"direct";root.mkdir();run={"recipe_revision":"a"*40}
        for role in manifest.ROLES:
            entries.append({"role":role,"path":role,"kind":"directory","mode":0o755})
            raw=role.encode();digest=whole.sha(raw);blob="blobs/"+digest
            rows[blob]=h.file_identity(self.put("direct/"+blob,raw))
            entries.append({"role":role,"path":role+"/file","kind":"file","mode":0o644,"bytes":len(raw),"sha256":digest})
        doc=manifest.manifest_from_entries(run["recipe_revision"],entries)
        name="manifests/core.json";rows[name]=h.file_identity(self.put("direct/"+name,manifest.canonical_json(doc)))
        dest=self.root/"core.tar.xz"
        result=c.direct_source_tar(root,rows,name,dest,run)
        self.assertEqual(result,h.file_identity(dest))
        with tarfile.open(dest,"r:xz") as z:
            self.assertEqual(z.extractfile("sources/file").read(),b"sources")
            self.assertNotIn("recipes/file",z.getnames());self.assertNotIn("tools/file",z.getnames())

    def test_full_local_package_stage_binds_same_run_and_produces_consumer_assets(self):
        self.check_full_local_package_stage(with_relink=False)

    def test_full_local_package_stage_carries_clean_relink_readme_and_sdk(self):
        self.check_full_local_package_stage(with_relink=True)

    def check_full_local_package_stage(self, *, with_relink):
        env={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":whole.REPO,"GITHUB_WORKFLOW_REF":whole.WORKFLOW,
             "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
             "GITHUB_RUN_ID":"42","GITHUB_SHA":"a"*40,"RILLFRAME_CANDIDATE_VERSION":"0.6.0"}
        run=h.same_run(env,"sha256:"+"b"*64);root=self.root/"handoff";root.mkdir()
        runtime_rows={};config=b"#define CONFIG_GPL 0\n#define CONFIG_NONFREE 0\n#define CONFIG_VERSION3 1\n#define CONFIG_LCMS2 1\n#define CONFIG_VULKAN 1\n"
        for name in sorted(c.RUNTIME_ALLOWED|{"build/link-material-preservation.json"}):
            raw=config if name=="build/config.h" else (run["recipe_revision"]+"\n").encode() if name=="build/recipe.txt" else name.encode()
            runtime_rows["out/"+name]=h.file_identity(self.put("handoff/runtime/out/"+name,raw))
        runtime={"members":runtime_rows,"runtime_binary_sha256":runtime_rows["out/runtime/libmpv-2.dll"]["sha256"]}
        path=self.tar("graph-source.tar.xz");graph_name="source-cache/fixture_"+"a"*64+".tar.xz"
        graph_rows={graph_name:h.file_identity(self.put("handoff/graph/"+graph_name,path.read_bytes())),
                    "source-policy/"+PurePosixPath(graph_name).name+".json":h.file_identity(self.put("handoff/graph/source-policy/"+PurePosixPath(graph_name).name+".json",whole.canonical(self.witness(path)))),
                    "recipe/build.sh":h.file_identity(self.put("handoff/graph/recipe/build.sh",b"public build recipe"))}
        from test_toolchain_notices import fixture as toolchain_fixture
        probe_raw,material=toolchain_fixture()
        if with_relink:
            # Synthetic same-run fixture, real receipt/export/portable-plan
            # validators, exact ordinary stage copies and ZIP verification.
            inputs={}
            for name in sorted(c.relink.FFMPEG_ARCHIVES):
                role="relink-inputs/opaque_ffbuild_prefix/lib/"+name
                identity=h.file_identity(self.put("handoff/runtime/"+role,name.encode()))
                runtime_rows[role]=identity
                inputs["inputs/prefix/lib/"+name]=identity
                material["materials"].append({"path":"/opt/ffbuild/lib/"+name,"domain":"opaque_ffbuild_prefix",
                                              "selected_member_records":1,"load_records":1,**identity})
            config_row=runtime_rows["out/build/config.h"]
            plan={"schema":"windows-clean-relink-sdk-v1","pinned_base_image":whole.BASE,
                  "served_ffmpeg_source_sha256":runtime_rows["out/sources/ffmpeg.tar.gz"]["sha256"],
                  "inputs":inputs,"toolchain":{},"link_argv":[],"compile_argv":[],
                  "source_members":{"libavutil/version.c":{"bytes":1,"sha256":"1"*64}},
                  "generated_members":{"config.h":config_row}}
            sdk_root="handoff/graph/rebuild-sdk/"
            sdk_members={c.sdk.SDK_PLAN:h.file_identity(self.put(sdk_root+c.sdk.SDK_PLAN,whole.canonical(plan))),
                         "generated/config.h":h.file_identity(self.put(sdk_root+"generated/config.h",config))}
            index_identity=h.file_identity(self.put(sdk_root+c.sdk.SDK_INDEX,whole.canonical({"schema":"windows-clean-relink-sdk-export-v1","members":sdk_members})))
            runtime["linked_binary_sha256"]="2"*64
            proof={"schema":"windows-libavutil-relink-smoke-v1","original_runtime_sha256":runtime["runtime_binary_sha256"],
                   "original_linked_sha256":runtime["linked_binary_sha256"],"original_archive_sha256":runtime_rows[c.relink.ARCHIVE_ROLE]["sha256"],
                   "modified_archive_sha256":"3"*64,"modified_linked_sha256":"4"*64,"modified_source_sha256":"5"*64,"original_source_sha256":"6"*64,
                   "original_config_sha256":config_row["sha256"],"ffmpeg_revision":c.relink.FFMPEG_REV,
                   "served_source_archive_sha256":plan["served_ffmpeg_source_sha256"],"served_source_member_verified":True,
                   "full_companion_only_rebuild_verified":False,"clean_sdk_relink_verified":True,"original_prefix_and_work_hidden_during_link":True,
                   "clean_sdk_linked_input_count":len(inputs),"source_dependency_count":2,"sdk_export_index_bytes":index_identity["bytes"],
                   "sdk_export_index_sha256":index_identity["sha256"],"sdk_plan_sha256":whole.sha(whole.canonical(plan)),
                   "baseline":c.relink.parse_smoke(b"api=131074 marker=0 decode=1 eof=1\n",0),
                   "replacement":c.relink.parse_smoke(b"api=131074 marker=1 decode=1 eof=1\n",1),
                   "test_dll_uploaded":False,"complete_relink_rights_reviewed":False}
            graph_rows[c.relink.PROOF]=h.file_identity(self.put("handoff/graph/"+c.relink.PROOF,whole.canonical({**run,**proof})))
            observed_plan=[{"ordinal":0,"recipe":"scripts.d/fixture.sh","source":{}}]
            resolution={"materials":[{**r,"status":"runtime_overlay_added_or_changed" if r["domain"]=="opaque_ffbuild_prefix" else "external_toolchain",
                                     "candidate_stage_ordinals":[]} for r in material["materials"]]}
            for name,doc in (("stage-observer/stage-plan.json",observed_plan),("stage-observer/resolution.json",resolution)):
                graph_rows[name]=h.file_identity(self.put("handoff/graph/"+name,whole.canonical(doc)))
        runtime_rows["out/build/link-material-preservation.json"]=h.file_identity(self.put("handoff/runtime/out/build/link-material-preservation.json",whole.canonical(material)))
        notice_root=Path(__file__).parent/"toolchain-notices";notices=c.tc.notice_rows(notice_root)
        for name in notices:
            role=c.tc.ROOT+name
            graph_rows[role]=h.file_identity(self.put("handoff/graph/"+role,(notice_root/name).read_bytes()))
        proof={**run,"probe":probe_raw.decode("ascii"),"verified":c.tc.verify_probe(probe_raw,material),
               "pinned_base_image":whole.BASE,"notices":notices}
        graph_rows[c.tc.PROBE]=h.file_identity(self.put("handoff/graph/"+c.tc.PROBE,whole.canonical(proof)))
        graph={"members":graph_rows,"selected_graph_source_archives":1}
        direct_rows={}
        fixed=b"fixed public source archive";crate=b"fixed public crate";lock=b"fixture Cargo.lock"
        archive_digest=whole.sha(fixed);crate_digest=whole.sha(crate)
        for partition in (*c.profile.PARTITIONS,"producer"):
            entries=[]
            for role in manifest.ROLES:
                entries.append({"role":role,"path":role,"kind":"directory","mode":0o755})
                name=role+"/file";raw=role.encode()
                if role=="sources" and partition==c.profile.ARCHIVE_PARTITION:name="sources/fixture.tar.gz";raw=fixed
                elif role=="sources" and partition==c.profile.VENDOR_PARTITION:name="sources/example-1.0.0.crate";raw=crate
                elif role=="recipes" and partition==c.profile.VENDOR_PARTITION:name="recipes/Cargo.lock";raw=lock
                elif role=="sources" and partition=="producer":
                    entries.append({"role":role,"path":"sources/producer","kind":"directory","mode":0o755})
                    name="sources/producer/build.sh"
                digest=whole.sha(raw);blob="blobs/"+digest
                direct_rows[blob]=h.file_identity(self.put("handoff/direct/"+blob,raw))
                entries.append({"role":role,"path":name,"kind":"file","mode":0o644,"bytes":len(raw),"sha256":digest})
            doc=manifest.manifest_from_entries(run["recipe_revision"],entries)
            name="manifests/"+partition+".json";direct_rows[name]=h.file_identity(self.put("handoff/direct/"+name,manifest.canonical_json(doc)))
        direct={"members":direct_rows}
        result={**run,**h.NEGATIVE,"runtime_build_network_none":True}
        for part,name,key,doc in (("runtime",h.RUNTIME_RECEIPT,"runtime_stage_sha256",runtime),("graph",h.FINAL_RECEIPT,"graph_stage_sha256",graph),("direct",h.DIRECT_INPUT_RECEIPT,"direct_input_stage_sha256",direct)):
            result[key]=h.file_identity(self.put("handoff/"+part+"/"+name,whole.canonical(doc)))["sha256"]
        self.put("handoff/local-handoff.json",whole.canonical(result))
        output=self.root/"package-output"
        with patch.object(c.profile,"WRAP_ASSETS",()),patch.object(c.profile,"CPP_ARCHIVE",("fixture.tar.gz","https://public.example/source",1024,archive_digest)),patch.object(c.profile,"material_plan",return_value={"partitions":[{"name":c.profile.VENDOR_PARTITION,"crates":[{"name":"example","version":"1.0.0","sha256":crate_digest}]}]}):
            package=c.stage_consumer_candidate(root,result,output,self.root/"scratch-source",env)
        self.assertFalse(package["release_authorized"]);self.assertFalse(package["bytes_uploaded"])
        self.assertEqual(c.verify_package_set(output,env),package)
        if with_relink:
            report=h.read_json(output.parent/c.scope_report.REPORT)
            self.assertFalse(report["release_authorized"])
            self.assertEqual({r["source_role"] for r in report["actual_linked_component_roles"]},
                             {"direct:ffmpeg","toolchain:libgcc.a","toolchain:libmingw32.a","toolchain:libmingwex.a"})
        extra=output/"raw-map.txt";extra.write_text("unexpected")
        with self.assertRaisesRegex(ValueError,"upload membership"):c.verify_package_set(output,env)
        extra.unlink()
        self.assertEqual(package["runtime"]["runtime_binary_sha256"],runtime["runtime_binary_sha256"])
        self.assertEqual(set(p.name for p in output.iterdir()),{"package-set.json","rillframe-media-windows-x64-0.6.0.zip","rillframe-media-windows-x64-0.6.0-source-01.zip"})
        with zipfile.ZipFile(output/"rillframe-media-windows-x64-0.6.0-source-01.zip") as z:
            self.assertIn("direct/core.tar.xz",z.namelist());self.assertIn(graph_name,z.namelist())
            self.assertNotIn("producer/build/link-material-preservation.json",z.namelist())
            self.assertIn("producer/licenses/toolchain/gcc/COPYING.RUNTIME",z.namelist())
            if with_relink:
                readme=(Path(c.__file__).with_name("REBUILD-WINDOWS-CONSUMER.md")).read_bytes()
                self.assertEqual(z.read("rebuild/README.md"),readme)
                self.assertIn("rebuild/relink-smoke.json",z.namelist())
                self.assertEqual(z.read("rebuild/sdk/"+c.sdk.SDK_PLAN),whole.canonical(plan))
                for key,row in inputs.items():
                    self.assertEqual(whole.sha(z.read("rebuild/sdk/"+key)),row["sha256"])
                for line in z.read("SHA256SUMS").decode().splitlines():
                    digest,name=line.split("  ./");self.assertEqual(whole.sha(z.read(name)),digest)
            else:
                self.assertNotIn("rebuild/README.md",z.namelist())
        with zipfile.ZipFile(output/"rillframe-media-windows-x64-0.6.0.zip") as z:
            self.assertIn("licenses/toolchain/gcc/COPYING.RUNTIME",z.namelist())
            self.assertEqual(z.read("licenses/toolchain/gcc/COPYING.RUNTIME"),(notice_root/"gcc/COPYING.RUNTIME").read_bytes())
            self.assertNotIn("direct/blobs/"+whole.sha(b"sources"),z.namelist())

    def test_source_part_archive_exact_checksum(self):
        src=self.put("payload",b"source bytes");stage=h.Stage(self.root/"stage")
        row=h.file_identity(src);stage.add("recipe/x",src,row["sha256"],row["bytes"])
        receipt=stage.receipt("source-companion-index.json",{"status":"fixture"})
        dest=self.root/"parts";dest.mkdir()
        output=c.stage_source_zip_parts(stage,receipt,dest,"0.6.0")
        self.assertEqual(len(output["parts"]),1)
        with zipfile.ZipFile(dest/"rillframe-media-windows-x64-0.6.0-source-01.zip") as z:
            self.assertEqual(z.read("recipe/x"),b"source bytes")
            self.assertEqual(whole.sha(z.read("source-companion-index.json")),output["index_sha256"])


if __name__=="__main__":unittest.main()
