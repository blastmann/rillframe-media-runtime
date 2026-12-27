import hashlib
import io
import lzma
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile

import consumer_package as c
import whole_candidate_handoff as h
import fresh_whole_prefix as whole
import staged_source_manifest as manifest


class PackageFixtures(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name).resolve()

    def put(self,name,raw):
        dest=self.root/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw);return dest

    def tar(self,name, *, bad_link=False):
        path=self.root/name
        with tarfile.open(path,"w:xz",format=tarfile.GNU_FORMAT) as z:
            for n,b in (("src/main.c",b"int main(void){}"),("src/.git/config",b"private"),(".git/HEAD",b"ref"),("src/.gitmodules",b"pinned submodule")):
                info=tarfile.TarInfo(n);info.mode=0o644;info.size=len(b);z.addfile(info,io.BytesIO(b))
            info=tarfile.TarInfo("src/link");info.type=tarfile.SYMTYPE;info.linkname="../.git/HEAD" if bad_link else "main.c";info.mode=0o777;z.addfile(info)
        return path

    def test_source_filter_preserves_nonadmin_and_rejects_escape(self):
        source=self.tar("source.tar.xz");dest=self.root/"clean.tar.xz"
        result=c.source_without_git(source,h.file_identity(source),dest)
        self.assertEqual(result["excluded_git_admin_members"],2);self.assertEqual(result["members"],3)
        with tarfile.open(dest,"r:xz") as z:
            self.assertEqual(set(z.getnames()),{"src/main.c","src/.gitmodules","src/link"})
            self.assertEqual(z.extractfile("src/main.c").read(),b"int main(void){}")
            self.assertEqual(z.getmember("src/link").linkname,"main.c")
        bad=self.tar("bad.tar.xz",bad_link=True)
        with self.assertRaisesRegex(ValueError,"Git-admin source link"):
            c.source_without_git(bad,h.file_identity(bad),self.root/"bad-clean.tar.xz")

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
            for role in manifest.ROLES:self.assertEqual(z.extractfile(role+"/file").read(),role.encode())

    def test_full_local_package_stage_binds_same_run_and_produces_consumer_assets(self):
        env={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":whole.REPO,"GITHUB_WORKFLOW_REF":whole.WORKFLOW,
             "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
             "GITHUB_RUN_ID":"42","GITHUB_SHA":"a"*40,"RILLFRAME_CANDIDATE_VERSION":"0.6.0"}
        run=h.same_run(env,"sha256:"+"b"*64);root=self.root/"handoff";root.mkdir()
        runtime_rows={};config=b"#define CONFIG_GPL 0\n#define CONFIG_NONFREE 0\n#define CONFIG_VERSION3 1\n#define CONFIG_LCMS2 1\n#define CONFIG_VULKAN 1\n"
        for name in sorted(c.RUNTIME_ALLOWED|{"build/link-material-preservation.json"}):
            raw=config if name=="build/config.h" else (run["recipe_revision"]+"\n").encode() if name=="build/recipe.txt" else name.encode()
            runtime_rows["out/"+name]=h.file_identity(self.put("handoff/runtime/out/"+name,raw))
        runtime={"members":runtime_rows,"runtime_binary_sha256":runtime_rows["out/runtime/libmpv-2.dll"]["sha256"]}
        path=self.tar("graph-source.tar.xz");graph_name="source-cache/fixture.tar.xz"
        graph_rows={graph_name:h.file_identity(self.put("handoff/graph/"+graph_name,path.read_bytes())),
                    "recipe/build.sh":h.file_identity(self.put("handoff/graph/recipe/build.sh",b"public build recipe"))}
        graph={"members":graph_rows,"selected_graph_source_archives":1}
        direct_rows={};entries=[]
        for role in manifest.ROLES:
            entries.append({"role":role,"path":role,"kind":"directory","mode":0o755})
            raw=role.encode();digest=whole.sha(raw);blob="blobs/"+digest
            direct_rows[blob]=h.file_identity(self.put("handoff/direct/"+blob,raw))
            entries.append({"role":role,"path":role+"/file","kind":"file","mode":0o644,"bytes":len(raw),"sha256":digest})
        doc=manifest.manifest_from_entries(run["recipe_revision"],entries)
        for role in (*c.profile.PARTITIONS,"producer"):
            name="manifests/"+role+".json";direct_rows[name]=h.file_identity(self.put("handoff/direct/"+name,manifest.canonical_json(doc)))
        direct={"members":direct_rows}
        result={**run,**h.NEGATIVE,"runtime_build_network_none":True}
        for part,name,key,doc in (("runtime",h.RUNTIME_RECEIPT,"runtime_stage_sha256",runtime),("graph",h.FINAL_RECEIPT,"graph_stage_sha256",graph),("direct",h.DIRECT_INPUT_RECEIPT,"direct_input_stage_sha256",direct)):
            result[key]=h.file_identity(self.put("handoff/"+part+"/"+name,whole.canonical(doc)))["sha256"]
        self.put("handoff/local-handoff.json",whole.canonical(result))
        output=self.root/"package-output"
        package=c.stage_consumer_candidate(root,result,output,self.root/"scratch-source",env)
        self.assertFalse(package["release_authorized"]);self.assertFalse(package["bytes_uploaded"])
        self.assertEqual(c.verify_package_set(output,env),package)
        extra=output/"raw-map.txt";extra.write_text("unexpected")
        with self.assertRaisesRegex(ValueError,"upload membership"):c.verify_package_set(output,env)
        extra.unlink()
        self.assertEqual(package["runtime"]["runtime_binary_sha256"],runtime["runtime_binary_sha256"])
        self.assertEqual(set(p.name for p in output.iterdir()),{"package-set.json","rillframe-media-windows-x64-0.6.0.zip","rillframe-media-windows-x64-0.6.0-source-01.zip"})
        with zipfile.ZipFile(output/"rillframe-media-windows-x64-0.6.0-source-01.zip") as z:
            self.assertIn("direct/core.tar.xz",z.namelist());self.assertIn(graph_name,z.namelist())
            self.assertNotIn("producer/build/link-material-preservation.json",z.namelist())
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
