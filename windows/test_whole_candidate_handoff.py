"""Tiny same-run staging fixtures; no native compilation, Docker, network or upload."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import archive_evidence
import candidate_manifest
import fresh_whole_prefix as whole
import link_evidence
import link_material_preservation as material
import whole_candidate_handoff as h
from test_archive_evidence import record

REV = "a" * 40
ENV = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": whole.REPO,
       "GITHUB_WORKFLOW_REF": whole.WORKFLOW, "GITHUB_REF": "refs/heads/main",
       "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
       "GITHUB_RUN_ID": "42", "GITHUB_SHA": REV, "RILLFRAME_CANDIDATE_VERSION": "0.5.4"}
IMAGE = "sha256:" + "b" * 64


def sha(value):
    return hashlib.sha256(value).hexdigest()


def put(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)


def obj(path, value):
    put(path, whole.canonical(value))


def pair(path):
    return {"bytes": path.stat().st_size, "sha256": sha(path.read_bytes())}


class Fixtures(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.work = self.root / "work"
        self.out = self.work / "out"
        self.evidence = self.work / "review-evidence"
        self.roots = {"direct_build": self.work / "work/mpv/build",
                      "opaque_ffbuild_prefix": self.root / "prefix",
                      "cross_toolchain": self.root / "toolchain"}
        self.local = self.root / "local"
        self.local.mkdir()
        for name in h.REQUIRED_OUT:
            put(self.out / name, name.encode())
        put(self.out / "build/recipe.txt", (REV + "\n").encode())
        self.archive_pins = {}
        for name in h.ARCHIVES:
            data = name.encode()
            put(self.out / name, data)
            self.archive_pins[name] = sha(data)
        archive_patch = patch.object(h, "ARCHIVES", self.archive_pins)
        archive_patch.start()
        self.addCleanup(archive_patch.stop)
        for role in h.DIRECT_ROLES:
            put(self.out / "licenses" / role / "LICENSE", b"notice")
        self.linked = self.roots["direct_build"] / "libmpv-2.dll"
        put(self.linked, b"linked DLL")
        self.package = self.out / "runtime/libmpv-2.dll"
        put(self.package, b"stripped DLL")
        arch = self.roots["opaque_ffbuild_prefix"] / "liba.a"
        put(arch, b"!<arch>\n" + record("a.o/", b"first") + record("a.o/", b"second"))
        direct = self.roots["direct_build"] / "test.obj"
        put(direct, b"object")
        cross = self.roots["cross_toolchain"] / "libcross.a"
        put(cross, b"cross archive")
        def load(name, path):
            return {"path": name, "resolved_path": str(path), **pair(path)}
        self.mapped = {"gnu_map_selected_archive_members": [
            {**load("liba.a", arch), "member": "a.o", "member_name_occurrences": 2,
             "status": "unresolved_absent_or_ambiguous_member"}],
            "gnu_map_load_records": [
                load("test.obj", direct), load("liba.a", arch), load("libcross.a", cross),
                {"path": "missing", "status": "unresolved_outside_or_missing"}],
            "actual_link_closure_verified": False, "component_source_notice_mapping_complete": False,
            "unresolved_input_names": ["liba.a(a.o)", "missing"]}
        self.supplement = archive_evidence.make_supplement(self.mapped, {"verified_pinned_ld": False})
        for name in link_evidence.BASE_MATERIALS:
            put(self.evidence / name, b"fixture")
        map_bytes = (b"Archive member included to satisfy reference by file (symbol)\n"
                     b"liba.a(a.o)                   test.obj (symbol)\nMemory Configuration\n"
                     b"Linker script and memory map\nLOAD test.obj\nLOAD liba.a\nLOAD libcross.a\nLOAD missing\n")
        put(self.evidence / link_evidence.MAP_NAME, map_bytes)
        put(self.linked.parent / link_evidence.MAP_NAME, map_bytes)
        put(self.evidence / "libmpv-link-command.txt",
            f'cc -o libmpv-2.dll "-Wl,-Map={self.linked.parent / link_evidence.MAP_NAME}"\n'.encode())
        obj(self.evidence / "response-index.json", [])
        obj(self.evidence / "link-input-intake.json", self.mapped)
        obj(self.evidence / "archive-member-intake.json", self.supplement)
        intake = {"schema": "rillframe-windows-media-link-evidence-intake-v1",
                  "recipe_revision": REV, "run_id": 42, "run_attempt": 1,
                  "linked_binary_sha256": pair(self.linked)["sha256"],
                  "packaged_binary_sha256": pair(self.package)["sha256"],
                  "strip_reproduction_matches": True, "release_authorized": False,
                  "producer_receipt_shape_complete": False, "actual_link_closure_verified": False,
                  "materials": [{"path": x.name, **pair(x)} for x in sorted(self.evidence.iterdir())]}
        obj(self.evidence / "producer-link-intake.json", intake)
        intake_sha = pair(self.evidence / "producer-link-intake.json")["sha256"]
        obj(self.out / "build/link-evidence-identity.json", {
            "schema": "rillframe-windows-media-link-intake-pointer-v1",
            "recipe_revision": REV, "run_id": 42, "run_attempt": 1,
            "linked_binary_sha256": intake["linked_binary_sha256"],
            "runtime_binary_sha256": intake["packaged_binary_sha256"],
            "review_artifact_name": "rillframe-media-windows-link-evidence-" + REV,
            "release_authorized": False, "producer_link_intake_sha256": intake_sha})
        self.preserved = {**material.inventory(self.mapped, self.supplement, self.roots,
                reader=lambda path, size, digest: self.assertEqual(h.file_identity(path), {"bytes": size, "sha256": digest})),
            "schema": "windows-media-link-material-preservation-v1",
            "recipe_revision": REV, "run_id": 42, "run_attempt": 1,
            "producer_link_intake_sha256": intake_sha,
            "runtime_binary_sha256": intake["packaged_binary_sha256"],
            "linked_binary_sha256": intake["linked_binary_sha256"],
            "candidate_archive_intake_sha256": pair(self.evidence / "archive-member-intake.json")["sha256"],
            "link_input_intake_sha256": pair(self.evidence / "link-input-intake.json")["sha256"],
            "release_blockers": ["retain_required_exact_materials_under_reviewed_policy",
                                 "prove_source_notice_mapping_including_opaque_oci_inputs",
                                 "record_toolchain_and_relink_materials", "review_distribution_rights"]}
        obj(self.out / "build/link-material-preservation.json", self.preserved)
        obj(self.out / "build/fresh-candidate.json", candidate_manifest.manifest(self.out, self.evidence, ENV))
        self.checksums()
        self.runtime_path = self.local / "runtime"

    def checksums(self):
        rows = [f'{pair(f)["sha256"]}  ./{f.relative_to(self.out).as_posix()}\n'
                for f in sorted(self.out.rglob("*")) if f.is_file() and f.name != "SHA256SUMS"]
        put(self.out / "SHA256SUMS", "".join(rows).encode("ascii"))

    def runtime(self, env=ENV):
        return h.runtime_stage(self.work, self.roots, self.runtime_path, env, IMAGE)

    def graph_fixture(self):
        self.up = self.root / "ffbuild"
        name = "00-zlib_" + "c" * 64 + ".tar.xz"
        cache = self.up / ".cache/downloads"
        archive = cache / name
        put(archive, b"pretend acquired archive bytes")
        metadata = {"stage": "00-zlib", "download_command_sha256": "c" * 64,
                    "complete_source_verified": False}
        obj(cache / ("rillframe-meta-" + name.removesuffix(".tar.xz") + ".json"), metadata)
        sources = [{**metadata, "cache_archive": name, **pair(archive)}]
        recipe_name = "scripts.d/00-zlib.sh"
        recipe = b"effective recipe\n"
        put(self.up / recipe_name, recipe)
        recipes = {recipe_name: {"git_blob": "d"*40, "sha256": "e"*64, "effective_sha256": sha(recipe)}}
        self.pins = {}
        for name in whole.PINS:
            raw = f"{name}\n".encode()
            put(self.up / name, raw)
            self.pins[name] = whole.git_blob(raw)
        original = (f"FROM {whole.OLD_BASE} AS base-layer\nFROM base-layer AS zlib\n"
                    f"RUN --mount=src={recipe_name},dst=/stage.sh --mount=src=.cache/downloads/{archive.name},dst=/cache.tar.xz run_stage /stage.sh\n"
                    "FROM base-layer\n")
        self.original_graph = original.encode("utf-8")
        generated = whole.graph(original)[0].encode("utf-8")
        put(self.up / "Dockerfile", generated)
        base = self.root / "base-prefix.json"
        put(base, b"base inventory")
        put(self.work / "prefix-before.json", b"before inventory")
        put(self.work / "prefix-after.json", b"after inventory")
        original_recipe = self.root / "original-upstream-recipe.tar"
        put(original_recipe, b"original recipe archive fixture")
        producer_recipe = self.root / "original-producer-recipe.tar"
        put(producer_recipe, b"original producer archive fixture")
        self.graph_args = (self.local, self.up, sources, recipes, base, self.work, original,
            sha(generated), pair(self.up / "download.sh")["sha256"],
            {"base-prefix.json": pair(base)["sha256"], "prefix-before.json": pair(self.work / "prefix-before.json")["sha256"],
             "prefix-after.json": pair(self.work / "prefix-after.json")["sha256"]},
            ENV, IMAGE,
            {"runtime_binary_sha256": pair(self.package)["sha256"],
             "producer_output_checksums_sha256": pair(self.out / "SHA256SUMS")["sha256"],
             "candidate_manifest_sha256": pair(self.out / "build/fresh-candidate.json")["sha256"],
             "link_material_receipt_sha256": pair(self.out / "build/link-material-preservation.json")["sha256"],
             "producer_link_intake_sha256": pair(self.evidence / "producer-link-intake.json")["sha256"]},
            self.roots, original_recipe, "f"*40, producer_recipe, "e"*40)
        return archive

    def graph(self):
        with patch.object(whole, "PINS", self.pins):
            return h.graph_stage(*self.graph_args)

    def test_actual_producer_validation_and_exact_nested_stage(self):
        runtime = self.runtime()
        self.assertEqual(runtime["resolved_link_material_count"], 3)
        self.assertEqual(runtime["unresolved_link_records"], 1)
        self.assertEqual(runtime["ambiguous_or_absent_members"], 1)
        self.assertEqual((self.runtime_path / "linked/libmpv-2.dll").read_bytes(), self.linked.read_bytes())
        for group, name in (("direct_build", "test.obj"), ("opaque_ffbuild_prefix", "liba.a"), ("cross_toolchain", "libcross.a")):
            self.assertEqual((self.runtime_path / "relink-inputs" / group / name).read_bytes(),
                             (self.roots[group] / name).read_bytes())
        self.assertEqual(set(runtime["members"]) - {x for x in runtime["members"] if x.startswith(("out/", "review-evidence/"))},
                         {"linked/libmpv-2.dll", "relink-inputs/direct_build/test.obj",
                          "relink-inputs/opaque_ffbuild_prefix/liba.a", "relink-inputs/cross_toolchain/libcross.a"})
        archive = self.graph_fixture()
        final = self.graph()
        self.assertEqual((self.local / "graph/source-cache" / archive.name).read_bytes(), archive.read_bytes())
        self.assertEqual((self.local / "graph/original-graph.Dockerfile").read_bytes(), self.original_graph)
        self.assertEqual(final["runtime_binary_sha256"], pair(self.package)["sha256"])
        self.assertFalse(final["bytes_uploaded"])
        self.assertFalse(final["runtime_direct_source_acquisition_network_isolated"])
        for value in h.NEGATIVE:
            self.assertIs(final[value], False)
        self.assertEqual(h.read_json(self.local / "local-handoff.json"), final)

    def test_combined_offline_local_stage_retains_all_observed_bytes(self):
        import direct_media_retained_handoff as direct
        import direct_media_retained_driver as driver
        import direct_media_profile as profile
        import staged_source_manifest as manifest
        import whole_direct_runtime as runtime_module
        from test_direct_media_retained_handoff import vendor_receipt
        env={**ENV,"RUNNER_OS":"Linux","RUNNER_ENVIRONMENT":"github-hosted","RILLFRAME_FRESH_WHOLE_PREFIX":"true","RILLFRAME_FRESH_PREFIX_IMAGE_ID":IMAGE}
        ident=direct.expected_identity(env,whole=True)
        adapter_root=self.root/"adapter"
        adapter_payload={role:(role+"\n").encode() for role in h.OFFLINE_ADAPTER_ROLES}
        adapter=driver.put_tree(adapter_root,adapter_payload)
        for name,role in h.OFFLINE_ADAPTER_FILES.items():put(self.out/name,adapter_payload[role])
        put(self.out/"build/subrandr-offline.patch",b"actual patch fixture")
        wrap=("mujs.wrap",1,4,sha(b"wrap"));put(self.out/"sources/mujs.wrap",b"wrap")
        # Retained same-run winmd source archive + notice are mandatory only
        # for the offline adapter, whose C++/WinRT build consumes local headers.
        self.checksums()
        with patch.object(profile,"WRAP_ASSETS",(wrap,)), self.assertRaisesRegex(ValueError,"missing mandatory producer output"):
            h.checksum_set(self.out,offline_adapter=adapter)
        put(self.out/"sources/winmd.tar.gz",b"winmd source fixture")
        self.checksums()
        with patch.object(profile,"WRAP_ASSETS",(wrap,)), self.assertRaisesRegex(ValueError,"missing observed direct license role"):
            h.checksum_set(self.out,offline_adapter=adapter)
        put(self.out/"licenses/winmd/LICENSE",b"winmd notice fixture")
        # Old path must reject the exact new producer output rather than accept
        # adapter-specific members by accidentally widening its allowlist.
        self.checksums()
        with self.assertRaises(ValueError):h.checksum_set(self.out)
        with patch.object(profile,"WRAP_ASSETS",(wrap,)):
            runtime=h.runtime_stage(self.work,self.roots,self.runtime_path,env,IMAGE,offline_adapter=adapter)
        self.assertEqual(runtime["offline_adapter_sha256"],sha(whole.canonical(adapter)))
        self.assertTrue({"out/"+name for name in h.OFFLINE_EXTRA}<=set(runtime["members"]))
        self.assertIn("linked/libmpv-2.dll",runtime["members"])
        self.assertIn("relink-inputs/direct_build/test.obj",runtime["members"])
        # Simulate the separately copied seven-file quarantine: it intentionally
        # lacks unstripped DLL and resolved linker objects and cannot substitute
        # for the complete runtime Stage.
        copy=self.root/"quarantine";self.graph_fixture()
        copy_rows=runtime_module.copyout_identity(self.work,env)["members"]
        for name in copy_rows:put(copy/name,(self.work/name).read_bytes())
        self.assertEqual(set(copy_rows),set(runtime_module.FILES))
        self.assertFalse((copy/"linked/libmpv-2.dll").exists())
        def tree(root,files):
            dirs={parent.as_posix() for n in files for parent in Path(n).parents if parent.as_posix()!="."}
            entries=[{"path":p,"role":p.split("/")[0],"kind":"directory","mode":0o755} for p in sorted(dirs)]
            for name,raw in files.items():
                put(root/name,raw)
                entries.append({"path":name,"role":name.split("/")[0],"kind":"file","mode":0o644,"bytes":len(raw),"sha256":sha(raw)})
            return manifest.manifest_from_entries(REV,entries)
        verified={};receipts=[];roots=[];lock=b"lock bytes";plan_sha=sha(b"plan bytes")
        common={"recipes/fixture":b"same","tools/fixture":b"same"}
        for role in profile.PARTITIONS:
            root=self.root/("retained-"+role);roots.append(root)
            files={**common,"sources/fixture":role.encode()}
            if role=="direct-libs":files["sources/subrandr/Cargo.lock"]=lock
            if role=="windows-rs":files["sources/fancy (unicode) \u00e9.txt"]=b"original source bytes"
            value=tree(root,files)
            extra=vendor_receipt([{"name":str(i),"bytes":1,"expanded_bytes":512,"entry_count":1} for i in range(255)]) if role==profile.VENDOR_PARTITION else {"partition":role}
            receipt={**extra,"manifest_sha256":sha(manifest.canonical_json(value)),"entry_count":len(value["entries"])}
            receipts.append(receipt);verified[role]=(root,receipt,value)
        prod=self.root/"producer-snapshot";driver_raw=b"driver file"
        marker=driver.producer_tool_marker(REV,"e"*40,{"bytes":len(driver_raw),"sha256":sha(driver_raw)})
        producer=tree(prod,{driver.PRODUCER_DRIVER:driver_raw,"recipes/commit-body":b"commit","recipes/shallow":b"shallow",driver.PRODUCER_MARKER:marker})
        producer_raw=manifest.canonical_json(producer)
        proof={"tree":"e"*40,"manifest_sha256":sha(producer_raw),"tracked_count":1,"tracked_bytes":len(driver_raw),"tool_marker":{"bytes":len(marker),"sha256":sha(marker)}}
        retained=direct.Retained(ident,tuple(roots),tuple(receipts),plan_sha)
        doc={"identity":ident,"image":IMAGE,"plan_sha256":plan_sha,"partitions":receipts,"producer":proof,"adapter":adapter,"root_keys":{},"retain_local_bytes":True}
        raw=whole.canonical(doc);runtime_sha=pair(self.runtime_path/h.RUNTIME_RECEIPT)["sha256"]
        with patch.object(direct,"verify_retained",return_value=(verified,lock)),patch.object(manifest,"capture",return_value=producer_raw):
            staged=h.direct_input_stage(self.local/"direct",retained,prod,adapter_root,raw,doc,env,IMAGE,runtime,runtime_sha)
        # CAS deduplicates equal bytes without losing any recorded path or mode.
        self.assertTrue((self.local/"direct/blobs"/sha(b"original source bytes")).is_file())
        value=h.read_json(self.local/"direct/manifests/windows-rs.json")
        self.assertTrue(any(e["path"]=="sources/fancy (unicode) \u00e9.txt" for e in value["entries"]))
        self.assertEqual(sum(n=="blobs/"+sha(b"same") for n in staged["members"]),1)
        d={"runtime_build_network_none":True,"readonly_host_inputs":True,"release_authorized":False,"runtime_stage_sha256":runtime_sha,
           "direct_input_stage_sha256":pair(self.local/"direct"/h.DIRECT_INPUT_RECEIPT)["sha256"],"input_sha256":sha(raw),"plan_sha256":plan_sha,
           "identity":ident,"partitions":receipts,"producer":proof,"adapter":adapter,"copyout":copy_rows}
        graph_args=list(self.graph_args);graph_args[5]=copy;graph_args[10]=env
        with patch.object(profile,"canonical_plan",return_value=b"plan bytes"),patch.object(profile,"WRAP_ASSETS",(wrap,)),patch.object(whole,"PINS",self.pins):
            final=h.graph_stage(*graph_args,direct_runtime_receipt=d)
        self.assertTrue(final["runtime_build_network_none"])
        self.assertGreater(final["direct_input_member_bytes"],0)
        self.assertEqual(final["direct_input_stage_sha256"],d["direct_input_stage_sha256"])
        self.assertFalse(final["bytes_uploaded"])
        for k in h.NEGATIVE:self.assertFalse(final[k])
        reviewed=h.review_direct_stage(self.local,final,env=env)
        self.assertEqual(reviewed["status"],"OBSERVED_LOCAL_MEMBER_INVENTORIES_REVERIFIED")
        self.assertEqual(reviewed["member_bytes"],final["member_bytes"])
        self.assertEqual(reviewed["parts"]["direct"]["sha256"],final["direct_input_stage_sha256"])
        self.assertEqual(reviewed["runtime_binary_sha256"],final["runtime_binary_sha256"])
        for k in h.NEGATIVE:self.assertFalse(reviewed[k])
        self.assertFalse(reviewed["bytes_uploaded"])
        self.assertNotIn("members",reviewed)
        with self.assertRaises(ValueError):h.review_direct_stage(self.local,final,env={**env,"GITHUB_RUN_ATTEMPT":"2"})
        with self.assertRaises(ValueError):h.review_direct_stage(self.local,{**final,"release_authorized":True},env=env)
        retained_blob=self.local/"direct/blobs"/sha(b"original source bytes")
        with retained_blob.open("r+b") as stream:stream.write(b"tampered")
        with self.assertRaisesRegex(ValueError,"staged member digest mismatch"):h.review_direct_stage(self.local,final,env=env)
        retained_blob.write_bytes(b"original source bytes")
        # A forged self-described CAS receipt omitting an observed source byte
        # cannot be reconciled to the independent original partition manifests.
        bad=json.loads(json.dumps(staged));bad["members"].pop("blobs/"+sha(b"original source bytes"))
        with patch.object(profile,"canonical_plan",return_value=b"plan bytes"),self.assertRaisesRegex(ValueError,"omitted"):
            h.bind_direct_input(self.local/"direct",bad,runtime,h.same_run(env,IMAGE),d)

    def test_exact_out_checksum_and_membership_rejects_extra_or_drift(self):
        put(self.out / "surprise", b"secret")
        with self.assertRaisesRegex(ValueError, "membership mismatch"):
            self.runtime()
        (self.out / "surprise").unlink()
        put(self.out / "sources/mpv.tar.gz", b"different")
        with self.assertRaisesRegex(ValueError, "hash differs"):
            self.runtime()
        self.assertFalse((self.runtime_path / h.RUNTIME_RECEIPT).exists())

    def test_tampered_resolved_material_or_claim_never_finishes(self):
        obj(self.out / "build/link-material-preservation.json", {**self.preserved, "release_authorized": True})
        self.checksums()
        with self.assertRaisesRegex(ValueError, "inventory differs"):
            self.runtime()
        self.assertFalse((self.runtime_path / h.RUNTIME_RECEIPT).exists())

    def test_link_inputs_changed_after_producer_tests_fail(self):
        put(self.roots["direct_build"] / "test.obj", b"changed")
        with self.assertRaisesRegex(ValueError, "size mismatch|hash differs"):
            self.runtime()
        self.assertFalse((self.runtime_path / h.RUNTIME_RECEIPT).exists())

    def test_wrong_run_never_stages(self):
        with self.assertRaisesRegex(ValueError, "run identity"):
            self.runtime({**ENV, "GITHUB_RUN_ATTEMPT": "2"})
        self.assertFalse(self.runtime_path.exists())

    def test_runtime_stage_drift_blocks_whole_handoff(self):
        self.runtime()
        self.graph_fixture()
        put(self.runtime_path / "out/runtime/libmpv-2.dll", b"tampered")
        with self.assertRaisesRegex(ValueError, "staged member digest mismatch"):
            self.graph()
        self.assertFalse((self.local / "local-handoff.json").exists())

    def test_source_archive_drift_blocks_whole_handoff(self):
        self.runtime()
        archive = self.graph_fixture()
        put(archive, b"different")
        with self.assertRaisesRegex(ValueError, "size mismatch|hash differs"):
            self.graph()
        self.assertFalse((self.local / "local-handoff.json").exists())

    def test_self_described_runtime_receipt_cannot_omit_resolved_object(self):
        original = self.runtime()
        self.graph_fixture()
        name = "relink-inputs/direct_build/test.obj"
        path = self.runtime_path / name
        removed_size = original["members"].pop(name)["bytes"]
        original["member_bytes"] -= removed_size
        path.unlink()
        path.parent.rmdir()
        obj(self.runtime_path / h.RUNTIME_RECEIPT, original)
        # Self-contained membership and byte checks pass; the host's original
        # producer receipt still requires this exact staged input.
        h.verify_stage(self.runtime_path, h.RUNTIME_RECEIPT, "runtime", h.same_run(ENV, IMAGE))
        with self.assertRaisesRegex(ValueError, "omitted or changed"):
            self.graph()
        self.assertFalse((self.local / "local-handoff.json").exists())

    def test_self_consistent_unknown_output_and_unpinned_wrap_refused(self):
        unknown = self.out / "build/unexpected.txt"
        put(unknown, b"unknown")
        self.checksums()
        with self.assertRaisesRegex(ValueError, "unexpected producer output"):
            self.runtime()
        unknown.unlink()
        wrap = self.out / next(iter(h.ARCHIVES))
        put(wrap, b"other archive")
        self.checksums()
        with self.assertRaisesRegex(ValueError, "direct archive checksum"):
            self.runtime()

    def test_frozen_prefix_inventory_change_refused(self):
        self.runtime()
        self.graph_fixture()
        put(self.work / "prefix-before.json", b"other inventory")
        with self.assertRaisesRegex(ValueError, "hash differs"):
            self.graph()
        self.assertFalse((self.local / "local-handoff.json").exists())

    def test_graph_source_receipt_changed_refused(self):
        self.runtime()
        archive = self.graph_fixture()
        path = archive.with_name("rillframe-meta-" + archive.name.removesuffix(".tar.xz") + ".json")
        obj(path, {"complete_source_verified": True})
        with self.assertRaisesRegex(ValueError, "source receipt differs"):
            self.graph()
        self.assertFalse((self.local / "local-handoff.json").exists())

    def test_alias_path_refused_and_budget_hard_bound(self):
        source = self.out / "runtime/libmpv-2.dll"
        stage = h.Stage(self.local / "limited", budget=1)
        with self.assertRaisesRegex(ValueError, "byte bound"):
            stage.add("runtime.dll", source, pair(source)["sha256"])
        for name in (".", "../outside", "a//b", "/absolute", r"a\b", "a/.."):
            with self.subTest(name=name), self.assertRaises(ValueError):
                h.relative(name)

    def test_graph_source_omission_rejected(self):
        self.runtime()
        self.graph_fixture()
        args = list(self.graph_args)
        args[2] = []
        with patch.object(whole, "PINS", self.pins), self.assertRaisesRegex(ValueError, "coverage differs"):
            h.graph_stage(*args)
        self.assertFalse((self.local / "local-handoff.json").exists())

    def test_fixed_manual_activation_and_no_raw_upload(self):
        root = Path(__file__).parent.parent
        workflow = (root / ".github/workflows/windows-whole-fresh-prefix.yml").read_text()
        self.assertIn("windows/fresh_whole_prefix.py run", workflow)
        self.assertIn("path: ${{ runner.temp }}/rillframe-whole-fresh-prefix-review.json", workflow)
        self.assertIn("enable_direct_offline_local_review:\n", workflow)
        self.assertRegex(workflow,r"enable_direct_offline_local_review:\n[^\n]+\n\s+type: boolean\n\s+default: false")
        self.assertIn("if: inputs.enable_direct_offline_local_review == false",workflow)
        self.assertIn("if: inputs.enable_direct_offline_local_review == true",workflow)
        self.assertEqual(workflow.count("run: python3 -B windows/fresh_whole_prefix.py run-direct-offline-review"),1)
        self.assertEqual(workflow.count("uses: actions/upload-artifact@"),3)
        self.assertEqual(workflow.count("path: "),3)
        self.assertRegex(workflow,r"upload_reviewed_candidate_package:\n[^\n]+\n\s+type: boolean\n\s+default: false")
        self.assertIn("windows/consumer_package.py verify-reviewed-scope-request",workflow)
        self.assertIn("windows/consumer_package.py verify-reviewed-public-package-set",workflow)
        self.assertIn("reviewed_scope_sha256",workflow)
        self.assertIn("/rillframe-media-windows-x64-${{ inputs.candidate_version }}.zip",workflow)
        self.assertIn("/rillframe-media-windows-x64-${{ inputs.candidate_version }}-source-*.zip",workflow)
        self.assertIn("/package-set.json",workflow)
        self.assertNotIn("/local-handoff",workflow)
        self.assertNotIn("raw-map",workflow)
        self.assertIn("if: failure() && inputs.upload_reviewed_candidate_package == true",workflow)
        self.assertIn("/candidate-source-scope-review.json",workflow)
        # The producer remains read-only; only the dependent, explicit release job
        # may publish the already verified same-run package.
        self.assertEqual(workflow.count("\n  release:\n"),1)
        build,release=workflow.split("\n  release:\n",1)
        self.assertEqual(build.count("permissions:"),1)
        self.assertIn("\npermissions:\n  contents: read\n",build)
        self.assertNotIn("contents: write",build)
        self.assertNotIn("GH_TOKEN",build)
        self.assertEqual(release.count("permissions:"),1)
        self.assertIn("\n    permissions:\n      actions: read\n      contents: write\n    steps:\n",release)
        self.assertEqual(workflow.count(": write"),1)
        self.assertNotIn("write-all",workflow)
        self.assertRegex(workflow,r"publish_release:\n[^\n]+\n\s+type: boolean\n\s+default: false")
        self.assertTrue(release.startswith("    if: inputs.publish_release == true && needs.build.result == 'success' && github.ref == 'refs/heads/main'\n    needs: build\n"))
        self.assertIn("--same-run-windows --publish",release)
        self.assertNotIn("uses: actions/upload-artifact@",release)
        self.assertNotIn("local_handoff", workflow)
        self.assertNotIn("stage-runtime", workflow)
        script = (root / "windows/fresh_whole_prefix.py").read_text()
        self.assertIn('if args==["run"]:run()', script)
        self.assertIn('elif args==["run-direct-offline-review"]:run_direct_offline_review()', script)
        self.assertIn('elif args==["run-direct-offline-observed-review"]:run_direct_offline_review(observe_stages=True)',script)
        self.assertIn("if: inputs.enable_direct_offline_local_review == true && inputs.enable_stage_ownership_observation == true",workflow)
        self.assertRegex(workflow,r"enable_stage_ownership_observation:\n[^\n]+\n\s+type: boolean\n\s+default: false")
        self.assertIn("run(local_handoff_review=review_direct_stage,direct_offline_runtime=True)",script)
        with patch.object(whole,"hosted"),patch.object(whole,"run") as execution,patch.dict(whole.os.environ,{"RUNNER_OS":"Linux","RUNNER_ENVIRONMENT":"github-hosted"}):
            whole.run_direct_offline_review()
            execution.assert_called_once_with(local_handoff_review=h.review_direct_stage,direct_offline_runtime=True)
            execution.reset_mock()
            whole.run_direct_offline_review(observe_stages=True)
            execution.assert_called_once_with(local_handoff_review=h.review_direct_stage,direct_offline_runtime=True,observe_stages=True)
            execution.reset_mock()
            whole.run_direct_offline_review(observe_stages=True,stage_consumer=True)
            execution.assert_called_once_with(local_handoff_review=h.review_direct_stage,direct_offline_runtime=True,observe_stages=True,stage_consumer=True)
            execution.reset_mock()
            with self.assertRaises(ValueError):whole.run_direct_offline_review(stage_consumer=True)
            execution.assert_not_called()
        with patch.object(whole,"hosted"),patch.object(whole,"run") as execution,patch.dict(whole.os.environ,{"RUNNER_OS":"Linux","RUNNER_ENVIRONMENT":"self-hosted"}):
            with self.assertRaises(ValueError):whole.run_direct_offline_review()
            execution.assert_not_called()
        self.assertIn("def run(*, local_handoff_review=None, direct_offline_runtime=False, observe_stages=False, stage_consumer=False):", script)
        self.assertRegex(workflow,r"stage_consumer_package:\n[^\n]+\n\s+type: boolean\n\s+default: false")
        self.assertIn("run-direct-offline-observed-package", workflow)
        self.assertLess(script.index('script+=" && python3 -B windows/whole_candidate_handoff.py stage-runtime"'),
                        script.index('finally:cmd(["docker","rm","-f",container])'))
        self.assertLess(script.index("local_stage=graph_stage("),
                        script.index("local_handoff_review(handoff_root,json.loads(frozen_stage))"))


if __name__ == "__main__":
    unittest.main()
