import io
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import archive_evidence as ae
import fresh_whole_prefix as whole
import whole_candidate_handoff as handoff
import whole_source_notice_index as n
import whole_stage_provenance as p
from test_whole_stage_provenance import graph_fixture, RUN, ident, index


def tar(path, rows):
    with tarfile.open(path,"w:xz",format=tarfile.GNU_FORMAT) as f:
        for name, data in rows:
            r=tarfile.TarInfo(name)
            if data is None:
                r.type=tarfile.SYMTYPE;r.linkname="other";f.addfile(r)
            else:
                r.size=len(data);f.addfile(r, io.BytesIO(data))


def budget():return {"bytes":0,"entries":0,"notices":0,"path_bytes":0,"notice_metadata_bytes":0}


class IndexTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name).resolve()

    def test_archive_notice_bytes_links_duplicates_and_nested_unknown(self):
        path=self.root/"source.tar.xz"
        tar(path,[("./src/LICENSE",b"first"),("./src/LICENSE",b"second"),
                  ("./src/COPYING",None),("./vendor.tar.gz",b"nested"),
                  ("./.git/LICENSE",b"not source notice"),("./src/code.c",b"code")])
        b=budget();result=n.archive_notices(path,handoff.file_identity(path),b)
        self.assertEqual(result["duplicate_path_records"],1)
        self.assertEqual(result["nested_archive_records"],1)
        self.assertEqual(result["link_records"],1)
        self.assertEqual([row["sha256"] for row in result["candidate_notices"]],
                         [whole.sha(b"first"),whole.sha(b"second"),None])
        self.assertFalse(result["notice_inventory_complete"])
        self.assertEqual(b["entries"],6)

    def test_archive_identity_path_and_expansion_fences(self):
        path=self.root/"source.tar.xz";tar(path,[("../LICENSE",b"bad")])
        with self.assertRaisesRegex(ValueError,"path escaped"):
            n.archive_notices(path,handoff.file_identity(path),budget())
        with self.assertRaisesRegex(ValueError,"archive changed"):
            n.archive_notices(path,ident(b"wrong"),budget())
        tar(path,[("LICENSE",b"first")])
        with patch.object(n,"MAX_ARCHIVE_PATH_BYTES",2):
            with self.assertRaisesRegex(ValueError,"pathname memory cap"):
                n.archive_notices(path,handoff.file_identity(path),budget())
        with patch.object(n,"MAX_NOTICE_METADATA",2):
            with self.assertRaisesRegex(ValueError,"notice metadata budget"):
                n.archive_notices(path,handoff.file_identity(path),budget())
        with patch.object(n,"MAX_EXPANDED",512):
            with self.assertRaisesRegex(ValueError,"expansion cap"):
                n.archive_notices(path,handoff.file_identity(path),budget())

    def test_actual_map_load_and_ambiguous_member_remain_unresolved(self):
        key="/opt/ffbuild/lib/a.a"; value=ident(b"archive")
        entry={"path":"a.a","resolved_path":key,**value}
        mapped={"gnu_map_selected_archive_members":[{**entry,"member":"a.o","member_name_occurrences":2}],
                "gnu_map_load_records":[entry,{"path":"missing"}]}
        linker={"verified_pinned_ld":False}
        candidates=[{"ordinal":0,"header_offset":8,"payload_offset":68,"bytes":1,"sha256":"a"*64},
                    {"ordinal":1,"header_offset":70,"payload_offset":130,"bytes":1,"sha256":"b"*64}]
        value={"bytes":200,"sha256":"e"*64}
        mapped["gnu_map_selected_archive_members"][0].update(value)
        mapped["gnu_map_load_records"][0].update(value)
        supp={"schema":ae.SCHEMA,"archive_member_candidates":[{"path":"a.a","member":"a.o",
                 "archive_sha256":value["sha256"],"archive_bytes":200,"status":"ambiguous_all_candidates_retained",
                 "chosen_occurrence_proven":False,"candidates":candidates,"source_notice_mapping_status":"not_reviewed"}],
              "unresolved_or_synthetic_loads":ae.observed_synthetic(mapped,linker),"linker_identity":linker,
              "source_relink_requirements":ae.REQUIREMENTS,"actual_link_closure_verified":False,"release_authorized":False}
        row={"path":key,"domain":"opaque_ffbuild_prefix",**value}
        material={"materials":[{**row,"load_records":1,"selected_member_records":1}],
                  "unresolved_paths":[{"kind":"load","path":"missing"}]}
        ownership={"materials":[{**row,"status":"unresolved_custom_prefix_copy_scope","candidate_stage_ordinals":[0]}]}
        retained={"relink-inputs/opaque_ffbuild_prefix/lib/a.a":value}
        out=n.index_link_selections(retained,mapped,supp,material,ownership)
        self.assertEqual(out[0]["candidate_occurrences"],candidates)
        self.assertEqual(out[0]["status"],"unresolved_custom_prefix_copy_scope")
        self.assertFalse(out[0]["exact_selected_occurrence_verified"])
        self.assertEqual(out[2]["status"],"unresolved_link_path")
        with self.assertRaisesRegex(ValueError,"missing exact retained"):
            n.index_link_selections({},mapped,supp,material,ownership)
        with self.assertRaisesRegex(ValueError,"counts differ"):
            n.index_link_selections(retained,mapped,supp,{**material,"unresolved_paths":[]},ownership)

    def test_explicit_offline_root_for_direct_link_material(self):
        key="/work/producer/work/mpv/build/test.o"; value=ident(b"object")
        mapped={"gnu_map_selected_archive_members":[],"gnu_map_load_records":[{"path":"test.o","resolved_path":key,**value}]}
        supp=ae.make_supplement(mapped,{"verified_pinned_ld":False})
        row={"path":key,"domain":"direct_build",**value}
        material={"materials":[{**row,"load_records":1,"selected_member_records":0}],"unresolved_paths":[]}
        ownership={"materials":[{**row,"status":"unresolved_direct_build"}]}
        retained={"relink-inputs/direct_build/test.o":value}
        self.assertEqual(n.index_link_selections(retained,mapped,supp,material,ownership,offline=True)[0]["material_path"],key)
        with self.assertRaisesRegex(ValueError,"outside expected runtime root"):
            n.index_link_selections(retained,mapped,supp,material,ownership)

    def test_staged_review_covers_graph_archive_receipts_and_relink_bytes(self):
        self._staged_review(False)

    def test_staged_review_reverifies_same_run_root_copy_scope_witnesses(self):
        self._staged_review(True)

    def _staged_review(self, scope_enabled):
        original,recipes,sources=graph_fixture()
        if scope_enabled:
            original = original.replace("FROM base AS other", "FROM base AS mingw").replace("--from=other ", "--from=mingw ")
            original = original.replace("FROM base AS combine-layer\n", "FROM base AS combine-layer\nCOPY --link --from=mingw /opt/mingw/. /\n")
            original = original.replace("COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX\n",
                "COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX\nCOPY --link --from=combine-layer /opt/mingw/. /\n")
            graph_pin=patch.object(p,"ROOT_COPY_GRAPH_SHA256",whole.sha(original.encode()))
            graph_pin.start(); self.addCleanup(graph_pin.stop)
        archive=self.root/"actual.tar.xz"
        tar(archive,[("./COPYING",b"notice bytes"),("./src/a.c",b"source")])
        archive_id=handoff.file_identity(archive)
        sources=[{**row,**archive_id,"git_repositories":[],"observed_git_commit_tree_metadata_only":True,
                  "cargo_vendor":None,"pinned_submodule":None} for row in sources]
        plan=p.stage_plan(original,recipes,sources,RUN)
        product=ident(b"actual material")
        key="/opt/ffbuild/lib/a.a"
        empty={"files":{},"payload_bytes":0}
        filled={"files":{"lib/a.a":product},"payload_bytes":product["bytes"]}
        receipts=[]
        for i,d in enumerate(plan):
            before=filled if i==1 else empty
            after=filled if i in (0,1) else empty
            receipts.append({"schema":p.SCHEMA,"descriptor":d,"before":before,"after":after,
                             **p.delta(before,after),**p.NEGATIVE})
        package=self.root/"private-package";package.mkdir()
        root=package/"local-handoff";root.mkdir();r=handoff.Stage(root/"runtime")
        run={**RUN,"fresh_local_image_id":"sha256:"+"b"*64}
        def add(stage,name,data):
            handoff.bytes_member(stage,name,data)
        mapped={"gnu_map_selected_archive_members":[],
                "gnu_map_load_records":[{"path":"a.a","resolved_path":key,**product}]}
        supplement=ae.make_supplement(mapped,{"verified_pinned_ld":False})
        add(r,"review-evidence/link-input-intake.json",whole.canonical(mapped))
        add(r,"review-evidence/archive-member-intake.json",whole.canonical(supplement))
        add(r,"relink-inputs/opaque_ffbuild_prefix/lib/a.a",b"actual material")
        bin_sha=whole.sha(b"runtime bytes");adapter_sha="a"*64
        add(r,"out/runtime/libmpv-2.dll",b"runtime bytes")
        material={"runtime_binary_sha256":bin_sha,"materials":[{"path":key,"domain":"opaque_ffbuild_prefix",**product,
                               "load_records":1,"selected_member_records":0}],"unresolved_paths":[],
                  "post_test_resolved_input_bytes_match_link_observation":True,
                  "release_authorized":False, **{k:RUN[k] for k in ("recipe_revision","run_id","run_attempt")},
                  "link_input_intake_sha256":r.rows["review-evidence/link-input-intake.json"]["sha256"],
                  "candidate_archive_intake_sha256":r.rows["review-evidence/archive-member-intake.json"]["sha256"]}
        add(r,"out/build/link-material-preservation.json",whole.canonical(material))

        bound_digests={"producer_output_checksums_sha256":whole.sha(b"fixture checksum list"),
                       "candidate_manifest_sha256":whole.sha(b"fixture candidate manifest"),
                       "producer_link_intake_sha256":whole.sha(b"fixture link intake"),
                       "link_material_receipt_sha256":r.rows["out/build/link-material-preservation.json"]["sha256"]}
        r.receipt(handoff.RUNTIME_RECEIPT,{"schema":handoff.SCHEMA,"part":"runtime",**run,**handoff.NEGATIVE,
                 **bound_digests,
                 "runtime_binary_sha256":bin_sha,"all_observed_resolved_input_bytes_staged":True,"offline_adapter_sha256":adapter_sha,
                 })
        runtime_sha=handoff.file_identity(r.root/handoff.RUNTIME_RECEIPT)["sha256"]
        direct=handoff.Stage(root/"direct")
        add(direct,"blobs/direct-input",b"actual direct input")
        direct.receipt(handoff.DIRECT_INPUT_RECEIPT,{"schema":handoff.SCHEMA,"part":"direct-input",**run,**handoff.NEGATIVE,
                   "runtime_stage_sha256":runtime_sha,"offline_adapter_sha256":adapter_sha,
                   "all_observed_retained_input_bytes_staged":True,"retained_partition_count":len(handoff.profile.PARTITIONS)})
        direct_sha=handoff.file_identity(direct.root/handoff.DIRECT_INPUT_RECEIPT)["sha256"]
        g=handoff.Stage(root/"graph")
        add(g,"original-graph.Dockerfile",original.encode())
        tracked=self.root/"tracked.tar"
        from test_whole_stage_provenance import SCRIPT
        with tarfile.open(tracked,"w",format=tarfile.PAX_FORMAT,pax_headers={"comment":whole.COMMIT}) as ar:
            for recipe in recipes:
                m=tarfile.TarInfo("ffbuild-recipe/"+recipe);m.size=len(SCRIPT);ar.addfile(m,io.BytesIO(SCRIPT))
        add(g,"recipe/original-upstream-recipe.tar",tracked.read_bytes())
        for d in plan:
            from test_whole_stage_provenance import SCRIPT
            add(g,"recipe/"+d["recipe"],SCRIPT)
            if d["source"] is None:continue
            name=d["source"]["archive"]
            row=next(r for r in sources if r["cache_archive"]==name)
            add(g,"source-cache/"+name,archive.read_bytes())
            add(g,"source-cache/rillframe-meta-"+name.removesuffix(".tar.xz")+".json",
                whole.canonical({k:v for k,v in row.items() if k not in ("cache_archive","bytes","sha256")}))
        for name,value in zip(("base-prefix.json","prefix-before.json","prefix-after.json"),
                              (index({}),index({"lib/a.a":b"actual material"}),index({"lib/a.a":b"actual material"}))):
            add(g,"prefix-inventory/"+name,whole.canonical(value))
        from whole_stage_observer import SCHEMA, receipt_name, scope_name, collect_receipts, review_observation
        context={"schema":SCHEMA,**RUN,**p.NEGATIVE,"stage_count":len(plan),
                 "stage_plan_sha256":p.canonical_sha(plan),"pinned_generated_graph_sha256":"a"*64,
                 "instrumented_graph_sha256":"b"*64,"module_index_sha256":"c"*64}
        for d,receipt in zip(plan,receipts):
            add(g,"stage-observer/receipts/"+receipt_name(d),whole.canonical(receipt))
        scopes=None
        if scope_enabled:
            scopes=[]; desc=plan[0]
            for i,(source,dest,operation) in enumerate(p.ROOT_COPY_OPERATIONS):
                scope={"schema":p.ROOT_COPY_SCOPE_SCHEMA,"operation_index":i,"source_stage":source,"destination_stage":dest,
                       "operation":operation,"source_root":"/","copy_source":"/opt/mingw/.","copy_destination":"/",
                       "descriptor_sha256":p.canonical_sha(desc),"module_index_sha256":context["module_index_sha256"],
                       **{k:desc[k] for k in ("recipe_revision","run_id","run_attempt","candidate_version","original_graph_sha256")},
                       "shape":{"source_opt":"directory","source_mingw":"directory","overlay_opt":"absent","overlay_ffbuild":"unknown",
                                "overlay_root_markers":False,"overlay_opt_markers":None},"prefix_disjoint":True}
                scopes.append(scope); add(g,"stage-observer/receipts/"+scope_name(i),whole.canonical(scope))
        actual,collection=collect_receipts(g.root/"stage-observer/receipts",plan,context)
        self.assertEqual(actual,receipts)
        summary,resolution=review_observation(plan,actual,context,collection,run["fresh_local_image_id"],bin_sha,
          whole.canonical(material),*(whole.read(g.root/"prefix-inventory"/name) for name in
                                      ("base-prefix.json","prefix-before.json","prefix-after.json")))
        for name,value in (("context.json",context),("stage-plan.json",plan),("collection.json",collection),
                           ("resolution.json",resolution),("summary.json",summary)):
            add(g,"stage-observer/"+name,whole.canonical(value))
        observer_sha=p.canonical_sha(summary)
        graph=g.receipt(handoff.FINAL_RECEIPT,{"schema":handoff.SCHEMA,"part":"graph",**run,**handoff.NEGATIVE,
                  "direct_input_stage_sha256":direct_sha,"stage_observation_summary_sha256":observer_sha,
                  "runtime_binary_sha256":bin_sha,"runtime_stage_sha256":handoff.file_identity(r.root/handoff.RUNTIME_RECEIPT)["sha256"],
                  "selected_graph_source_archives":len(sources),"effective_graph_recipe_files":len(recipes),
                  "upstream_recipe_commit":whole.COMMIT,"original_recipe_archive_sha256":g.rows["recipe/original-upstream-recipe.tar"]["sha256"]})
        result=n.review(root,run,plan,receipts,root_copy_scopes=scopes,module_sha=context["module_index_sha256"])
        if scope_enabled:
            self.assertEqual(collection["root_copy_scope_receipts"],scopes)
            self.assertEqual(summary["observed_disjoint_root_copy_count"],2)
            self.assertEqual(summary["root_copy_scope_receipts_sha256"],p.canonical_sha(scopes))
            self.assertEqual(resolution["unverified_prefix_copy_operations"],[])
            self.assertEqual(result["ownership"],resolution)
            self.assertNotIn("custom_prefix_copy_scope_unresolved",result["review_scope"])
        self.assertEqual(result["ownership"]["materials"][0]["candidate_stage_ordinals"],[0])
        self.assertEqual(result["link_selections"][0]["status"],"unique_observed_stage_output")
        self.assertEqual(result["observed_source_archives"]["0"]["source_observation"]["candidate_notices"][0]["sha256"],
                         whole.sha(b"notice bytes"))
        self.assertTrue(all(result[k] is False for k in handoff.NEGATIVE))
        from test_whole_candidate_handoff import ENV
        env={**ENV,"GITHUB_SHA":RUN["recipe_revision"],"GITHUB_RUN_ID":str(RUN["run_id"]),
             "RILLFRAME_CANDIDATE_VERSION":RUN["candidate_version"]}
        local={"schema":handoff.SCHEMA,**run,**handoff.NEGATIVE,"status":"LOCAL_OBSERVED_BYTES_ONLY",
            "runtime_binary_sha256":bin_sha,"runtime_stage_sha256":runtime_sha,
            "graph_stage_sha256":handoff.file_identity(g.root/handoff.FINAL_RECEIPT)["sha256"],
            "direct_input_stage_sha256":direct_sha,"direct_input_member_bytes":direct.total,
            "runtime_build_network_none":True,"member_bytes":r.total+g.total+direct.total,
            "runtime_members":len(r.rows),"graph_members":len(g.rows),"bytes_uploaded":False,
            "runtime_direct_source_acquisition_network_isolated":False,"base_toolchain_full_source_verified":False}
        whole.write(root/"local-handoff.json",local)
        checked=handoff.review_direct_stage(root,local,env=env)
        reported=checked["source_notice_index_review"]
        self.assertEqual(reported["stage_count"],len(plan))
        self.assertEqual(reported["source_archive_count"],len(sources))
        self.assertEqual(reported["per_stage_counts"][0]["notice_named_regular_count"],1)
        self.assertEqual(reported["source_notice_correspondence_unproven_material_count"],1)
        self.assertEqual(reported["source_notice_index_sha256"],handoff.file_identity(root.parent/"source-notice-index.json")["sha256"])
        self.assertTrue(all(reported[k] is False for k in handoff.NEGATIVE))
        self.assertNotIn("COPYING",whole.canonical(reported).decode())
        self.assertNotIn("/opt/ffbuild",whole.canonical(reported).decode())
        self.assertNotIn("source-notice-index.json",handoff.members(root))
        with self.assertRaises(FileExistsError):
            handoff.review_direct_stage(root,local,env=env)
        # Later review must read the original retained index, not regenerate it
        # in place or trust a matching inventory supplied alongside the bytes.
        import whole_private_handoff_verify as private
        raw_index=package/"source-notice-index.json"
        raw_index_bytes=raw_index.read_bytes()
        raw_index_state=handoff.state(raw_index)
        metadata=self.root/"original-ci.json"
        meta={"schema":"rillframe-windows-whole-fresh-prefix-review-v1",**run,
            "status":"ACTUAL_WHOLE_PREFIX_AND_RUNTIME_QUARANTINE_METADATA_ONLY",
            **{k:False for k in private.NEGATIVE_METADATA},
            "runtime_build_network_none":True,"variant_build_run_network_none":True,
            "actual_runtime_binary":r.rows["out/runtime/libmpv-2.dll"],**bound_digests,
            "local_stage_inventory_review":checked,"local_observed_byte_stage":local,
            "stage_ownership_observation":summary}
        whole.write(metadata,meta)
        original_sha=whole.sha(metadata.read_bytes())
        before={name:handoff.state(package/name) for name in handoff.members(package)}
        independent=private.verify(package,metadata,original_sha)
        self.assertEqual(independent["status"],"ORIGINAL_RETAINED_BYTES_AND_LOCATORS_REVERIFIED_ONLY")
        self.assertTrue(all(independent[k] is False for k in handoff.NEGATIVE))
        self.assertFalse(independent["transfer_performed"])
        # The synthetic root-copy graph requires an in-process patched pin.
        # Independently exercise the real CLI with the unpatched ordinary fixture.
        if not scope_enabled:
            import subprocess
            import sys
            cli=subprocess.run([sys.executable,"-B",str(Path(private.__file__).resolve()),
                                "--package",str(package),"--metadata",str(metadata),
                                "--metadata-sha256",original_sha],capture_output=True)
            self.assertEqual(cli.returncode,0,cli.stderr.decode(errors="replace"))
            self.assertEqual(cli.stdout,whole.canonical(independent))
        self.assertEqual(before,{name:handoff.state(package/name) for name in handoff.members(package)})
        self.assertEqual(handoff.state(raw_index),raw_index_state)
        self.assertEqual(raw_index.read_bytes(),raw_index_bytes)
        with self.assertRaisesRegex(ValueError,"original CI metadata digest mismatch"):
            private.verify(package,metadata,"0"*64)
        # Correctly hashed but incomplete/tampered package still fails.
        raw_index.write_bytes(b"altered retained index")
        with self.assertRaisesRegex(ValueError,"original CI raw index identity mismatch"):
            private.verify(package,metadata,original_sha)
        # Even a self-consistent replacement index and replacement metadata
        # digest cannot change the independently recomputed locator inventory.
        wrong_review={**checked,"source_notice_index_review":{
            **reported,"source_notice_index_bytes":len(b"altered retained index"),
            "source_notice_index_sha256":whole.sha(b"altered retained index")}}
        metadata.write_bytes(whole.canonical({**meta,"local_stage_inventory_review":wrong_review}))
        with self.assertRaisesRegex(ValueError,"source index retained bytes differ"):
            private.verify(package,metadata,whole.sha(metadata.read_bytes()))
        self.assertEqual(raw_index.read_bytes(),b"altered retained index")
        metadata.write_bytes(whole.canonical(meta))
        raw_index.write_bytes(raw_index_bytes)
        # A missing original index is not generated during independent review.
        raw_index.unlink()
        with self.assertRaisesRegex(ValueError,"private intake package membership"):
            private.verify(package,metadata,original_sha)
        self.assertFalse(raw_index.exists())
        raw_index.write_bytes(raw_index_bytes)
        surprise=package/"unexpected-file"
        surprise.write_bytes(b"junk")
        with self.assertRaisesRegex(ValueError,"private intake package membership"):
            private.verify(package,metadata,original_sha)
        surprise.unlink()
        # Changed metadata cannot be accepted merely because source bytes match.
        wrong_meta={**meta,"actual_runtime_binary":{"bytes":1,"sha256":"1"*64}}
        metadata.write_bytes(whole.canonical(wrong_meta))
        with self.assertRaisesRegex(ValueError,"original CI runtime evidence mismatch"):
            private.verify(package,metadata,whole.sha(metadata.read_bytes()))
        metadata.write_bytes(whole.canonical(meta))
        wrong_plan=[{**d,"stage_alias":"other-owner"} if i==0 else d for i,d in enumerate(plan)]
        with self.assertRaisesRegex(ValueError,"canonical original graph plan differs"):
            n.review(root,run,wrong_plan,receipts)
        with self.assertRaisesRegex(ValueError,"canonical original graph plan differs"):
            n.review(root,run,plan[:-1],receipts[:-1])
        (g.root/"source-cache"/sources[0]["cache_archive"]).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"staged member digest mismatch"):
            private.verify(package,metadata,original_sha)
        with self.assertRaisesRegex(ValueError,"staged member digest mismatch"):
            n.review(root,run,plan,receipts)

if __name__=="__main__":unittest.main()
