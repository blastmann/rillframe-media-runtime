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
        original,recipes,sources=graph_fixture()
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
        root=self.root/"handoff";root.mkdir();r=handoff.Stage(root/"runtime")
        run={**RUN,"fresh_local_image_id":"sha256:"+"b"*64}
        def add(stage,name,data):
            handoff.bytes_member(stage,name,data)
        mapped={"gnu_map_selected_archive_members":[],
                "gnu_map_load_records":[{"path":"a.a","resolved_path":key,**product}]}
        supplement=ae.make_supplement(mapped,{"verified_pinned_ld":False})
        add(r,"review-evidence/link-input-intake.json",whole.canonical(mapped))
        add(r,"review-evidence/archive-member-intake.json",whole.canonical(supplement))
        add(r,"relink-inputs/opaque_ffbuild_prefix/lib/a.a",b"actual material")
        material={"materials":[{"path":key,"domain":"opaque_ffbuild_prefix",**product,
                               "load_records":1,"selected_member_records":0}],"unresolved_paths":[],
                  "post_test_resolved_input_bytes_match_link_observation":True,
                  "release_authorized":False, **{k:RUN[k] for k in ("recipe_revision","run_id","run_attempt")},
                  "link_input_intake_sha256":r.rows["review-evidence/link-input-intake.json"]["sha256"],
                  "candidate_archive_intake_sha256":r.rows["review-evidence/archive-member-intake.json"]["sha256"]}
        add(r,"out/build/link-material-preservation.json",whole.canonical(material))
        bin_sha="a"*64
        r.receipt(handoff.RUNTIME_RECEIPT,{"schema":handoff.SCHEMA,"part":"runtime",**run,**handoff.NEGATIVE,
                 "runtime_binary_sha256":bin_sha,"all_observed_resolved_input_bytes_staged":True,
                 "link_material_receipt_sha256":r.rows["out/build/link-material-preservation.json"]["sha256"]})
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
        g.receipt(handoff.FINAL_RECEIPT,{"schema":handoff.SCHEMA,"part":"graph",**run,**handoff.NEGATIVE,
                  "runtime_binary_sha256":bin_sha,"runtime_stage_sha256":handoff.file_identity(r.root/handoff.RUNTIME_RECEIPT)["sha256"],
                  "selected_graph_source_archives":len(sources),"effective_graph_recipe_files":len(recipes),
                  "upstream_recipe_commit":whole.COMMIT,"original_recipe_archive_sha256":g.rows["recipe/original-upstream-recipe.tar"]["sha256"]})
        result=n.review(root,run,plan,receipts)
        self.assertEqual(result["ownership"]["materials"][0]["candidate_stage_ordinals"],[0])
        self.assertEqual(result["link_selections"][0]["status"],"unique_observed_stage_output")
        self.assertEqual(result["observed_source_archives"]["0"]["source_observation"]["candidate_notices"][0]["sha256"],
                         whole.sha(b"notice bytes"))
        self.assertTrue(all(result[k] is False for k in handoff.NEGATIVE))
        wrong_plan=[{**d,"stage_alias":"other-owner"} if i==0 else d for i,d in enumerate(plan)]
        with self.assertRaisesRegex(ValueError,"canonical original graph plan differs"):
            n.review(root,run,wrong_plan,receipts)
        with self.assertRaisesRegex(ValueError,"canonical original graph plan differs"):
            n.review(root,run,plan[:-1],receipts[:-1])
        (g.root/"source-cache"/sources[0]["cache_archive"]).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"staged member digest mismatch"):
            n.review(root,run,plan,receipts)

if __name__=="__main__":unittest.main()
