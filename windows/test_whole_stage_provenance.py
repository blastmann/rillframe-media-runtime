import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import fresh_whole_prefix as whole
import whole_stage_provenance as p


RUN = {"recipe_revision": "4"*40, "run_id": 9876, "run_attempt": 1, "candidate_version": "0.5.9"}
SOURCE = b"actual cache fixture"
COMMAND = "3"*64
SCRIPT = b"#!/bin/sh\ntrue\n"


def graph_fixture():
    # Two substages within alias 'group', another independently installed
    # stage, then one cache-less stage. No fixture calls Docker or Git.
    stages = [("group", "scripts.d/50-group/10-first.sh", True),
              ("group", "scripts.d/50-group/20-second.sh", True),
              ("other", "scripts.d/50-other.sh", True),
              ("missing-source", "scripts.d/50-missing-source.sh", False)]
    lines = [f"FROM {whole.OLD_BASE} AS base"]
    recipes = {}; sources = []; previous = None
    for alias, recipe, has_source in stages:
        if alias != previous:
            lines.append(f"FROM base AS {alias}"); previous = alias
        name = Path(recipe).stem
        source = f"{name}_{COMMAND}.tar.xz"
        line = f"RUN --mount=src={recipe},dst=/stage.sh"
        if has_source:
            line += f" --mount=src=.cache/downloads/{source},dst=/cache.tar.xz"
            sources.append({"stage": name, "download_command_sha256": COMMAND,
                            "cache_archive": source, "bytes": len(SOURCE), "sha256": whole.sha(SOURCE),
                            "complete_source_verified": False})
        lines.append(line + " run_stage /stage.sh")
        recipes[recipe] = {"git_blob": whole.git_blob(SCRIPT), "sha256": whole.sha(SCRIPT)}
    lines.append("FROM base AS combine-layer")
    for alias in ("group", "other", "missing-source"):
        lines.append(f"COPY --link --from={alias} $FFBUILD_DESTPREFIX/. $FFBUILD_PREFIX")
    lines.extend(["FROM base", "COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX"])
    return "\n".join(lines)+"\n", recipes, sources


def ident(raw):
    return {"bytes": len(raw), "sha256": whole.sha(raw)}


def index(raw):
    return {"files": {k:{"kind": "file", **ident(v)} for k,v in raw.items()}}


def material(path, raw, domain="opaque_ffbuild_prefix"):
    return {"domain": domain, "path": path, **ident(raw)}


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.original, self.recipes, self.sources = graph_fixture()
        self.plan = p.stage_plan(self.original, self.recipes, self.sources, RUN)
        self.recipe = self.root/"stage.sh"; self.recipe.write_bytes(SCRIPT)
        self.archive = self.root/"cache.tar.xz"; self.archive.write_bytes(SOURCE)
        self.prefix = self.root/"destprefix"

    def tearDown(self):
        self.tmp.cleanup()

    def source_evidence(self, i):
        source = self.plan[i]["source"]
        if source is None:
            return None, None
        meta = next(row for row in self.sources if row["cache_archive"] == source["archive"])
        receipt = self.root/f"receipt-{i}.json"
        receipt.write_bytes(whole.canonical({k:v for k,v in meta.items() if k not in ("cache_archive", "bytes", "sha256")}))
        return self.archive, receipt

    def put(self, name, value):
        child = self.prefix/name; child.parent.mkdir(parents=True, exist_ok=True); child.write_bytes(value)

    def observe(self, ordinal, additions, removed=()):
        a, receipt = self.source_evidence(ordinal); desc = self.plan[ordinal]
        start = p.before_stage(desc, self.prefix, self.recipe, a, receipt)
        for name in removed:
            (self.prefix/name).unlink()
        for name, value in additions.items():
            self.put(name, value)
        return p.after_stage(desc, self.prefix, self.recipe, start, a, receipt)

    def test_exact_stage_inputs_and_real_snapshots(self):
        first = self.observe(0, {"lib/one.a": b"one", "lib/delete.obj": b"gone", "include/x.h": b"header"})
        self.assertEqual(first["before"], {"files": {}, "payload_bytes": 0})
        self.assertEqual(first["added_or_changed"], {"lib/one.a": ident(b"one"), "lib/delete.obj": ident(b"gone")})
        second = self.observe(1, {"lib/one.a": b"new", "lib/two.a": b"two"}, removed=("lib/delete.obj",))
        self.assertEqual(second["removed"], ["lib/delete.obj"])
        self.assertEqual(second["added_or_changed"], {"lib/one.a": ident(b"new"), "lib/two.a": ident(b"two")})
        a, receipt = self.source_evidence(1)
        self.archive.write_bytes(b"different archive")
        with self.assertRaisesRegex(ValueError, "cache bytes"):
            p.before_stage(self.plan[1], self.prefix, self.recipe, a, receipt)
        self.archive.write_bytes(SOURCE)
        receipt.write_bytes(b"{}\n")
        with self.assertRaisesRegex(ValueError, "receipt differs"):
            p.before_stage(self.plan[1], self.prefix, self.recipe, a, receipt)
        self.recipe.write_bytes(b"different recipe")
        with self.assertRaisesRegex(ValueError, "stage recipe"):
            p.before_stage(self.plan[1], self.prefix, self.recipe, a, receipt)

    def test_after_stage_rechecks_source_and_before_binding(self):
        a, receipt = self.source_evidence(0)
        before = p.before_stage(self.plan[0], self.prefix, self.recipe, a, receipt)
        self.put("lib/created.a", b"new")
        bad = {**before, "descriptor_sha256": "0"*64}
        with self.assertRaisesRegex(ValueError, "before identity"):
            p.after_stage(self.plan[0], self.prefix, self.recipe, bad, a, receipt)
        self.archive.write_bytes(b"modified")
        with self.assertRaisesRegex(ValueError, "cache bytes"):
            p.after_stage(self.plan[0], self.prefix, self.recipe, before, a, receipt)

    def test_canonical_receipt_loading(self):
        path = self.root/"canonical.json"
        path.write_bytes(whole.canonical({"a": 1})); self.assertEqual(p.load(path), {"a": 1})
        path.write_bytes(b'{"a": 1, "a": 1}\n')
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            p.load(path)
        path.write_bytes(b'{"a": 1}\n')
        with self.assertRaisesRegex(ValueError, "noncanonical receipt"):
            p.load(path)

    def test_stage_snapshot_never_follows_aliases(self):
        self.put("lib/ordinary.a", b"ordinary")
        outside = self.root/"outside"; outside.mkdir(); (outside/"secret.a").write_bytes(b"outside")
        try:
            (self.prefix/"linked-dir").symlink_to(outside, target_is_directory=True)
            (self.prefix/"lib/linked-file.a").symlink_to(outside/"secret.a")
        except OSError as e:
            self.skipTest(f"test environment lacks symlink capability: {e.winerror if hasattr(e,'winerror') else e.errno}")
        self.assertEqual(p.snapshot(self.prefix), {"files": {"lib/ordinary.a": ident(b"ordinary")}, "payload_bytes": 8})

    def test_source_mount_association_and_coverage(self):
        self.assertEqual([d["stage_alias"] for d in self.plan], ["group", "group", "other", "missing-source"])
        self.assertIsNone(self.plan[3]["source"])
        with self.assertRaises(ValueError):
            p.stage_plan(self.original, self.recipes, self.sources[:-1], RUN)
        bad = self.original.replace(f"10-first_{COMMAND}.tar.xz", f"20-second_{COMMAND}.tar.xz")
        with self.assertRaises(ValueError):
            p.stage_plan(bad, self.recipes, self.sources, RUN)
        with self.assertRaises(ValueError):
            p.stage_plan(self.original, self.recipes, self.sources, {**RUN, "run_attempt": 2})
        untracked_alias = self.original.replace("FROM base AS combine-layer", "FROM base AS ghost\nFROM base AS combine-layer\nCOPY --link --from=ghost $FFBUILD_DESTPREFIX/. $FFBUILD_PREFIX")
        with self.assertRaisesRegex(ValueError, "incomplete ordered stage coverage"):
            p.stage_plan(untracked_alias, self.recipes, self.sources, RUN)

    def test_no_canonical_final_copy_is_not_a_stage_owner(self):
        self.original = self.original.replace("COPY --link --from=other $FFBUILD_DESTPREFIX/. $FFBUILD_PREFIX\n", "")
        self.plan = p.stage_plan(self.original, self.recipes, self.sources, RUN)
        self.assertFalse(self.plan[2]["canonical_final_prefix_copy"])
        receipts = self.build_receipts(); result = p.resolve(self.plan, receipts, *self.material_inputs())
        row = next(row for row in result["materials"] if row["path"].endswith("lib/collision.a"))
        self.assertEqual(row["status"], "unique_observed_stage_output")
        self.assertEqual(row["candidate_stage_ordinals"], [0])

    def test_custom_prefix_copy_scope_preserved_without_false_unique(self):
        original = self.original.replace("FROM base AS combine-layer", "FROM base AS combine-layer\nCOPY --link --from=other /opt/glslc /usr/bin/glslc")
        self.original = original; self.plan = p.stage_plan(original, self.recipes, self.sources, RUN)
        self.assertEqual(self.plan[0]["unverified_prefix_copy_operations"], [])
        copy_into_root = "COPY --link --from=other /opt/mingw/. /"
        self.original = original.replace("FROM base AS combine-layer", "FROM base AS combine-layer\n" + copy_into_root)
        self.plan = p.stage_plan(self.original, self.recipes, self.sources, RUN)
        self.assertEqual(self.plan[0]["unverified_prefix_copy_operations"], [copy_into_root])
        result = p.resolve(self.plan, self.build_receipts(), *self.material_inputs())
        by_path = {r["path"]:r for r in result["materials"]}
        self.assertEqual(result["unverified_prefix_copy_operations"], [copy_into_root])
        self.assertEqual(by_path["/opt/ffbuild/lib/one.a"]["status"], "unresolved_custom_prefix_copy_scope")
        self.assertEqual(by_path["/opt/ffbuild/lib/one.a"]["observed_status_before_custom_copy_boundary"], "unique_observed_stage_output")
        self.assertEqual(by_path["/opt/ffbuild/lib/base.a"]["status"], "unresolved_custom_prefix_copy_scope")
        self.assertEqual(by_path["/opt/ffbuild/lib/base.a"]["observed_status_before_custom_copy_boundary"], "base_inherited")
        self.assertEqual(by_path["/opt/ffbuild/lib/new.a"]["status"], "runtime_overlay_added_or_changed")

    def test_both_exact_root_copy_scopes_required_to_admit_observed_stage_owner(self):
        self.original = self.original.replace("FROM base AS other", "FROM base AS mingw").replace("--from=other ", "--from=mingw ")
        self.original = self.original.replace("FROM base AS combine-layer\n", "FROM base AS combine-layer\nCOPY --link --from=mingw /opt/mingw/. /\n")
        self.original = self.original.replace("COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX\n",
            "COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX\nCOPY --link --from=combine-layer /opt/mingw/. /\n")
        self.original += 'ENV \\\n    FF_CONFIGURE="--fixture" \\\n    FF_CFLAGS="" \\\n    FF_CXXFLAGS="" \\\n    FF_LDFLAGS="" \\\n    FF_LDEXEFLAGS="" \\\n    FF_LIBS=""\n'
        graph_pin=patch.object(p, 'ROOT_COPY_GRAPH_SHA256', whole.sha(self.original.encode()))
        graph_pin.start(); self.addCleanup(graph_pin.stop)
        self.plan = p.stage_plan(self.original,self.recipes,self.sources,RUN)
        receipts=self.build_receipts(); values=self.material_inputs(); desc=self.plan[0]; module="f"*64
        shape={"source_opt":"directory","source_mingw":"directory","overlay_opt":"directory","overlay_ffbuild":"absent",
               "overlay_root_markers":False,"overlay_opt_markers":False}
        scopes=[]
        for i,(source,dest,operation) in enumerate(p.ROOT_COPY_OPERATIONS):
            scopes.append({"schema":p.ROOT_COPY_SCOPE_SCHEMA,"operation_index":i,"source_stage":source,"destination_stage":dest,
                           "operation":operation,"source_root":"/","copy_source":"/opt/mingw/.","copy_destination":"/",
                           "descriptor_sha256":p.canonical_sha(desc),"module_index_sha256":module,
                           **{k:desc[k] for k in ("recipe_revision","run_id","run_attempt","candidate_version","original_graph_sha256")},
                           "shape":dict(shape),"prefix_disjoint":True})
        old=p.resolve(self.plan,receipts,*values)
        row=lambda result:next(x for x in result["materials"] if x["path"]=="/opt/ffbuild/lib/one.a")
        self.assertEqual(row(old)["status"],"unresolved_custom_prefix_copy_scope")
        passed=p.resolve(self.plan,receipts,*values,root_copy_scopes=scopes,module_sha=module)
        self.assertEqual(row(passed)["status"],"unique_observed_stage_output")
        self.assertEqual(passed["observed_disjoint_root_copy_count"],2)
        self.assertEqual(passed["root_copy_scope_receipts_sha256"],p.canonical_sha(scopes))
        self.assertEqual(passed["original_unverified_prefix_copy_operations"],[x[2] for x in p.ROOT_COPY_OPERATIONS])
        self.assertEqual(passed["unverified_prefix_copy_operations"],[])
        self.assertTrue(all(passed[k] is False for k in p.NEGATIVE))
        scopes[1]["shape"]["overlay_ffbuild"]="directory"; scopes[1]["prefix_disjoint"]=False
        unresolved=p.resolve(self.plan,receipts,*values,root_copy_scopes=scopes,module_sha=module)
        self.assertEqual(row(unresolved)["status"],"unresolved_custom_prefix_copy_scope")
        self.assertEqual(unresolved["unverified_prefix_copy_operations"],[p.ROOT_COPY_OPERATIONS[1][2]])
        self.assertEqual(unresolved["observed_disjoint_root_copy_count"],1)
        for bad in ([scopes[0]],list(reversed(scopes)),[dict(scopes[0],run_id=RUN["run_id"]+1),scopes[1]],
                    [scopes[0],dict(scopes[1],prefix_disjoint=True)],[dict(scopes[0],source_stage="other"),scopes[1]]):
            with self.assertRaisesRegex(ValueError,"root copy scope"):
                p.resolve(self.plan,receipts,*values,root_copy_scopes=bad,module_sha=module)

    def test_root_copy_scope_rejects_unreviewed_mutating_graph(self):
        known = self.original.replace("FROM base AS other", "FROM base AS mingw").replace("--from=other ", "--from=mingw ")
        known = known.replace("FROM base AS combine-layer\n", "FROM base AS combine-layer\nCOPY --link --from=mingw /opt/mingw/. /\n")
        known = known.replace("COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX\n",
                              "COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX\nCOPY --link --from=combine-layer /opt/mingw/. /\n")
        known += 'ENV \\\n    FF_CONFIGURE="--fixture" \\\n    FF_CFLAGS="" \\\n    FF_CXXFLAGS="" \\\n    FF_LDFLAGS="" \\\n    FF_LDEXEFLAGS="" \\\n    FF_LIBS=""\n'
        with patch.object(p, "ROOT_COPY_GRAPH_SHA256", whole.sha(known.encode())):
            self.assertTrue(p.root_copy_scope_supported(p.stage_plan(known,self.recipes,self.sources,RUN)))
            for bad in (known.replace("FROM base AS combine-layer\n","FROM base AS combine-layer\nRUN rm -rf /opt/ffbuild\n"),
                        known + "RUN rm -rf /opt/ffbuild\n",
                        known.replace("FF_CONFIGURE=","FFBUILD_PREFIX="),
                        known.replace("FROM base AS combine-layer\n","FROM base AS combine-layer\nENV FFBUILD_DESTPREFIX=/wrong\n")):
                with self.subTest(graph=whole.sha(bad.encode())):
                    plan=p.stage_plan(bad,self.recipes,self.sources,RUN)
                    self.assertEqual(plan[0]["unverified_prefix_copy_operations"],[x[2] for x in p.ROOT_COPY_OPERATIONS])
                    self.assertFalse(p.root_copy_scope_supported(plan))
                    with self.assertRaisesRegex(ValueError,"unsupported root copy scope"):
                        p.validate_root_copy_scopes(plan,[{},{}],"f"*64)

    def build_receipts(self):
        first = self.observe(0, {"lib/one.a": b"one", "lib/changed.a": b"before", "lib/deleted.o": b"deleted",
                                 "lib/collision.a": b"same", "lib/baseequal.a": b"baseequal"})
        second = self.observe(1, {"lib/changed.a": b"after", "lib/two.a": b"two"}, removed=("lib/deleted.o",))
        self.prefix = self.root/"other"
        third = self.observe(2, {"lib/collision.a": b"same"})
        self.prefix = self.root/"missing-source"
        fourth = self.observe(3, {"lib/nosource.a": b"nosource"})
        return [first, second, third, fourth]

    def material_inputs(self):
        observed = {"lib/one.a": b"one", "lib/changed.a": b"after", "lib/two.a": b"two",
                    "lib/collision.a": b"same", "lib/baseequal.a": b"baseequal", "lib/base.a": b"base",
                    "lib/nosource.a": b"nosource", "lib/unmatched.a": b"unmatched"}
        post = {**observed, "lib/changed.a": b"runtime replacement", "lib/new.a": b"runtime new"}
        m = {**RUN, "post_test_resolved_input_bytes_match_link_observation": True, "release_authorized": False,
             "materials": [material("/opt/ffbuild/"+k,v) for k,v in post.items()] + [
                 material("/opt/ct-ng/lib/gcc/libgcc.a", b"gcc", "cross_toolchain"),
                 material("/workspace/producer/work/mpv/build/mpv.o", b"mpv", "direct_build")]}
        base = {"lib/base.a": b"base", "lib/baseequal.a": b"baseequal"}
        return index(base), index(observed), index(post), m

    def test_full_mapping_does_not_claim_source_or_release(self):
        receipts = self.build_receipts(); args = self.material_inputs()
        result = p.resolve(self.plan, receipts, *args)
        by_path = {r["path"]:r for r in result["materials"]}
        self.assertEqual(by_path["/opt/ffbuild/lib/one.a"]["candidate_stage_ordinals"], [0])
        self.assertEqual(by_path["/opt/ffbuild/lib/two.a"]["candidate_stage_ordinals"], [1])
        self.assertEqual(by_path["/opt/ffbuild/lib/collision.a"]["status"], "ambiguous_stage_owner")
        self.assertEqual(by_path["/opt/ffbuild/lib/collision.a"]["candidate_stage_ordinals"], [0,2])
        self.assertEqual(by_path["/opt/ffbuild/lib/baseequal.a"]["status"], "base_equal_stage_owner_ambiguous")
        self.assertEqual(by_path["/opt/ffbuild/lib/base.a"]["status"], "base_inherited")
        self.assertEqual(by_path["/opt/ffbuild/lib/nosource.a"]["status"], "stage_output_without_acquired_source")
        self.assertEqual(by_path["/opt/ffbuild/lib/unmatched.a"]["status"], "unmatched_stage_owner")
        self.assertEqual(by_path["/opt/ffbuild/lib/changed.a"]["status"], "runtime_overlay_added_or_changed")
        self.assertEqual(by_path["/opt/ffbuild/lib/new.a"]["status"], "runtime_overlay_added_or_changed")
        self.assertEqual(by_path["/opt/ct-ng/lib/gcc/libgcc.a"]["status"], "unresolved_cross_toolchain")
        self.assertEqual(by_path["/workspace/producer/work/mpv/build/mpv.o"]["status"], "unresolved_direct_build")
        self.assertTrue(all(result[k] is False for k in p.NEGATIVE))

    def test_group_overwrite_removal_and_gap_never_preserves_stale_owner(self):
        receipts = self.build_receipts(); groups, snapshots = p.validate_receipts(self.plan, receipts)
        self.assertNotIn("lib/deleted.o", groups["group"])
        self.assertEqual(groups["group"]["lib/changed.a"][1]["ordinal"], 1)
        # Model an unobserved between-substage replacement. This can't inherit
        # the earlier stage's ownership even when the next build leaves it alone.
        revised = copy.deepcopy(receipts)
        for phase in ("before", "after"):
            snap = revised[1][phase]; snap["files"]["lib/one.a"] = ident(b"external")
            snap["payload_bytes"] = sum(row["bytes"] for row in snap["files"].values())
        revised[1].update(p.delta(revised[1]["before"], revised[1]["after"]))
        groups, snapshots = p.validate_receipts(self.plan, revised)
        self.assertNotIn("lib/one.a", groups["group"])
        self.assertEqual(snapshots["group"]["lib/one.a"], ident(b"external"))

    def test_unobserved_matching_alias_prevents_false_unique_owner(self):
        receipts = self.build_receipts()
        # Prefix begins with this file in two independent aliases. The first
        # alias's owner was observed; the other leaves identical preexisting
        # bytes untouched. A unique ownership result would be unsound.
        revised = copy.deepcopy(receipts)
        for phase in ("before", "after"):
            snap = revised[2][phase]; snap["files"]["lib/one.a"] = ident(b"one")
            snap["payload_bytes"] += len(b"one")
        revised[2].update(p.delta(revised[2]["before"], revised[2]["after"]))
        result = p.resolve(self.plan, revised, *self.material_inputs())
        row = next(row for row in result["materials"] if row["path"].endswith("lib/one.a"))
        self.assertEqual(row["status"], "ambiguous_stage_owner")
        self.assertEqual(row["candidate_stage_ordinals"], [0])
        self.assertEqual(row["unobserved_matching_aliases"], ["other"])

        # Remove the first owner's evidence by making its file appear before
        # its first observed stage; both final aliases now have unknown owners.
        snap = revised[0]["before"]; snap["files"]["lib/one.a"] = ident(b"one")
        snap["payload_bytes"] += len(b"one")
        revised[0].update(p.delta(revised[0]["before"], revised[0]["after"]))
        result = p.resolve(self.plan, revised, *self.material_inputs())
        row = next(row for row in result["materials"] if row["path"].endswith("lib/one.a"))
        self.assertEqual(row["status"], "unresolved_unobserved_alias_owner")
        self.assertEqual(row["candidate_stage_ordinals"], [])
        self.assertEqual(row["unobserved_matching_aliases"], ["group", "other"])

        # Base-equal bytes still have an unobserved canonical copied alias,
        # which means byte equality alone cannot identify inheritance.
        for phase in ("before", "after"):
            snap = revised[2][phase]; snap["files"]["lib/base.a"] = ident(b"base")
            snap["payload_bytes"] += len(b"base")
        revised[2].update(p.delta(revised[2]["before"], revised[2]["after"]))
        result = p.resolve(self.plan, revised, *self.material_inputs())
        row = next(row for row in result["materials"] if row["path"].endswith("lib/base.a"))
        self.assertEqual(row["status"], "base_equal_stage_owner_ambiguous")
        self.assertEqual(row["unobserved_matching_aliases"], ["other"])

    def test_unobserved_group_gap_collides_with_other_observed_owner(self):
        receipts = self.build_receipts(); revised = copy.deepcopy(receipts)
        # Add a byte-identical preexisting output between two group sub-stages
        # that was not present in the prior snapshot; another alias owns it.
        for phase in ("before", "after"):
            snap = revised[1][phase]
            snap["files"]["lib/collision.a"] = ident(b"other")
            snap["payload_bytes"] = sum(row["bytes"] for row in snap["files"].values())
        revised[1].update(p.delta(revised[1]["before"], revised[1]["after"]))
        # Other alias actually produced the new byte value, but group has an
        # indistinguishable unknown preexisting copy from an unobserved gap.
        snap = revised[2]["after"]; snap["files"]["lib/collision.a"] = ident(b"other"); snap["payload_bytes"] = len(b"other")
        revised[2].update(p.delta(revised[2]["before"], revised[2]["after"]))
        args = self.material_inputs()
        for idx in (1, 2):
            args[idx]["files"]["lib/collision.a"] = {"kind": "file", **ident(b"other")}
        args[3]["materials"] = [material(r["path"], b"other") if r["path"].endswith("lib/collision.a") else r for r in args[3]["materials"]]
        result = p.resolve(self.plan, revised, *args)
        row = next(row for row in result["materials"] if row["path"].endswith("lib/collision.a"))
        self.assertEqual(row["status"], "ambiguous_stage_owner")
        self.assertEqual(row["candidate_stage_ordinals"], [2])
        self.assertEqual(row["unobserved_matching_aliases"], ["group"])

    def test_missing_or_mismatched_receipts_declined(self):
        receipts = self.build_receipts(); args = self.material_inputs()
        with self.assertRaisesRegex(ValueError, "receipt count"):
            p.resolve(self.plan, receipts[:-1], *args)
        bad = copy.deepcopy(receipts); bad[0]["added_or_changed"] = {}
        with self.assertRaisesRegex(ValueError, "stage delta"):
            p.resolve(self.plan, bad, *args)
        bad = copy.deepcopy(receipts); bad[0]["descriptor"]["run_id"] += 1
        with self.assertRaisesRegex(ValueError, "descriptor identity"):
            p.resolve(self.plan, bad, *args)
        bad = copy.deepcopy(args); bad[2]["files"]["lib/one.a"]["sha256"] = "0"*64
        with self.assertRaisesRegex(ValueError, "actual prefix material differs"):
            p.resolve(self.plan, receipts, *bad)
        bad = copy.deepcopy(args); bad[3]["run_id"] += 1
        with self.assertRaisesRegex(ValueError, "unverified material receipt"):
            p.resolve(self.plan, receipts, *bad)


if __name__ == "__main__":
    unittest.main()
