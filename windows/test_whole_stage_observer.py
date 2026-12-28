from pathlib import Path, PurePosixPath
import shutil
import tempfile
import unittest
from unittest.mock import patch

import fresh_whole_prefix as whole
import whole_stage_observer as observer
import whole_stage_provenance as p
from test_whole_stage_provenance import graph_fixture, RUN, SOURCE, SCRIPT, ident, index, material


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.root = Path(self.tmp.name).resolve()
        self.original, self.recipes, self.sources = graph_fixture()
        self.generated = whole.graph(self.original)[0]
        self.producer = self.root/"producer"; self.producer.mkdir(); (self.producer/"windows").mkdir()
        self.upstream = self.root/"upstream"; self.upstream.mkdir()
        for target in (self.producer, self.upstream):
            self.git(target, "init", "-q"); self.git(target, "config", "core.autocrlf", "false")
            self.git(target, "config", "user.name", "Fixture"); self.git(target, "config", "user.email", "fixture@example.invalid")
            self.git(target, "config", "commit.gpgsign", "false")
        for module in observer.MODULES:
            (self.producer/"windows"/module).write_bytes(("# fixture "+module+"\n").encode("ascii"))
        (self.upstream/"source.txt").write_bytes(b"upstream fixture\n")
        for path in observer.PATCH_STAGES.values():
            root = self.upstream/path; root.mkdir(parents=True); (root/"fixture.patch").write_bytes(b"patch content\n")
        for target in (self.producer, self.upstream):
            self.git(target, "add", "."); self.git(target, "commit", "-qm", "fixture")
        self.revision = self.git(self.producer, "rev-parse", "HEAD").decode().strip()
        self.upstream_revision = self.git(self.upstream, "rev-parse", "HEAD").decode().strip()
        self.run = {**RUN, "recipe_revision": self.revision}
        self.pin_patch = patch.object(whole, "COMMIT", self.upstream_revision); self.pin_patch.start()
        self.addCleanup(self.pin_patch.stop)
        cache = self.upstream/".cache/downloads"; cache.mkdir(parents=True)
        for row in self.sources:
            (cache/row["cache_archive"]).write_bytes(SOURCE)
            receipt = {k:v for k,v in row.items() if k not in ("cache_archive", "bytes", "sha256")}
            (cache/("rillframe-meta-"+row["cache_archive"].removesuffix(".tar.xz")+".json")).write_bytes(whole.canonical(receipt))
        self.recipe = self.root/"stage.sh"; self.recipe.write_bytes(SCRIPT)
        self.before = self.root/"before"; self.receipts = self.root/"receipts"

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, root, *args):
        return whole.cmd(["git", "-c", "core.hooksPath="+str(self.root/"not-a-hook-dir"), "-C", str(root), *args], capture=True)

    def prepare(self):
        return observer.prepare_context(self.upstream, self.producer, self.original, self.generated,
                                        self.recipes, self.sources, self.run)

    def env(self, desc):
        return {"TARGET": "win64", "VARIANT": "lgpl", "FFBUILD_TOOLCHAIN": "x86_64-w64-mingw32",
                "FFBUILD_PREFIX": "/opt/ffbuild", "FFBUILD_DESTDIR": "/opt/ffdest", "FFBUILD_DESTPREFIX": observer.DESTPREFIX,
                "SELF": desc["recipe"], "STAGENAME": PurePosixPath(desc["recipe"]).stem}

    def phase(self, phase, desc, fact, before_sha=None):
        context = self.upstream/observer.CONTEXT
        s = desc["source"]; cache = self.upstream/".cache/downloads"/s["archive"] if s else None
        acquisition = context/"stages"/(observer.ordinal_name(desc)+"-acquisition.json") if s else None
        prefix = self.root/"observed-prefix"/desc["stage_alias"]
        return observer.guest_phase(phase, desc, p.canonical_sha(desc), fact["module_index_sha256"], prefix, self.recipe,
                                    cache, acquisition, context/"modules", self.before, self.receipts, self.env(desc), before_sha,
                                    self.upstream/desc["observed_patch_tree"]["path"] if desc["observed_patch_tree"] else None)

    def test_exact_graph_transformation_and_frozen_context(self):
        graph, plan, fact = self.prepare()
        self.assertEqual(graph.count(" run_stage /stage.sh"), self.generated.count(" run_stage /stage.sh"))
        self.assertEqual(graph.count("RILLFRAME_STAGE_BEFORE=\"$("), len(plan))
        self.assertEqual(graph.count('"$RILLFRAME_STAGE_BEFORE"'), len(plan))
        self.assertEqual(graph.count("dst="+observer.ACQUISITION_MOUNT), len(self.sources))
        self.assertEqual(graph.count("dst="+observer.DESCRIPTOR_MOUNT), len(plan))
        for line in self.generated.splitlines():
            if "dst=/stage.sh" not in line:
                self.assertIn(line, graph.splitlines())
        original_lines = self.generated.splitlines()
        final = [i for i, line in enumerate(original_lines) if line.startswith("FROM ") and " AS " not in line][0]
        final_start = original_lines[final]
        graph_lines = graph.splitlines()
        bundle_start = graph_lines.index(f"FROM scratch AS {observer.RECEIPT_BUNDLE}")
        final_index = graph_lines.index(final_start)
        names = sorted({desc["stage_alias"] for desc in plan})
        self.assertEqual(graph_lines[bundle_start+1:final_index], [
            f"COPY --link --from={alias} {observer.RECEIPT_ROOT}/{alias}/ {observer.RECEIPT_ROOT}/{alias}/" for alias in names])
        final_copy = f"COPY --from={observer.RECEIPT_BUNDLE} {observer.RECEIPT_ROOT}/ {observer.RECEIPT_ROOT}/"
        self.assertEqual(graph_lines[final_index:], original_lines[final:] + [final_copy])
        self.assertEqual(graph.count(final_copy), 1)
        for alias in names:
            self.assertEqual(graph.count(f"COPY --link --from={alias} {observer.RECEIPT_ROOT}/{alias}/ {observer.RECEIPT_ROOT}/{alias}/"), 1)
        self.assertEqual(fact["instrumented_graph_sha256"], whole.sha(graph.encode()))
        self.assertEqual(fact["stage_plan_sha256"], p.canonical_sha(plan))
        self.assertTrue(all(fact[k] is False for k in p.NEGATIVE))
        observer.verify_context(self.upstream, fact)
        ctx = self.upstream/observer.CONTEXT
        (ctx/"stages/000.json").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "context member changed"):
            observer.verify_context(self.upstream, fact)

    def test_large_graph_keeps_three_original_final_copy_roles_and_environment(self):
        original, recipes, sources = graph_fixture()
        # Same 71 disjoint alias directories as the hosted 0.5.7 graph.
        stages = []
        combine = []
        for index in range(68):
            alias = f"synthetic{index:02d}"
            recipe = f"scripts.d/50-{alias}.sh"
            recipes[recipe] = {"git_blob": whole.git_blob(SCRIPT), "sha256": whole.sha(SCRIPT)}
            stages.extend([f"FROM base AS {alias}", f"RUN --mount=src={recipe},dst=/stage.sh run_stage /stage.sh"])
            combine.append(f"COPY --link --from={alias} $FFBUILD_DESTPREFIX/. $FFBUILD_PREFIX")
        final = ["FROM base", "COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX",
                 "COPY --link --from=combine-layer /opt/mingw/. /", "COPY --link --from=other /opt/glslc /usr/bin/glslc",
                 "ENV \\", '    FF_CONFIGURE="--enable-synthetic" \\', '    FF_CFLAGS="-O2"']
        original = original.replace("FROM base AS combine-layer\n", "\n".join(stages + ["FROM base AS combine-layer"] + combine)+"\n")
        original = original.replace("FROM base\nCOPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX\n", "\n".join(final)+"\n")
        plan = p.stage_plan(original, recipes, sources, self.run)
        for desc in plan:
            desc["observed_patch_tree"] = None
        graph = observer.instrument(original, whole.graph(original)[0], plan, "b"*64).splitlines()
        begin = graph.index(f"FROM scratch AS {observer.RECEIPT_BUNDLE}")
        end = graph.index("FROM base")
        names = sorted({desc["stage_alias"] for desc in plan})
        self.assertEqual(len(names), 71)
        self.assertEqual(graph[begin+1:end], [f"COPY --link --from={name} {observer.RECEIPT_ROOT}/{name}/ {observer.RECEIPT_ROOT}/{name}/" for name in names])
        self.assertEqual(graph[end:], final + [f"COPY --from={observer.RECEIPT_BUNDLE} {observer.RECEIPT_ROOT}/ {observer.RECEIPT_ROOT}/"])
        self.assertEqual(sum(line.startswith("COPY ") for line in graph[end:]), 4)
        self.assertTrue(all("COPY --link --from=combine-layer /opt/mingw/. /" in desc["unverified_prefix_copy_operations"] for desc in plan))

    def test_exact_two_root_copy_witnesses_are_bound_to_the_actual_ordered_source_stage(self):
        self.original = self.original.replace("FROM base AS other", "FROM base AS mingw").replace("--from=other ", "--from=mingw ")
        self.original = self.original.replace("FROM base AS combine-layer\n", "FROM base AS combine-layer\nCOPY --link --from=mingw /opt/mingw/. /\n")
        self.original = self.original.replace("COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX\n",
            "COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX\nCOPY --link --from=combine-layer /opt/mingw/. /\n")
        # A root copy in an ordinary dependency stage is not either final-scope
        # operation and must not get a false witness or confuse the ordering.
        self.original = self.original.replace("FROM base AS missing-source\n","FROM base AS missing-source\nCOPY --link --from=mingw /opt/mingw/. /\n")
        self.generated=whole.graph(self.original)[0]
        graph_pin=patch.object(p,"ROOT_COPY_GRAPH_SHA256",whole.sha(self.original.encode()))
        graph_pin.start(); self.addCleanup(graph_pin.stop)
        graph,plan,fact=self.prepare(); lines=graph.splitlines()
        observed=[line for line in lines if " root-copy-scope " in line]
        self.assertEqual(len(observed),2)
        for i,source in enumerate(("mingw","combine-layer")):
            witness=observed[i]; pos=lines.index(witness)
            self.assertIn(f"--mount=type=bind,from={source},source=/,target=/rillframe-root-copy-source",witness)
            self.assertTrue(witness.endswith(f"root-copy-scope {i} {p.canonical_sha(plan[0])} {fact['module_index_sha256']}"))
            self.assertEqual(lines[pos-1],f"FROM base AS {observer.ROOT_COPY_RECEIPT_DIRS[i]}")
        final_index=lines.index("FROM base"); bundle_index=lines.index(f"FROM scratch AS {observer.RECEIPT_BUNDLE}")
        self.assertTrue(all(lines.index(w)<bundle_index<final_index for w in observed))
        for scope in observer.ROOT_COPY_RECEIPT_DIRS:
            self.assertIn(f"COPY --link --from={scope} /rillframe-stage-receipts/{scope}/ /rillframe-stage-receipts/{scope}/",lines)
        original_final=self.generated.splitlines()[self.generated.splitlines().index("FROM base"):]
        original_copy="COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX"
        owned_copy="COPY --link --chown=0:0 --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX"
        self.assertEqual(original_final.count(original_copy),1)
        self.assertEqual(lines[final_index:], [owned_copy if line==original_copy else line for line in original_final]+[f"COPY --from={observer.RECEIPT_BUNDLE} {observer.RECEIPT_ROOT}/ {observer.RECEIPT_ROOT}/"])
        self.assertEqual(graph.count("--chown=0:0"),1)
        self.assertEqual(sum(x.startswith("COPY ") for x in lines[final_index:]),3)
        for desc in plan:
            digest=self.phase("before",desc,fact); root=self.root/"observed-prefix"/desc["stage_alias"]
            (root/"lib").mkdir(parents=True,exist_ok=True); (root/"lib/one.a").write_bytes(str(desc["ordinal"]).encode())
            self.phase("after",desc,fact,digest)
        with self.assertRaisesRegex(ValueError,"membership differs"):
            observer.collect_receipts(self.receipts,plan,fact)
        source=self.root/"copy-source"; (source/"opt/mingw/bin").mkdir(parents=True)
        with patch.object(observer.os,"listxattr",create=True,return_value=[]):
            scopes=[observer.root_copy_scope_receipt(i,plan[0],fact["module_index_sha256"],source,self.upstream/observer.CONTEXT/"modules") for i in range(2)]
        for i,scope in enumerate(scopes):
            path=self.receipts/observer.scope_name(i); path.parent.mkdir(parents=True); whole.write(path,scope)
        receipts,collection=observer.collect_receipts(self.receipts,plan,fact)
        self.assertEqual(len(receipts),len(plan))
        self.assertEqual(collection["root_copy_scope_receipts"],scopes)
        self.assertEqual(len(collection["stage_receipt_members"]),len(plan)+2)
        self.assertEqual(observer.final_inventory(self.receipts)["members"],collection["stage_receipt_members"])
        wrong=dict(scopes[1],descriptor_sha256="0"*64)
        (self.receipts/observer.scope_name(1)).write_bytes(whole.canonical(wrong))
        with self.assertRaisesRegex(ValueError,"root copy scope receipt identity"):
            observer.collect_receipts(self.receipts,plan,fact)

    def test_unreviewed_graph_root_copies_never_enable_scope_witnesses(self):
        known=self.original.replace("FROM base AS other","FROM base AS mingw").replace("--from=other ","--from=mingw ")
        known=known.replace("FROM base AS combine-layer\n","FROM base AS combine-layer\nCOPY --link --from=mingw /opt/mingw/. /\n")
        known=known.replace("COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX\n",
            "COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX\nCOPY --link --from=combine-layer /opt/mingw/. /\n")
        known+='ENV FF_CONFIGURE="--fixture"\n'
        with patch.object(p,"ROOT_COPY_GRAPH_SHA256",whole.sha(known.encode())):
            for original in (known,known.replace("FROM base AS combine-layer\n","FROM base AS combine-layer\nRUN touch /opt/ffbuild/extra.a\n"),
                             known.replace("FF_CONFIGURE=","FFBUILD_PREFIX=")):
                plan=p.stage_plan(original,self.recipes,self.sources,self.run)
                for desc in plan: desc["observed_patch_tree"]=None
                graph=observer.instrument(original,whole.graph(original)[0],plan,"a"*64)
                self.assertEqual(graph.count(" root-copy-scope "),2 if original==known else 0)
                self.assertEqual(graph.count("--chown=0:0"),1 if original==known else 0)
                self.assertEqual(len(observer.expected_receipt_names(plan)),len(plan)+(2 if original==known else 0))

    def test_reviewed_prefix_copy_shape_cannot_be_missing_duplicated_or_forged(self):
        known=self.original.replace("FROM base AS other","FROM base AS mingw").replace("--from=other ","--from=mingw ")
        known=known.replace("FROM base AS combine-layer\n","FROM base AS combine-layer\nCOPY --link --from=mingw /opt/mingw/. /\n")
        prefix="COPY --link --from=combine-layer $FFBUILD_PREFIX/. $FFBUILD_PREFIX\n"
        known=known.replace(prefix,prefix+"COPY --link --from=combine-layer /opt/mingw/. /\n")
        missing=known.replace(prefix,"")
        with patch.object(p,"ROOT_COPY_GRAPH_SHA256",whole.sha(missing.encode())):
            with self.assertRaisesRegex(ValueError,"incomplete ordered stage coverage"):
                p.stage_plan(missing,self.recipes,self.sources,self.run)
        duplicate=known.replace(prefix,prefix*2)
        # Even a purported reviewed pin cannot authorize two final COPYs.
        with patch.object(p,"ROOT_COPY_GRAPH_SHA256",whole.sha(duplicate.encode())):
            plan=p.stage_plan(duplicate,self.recipes,self.sources,self.run)
            for desc in plan:desc["observed_patch_tree"]=None
            with self.assertRaisesRegex(ValueError,"final prefix ownership copy count"):
                observer.instrument(duplicate,whole.graph(duplicate)[0],plan,"a"*64)
        with patch.object(p,"ROOT_COPY_GRAPH_SHA256",whole.sha(known.encode())):
            plan=p.stage_plan(known,self.recipes,self.sources,self.run)
            altered=known+'ENV FF_CONFIGURE="--fixture"\n'
            with self.assertRaisesRegex(ValueError,"requires exact reviewed graph"):
                observer.instrument(altered,whole.graph(altered)[0],plan,"a"*64)

    def test_scope_observation_checks_only_relevant_ancestors_prefix_and_markers(self):
        source=self.root/"overlay-source"; overlay=source/"opt/mingw"; overlay.mkdir(parents=True)
        with patch.object(observer.os,"listxattr",create=True,return_value=[]):
            def disjoint():return p.root_scope_is_disjoint(observer.observe_root_copy_shape(source))
            self.assertTrue(disjoint()); (overlay/".wh.bin").write_bytes(b"")
            self.assertTrue(disjoint()) # unrelated whiteout cannot replace /opt/ffbuild
            (overlay/".wh.opt").write_bytes(b"");self.assertFalse(disjoint());(overlay/".wh.opt").unlink()
            (overlay/"opt").mkdir();self.assertTrue(disjoint())
            (overlay/"opt/.wh.ffbuild").write_bytes(b"");self.assertFalse(disjoint());(overlay/"opt/.wh.ffbuild").unlink()
            (overlay/"opt/.wh..wh..opq").write_bytes(b"");self.assertFalse(disjoint());(overlay/"opt/.wh..wh..opq").unlink()
            (overlay/"opt/ffbuild").mkdir();self.assertFalse(disjoint());(overlay/"opt/ffbuild").rmdir()
            (overlay/"opt").rmdir();(overlay/"opt").write_bytes(b"not a directory");self.assertFalse(disjoint());(overlay/"opt").unlink()
        with patch.object(observer.os,"listxattr",create=True,return_value=["trusted.overlay.opaque"]):
            self.assertFalse(p.root_scope_is_disjoint(observer.observe_root_copy_shape(source)))
        with patch.object(observer.os,"listxattr",create=True,side_effect=OSError):
            self.assertFalse(p.root_scope_is_disjoint(observer.observe_root_copy_shape(source)))

    def test_fixed_whole_source_mount_must_be_readonly_unshadowed(self):
        base=b"1 0 0:1 / / rw - overlay overlay rw\n"
        mount=b"2 1 0:2 / /rillframe-root-copy-source ro - ext4 /dev/vda rw\n"
        observer.verify_root_copy_mountinfo(base+mount)
        for bad in (base,base+mount.replace(b" ro -",b" rw -"),base+mount+mount,
                    base+mount+b"3 2 0:3 / /rillframe-root-copy-source/opt ro - tmpfs tmpfs rw\n"):
            with self.assertRaisesRegex(ValueError,"root copy source mount"):
                observer.verify_root_copy_mountinfo(bad)

    def test_receipt_bundle_reserved_alias_is_case_insensitive(self):
        original = self.original.replace("FROM base AS combine-layer", f"FROM base AS {observer.RECEIPT_BUNDLE.upper()}\nFROM base AS combine-layer")
        generated = whole.graph(original)[0]
        plan = p.stage_plan(original, self.recipes, self.sources, self.run)
        with self.assertRaisesRegex(ValueError, "observer names collide"):
            observer.instrument(original, generated, plan, "b"*64)

    def test_unsupported_invocation_refuses_before_writing_context(self):
        original = self.original.replace(" run_stage /stage.sh", " run_stage /stage.sh arbitrary-extra", 1)
        generated = whole.graph(original)[0]
        with self.assertRaisesRegex(ValueError, "unsupported original stage invocation"):
            observer.prepare_context(self.upstream, self.producer, original, generated, self.recipes, self.sources, self.run)
        self.assertFalse((self.upstream/observer.CONTEXT).exists())

    def test_untracked_producer_material_refused(self):
        (self.producer/"windows/whole_stage_observer.py").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "differs from producer commit"):
            self.prepare()
        self.assertFalse((self.upstream/observer.CONTEXT).exists())

    def test_context_aggregate_cap_enforced_before_copy(self):
        with patch.object(observer, "MAX_CONTEXT_BYTES", 120), self.assertRaisesRegex(ValueError, "context aggregate cap"):
            self.prepare()
        # A rejected staging attempt cannot exceed the bound even before the
        # final complete-context verifier runs.
        root = self.upstream/observer.CONTEXT
        self.assertLessEqual(sum(path.stat().st_size for path in root.rglob("*") if path.is_file()), 120)

    def test_exact_upstream_patch_mount_and_real_patch_bytes_verified(self):
        # The pinned graph has two explicit extra patch mount forms; model one
        # without inventing a generic patch mount syntax or new acquisition.
        before = "scripts.d/50-other.sh"; after = "scripts.d/50-aom.sh"
        self.recipes[after] = self.recipes.pop(before)
        row = next(r for r in self.sources if r["stage"] == "50-other")
        old = row["cache_archive"]; row["stage"] = "50-aom"; row["cache_archive"] = old.replace("50-other", "50-aom")
        cache = self.upstream/".cache/downloads"
        (cache/row["cache_archive"]).write_bytes(SOURCE)
        (cache/("rillframe-meta-"+row["cache_archive"].removesuffix(".tar.xz")+".json")).write_bytes(
            whole.canonical({k:v for k,v in row.items() if k not in ("cache_archive", "bytes", "sha256")}))
        self.original = self.original.replace(before, after).replace(old+",dst=/cache.tar.xz run_stage",
          row["cache_archive"]+",dst=/cache.tar.xz --mount=src=patches/aom,dst=/patches run_stage")
        self.generated = whole.graph(self.original)[0]
        graph, plan, fact = self.prepare(); desc = next(d for d in plan if d["recipe"] == after)
        self.assertIn("--mount=src=patches/aom,dst=/patches", graph)
        self.assertEqual(desc["observed_patch_tree"]["members"]["fixture.patch"]["sha256"], whole.sha(b"patch content\n"))
        before_sha = self.phase("before", desc, fact)
        (self.upstream/"patches/aom/fixture.patch").write_bytes(b"changed patch")
        with self.assertRaisesRegex(ValueError, "mounted stage patch changed"):
            self.phase("after", desc, fact, before_sha)

    def test_observed_stage_receipts_and_final_collection(self):
        _, plan, fact = self.prepare()
        for desc in plan:
            before_sha = self.phase("before", desc, fact)
            prefix = self.root/"observed-prefix"/desc["stage_alias"]/"lib"; prefix.mkdir(parents=True, exist_ok=True)
            child = prefix/"one.a"; child.write_bytes(f"stage {desc['ordinal']}".encode())
            self.phase("after", desc, fact, before_sha)
        receipts, summary = observer.collect_receipts(self.receipts, plan, fact)
        self.assertEqual(len(receipts), len(plan))
        self.assertEqual(summary["stage_plan_sha256"], p.canonical_sha(plan))
        self.assertTrue(all(summary[k] is False for k in p.NEGATIVE))
        self.assertEqual(receipts[1]["before"]["files"]["lib/one.a"], ident(b"stage 0"))
        self.assertEqual(receipts[1]["added_or_changed"]["lib/one.a"], ident(b"stage 1"))
        self.assertFalse(any(self.before.rglob("*.json")))
        (self.receipts/"unexpected.json").write_bytes(b"{}\n")
        with self.assertRaisesRegex(ValueError, "membership differs"):
            observer.collect_receipts(self.receipts, plan, fact)

    def test_actual_image_copy_contract_and_bounded_resolution(self):
        _,plan,fact=self.prepare()
        for desc in plan:
            digest=self.phase("before",desc,fact)
            d=self.root/"observed-prefix"/desc["stage_alias"]/"lib"
            d.mkdir(parents=True,exist_ok=True);(d/"one.a").write_bytes(f"stage {desc['ordinal']}".encode())
            self.phase("after",desc,fact,digest)
        inventory=observer.final_inventory(self.receipts)
        image="sha256:"+"a"*64;cid="b"*64;dest=self.root/"copyout"
        info={"Id":cid,"Image":image,"HostConfig":{"NetworkMode":"none","ReadonlyRootfs":True,"CapDrop":["ALL"],"Privileged":False,
               "SecurityOpt":["no-new-privileges"],"LogConfig":{"Type":"none"},"PublishAllPorts":False,"IpcMode":"private","PidsLimit":64,"PidMode":""},
              "Config":{"Entrypoint":["/usr/bin/python3"],"User":"0:0","WorkingDir":"/","Cmd":["-B","-E","-s",observer.MODULE_MOUNT+"/whole_stage_observer.py","inventory-final",fact["module_index_sha256"],fact["recipe_revision"]]},
              "Mounts":[{"Source":str(self.upstream/observer.CONTEXT/"modules"),"Destination":observer.MODULE_MOUNT,"RW":False,"Type":"bind","Propagation":"rprivate"}],
              "State":{"Running":False,"ExitCode":0,"Status":"created"}}
        calls=[]
        def docker(args,**kwargs):
            calls.append(args)
            if args[1]=="create":
                self.assertIn("--network",args);self.assertIn("--read-only",args);self.assertIn(image,args)
                return (cid+"\n").encode()
            if args[1]=="inspect":return whole.canonical([info])
            if args[1]=="start":return whole.canonical(inventory)
            if args[1]=="cp":shutil.copytree(self.receipts,dest);return b""
            if args[1]=="rm":return b""
            self.fail(args)
        with patch.object(whole,"cmd",side_effect=docker):
            receipts,collected=observer.collect_image(self.upstream,image,plan,fact,dest)
        self.assertEqual([a[1] for a in calls],["create","inspect","start","inspect","cp","rm"])
        self.assertEqual(collected["stage_receipt_members"],inventory["members"])
        runtime_sha="c"*64
        observed_material={**self.run,"runtime_binary_sha256":runtime_sha,"post_test_resolved_input_bytes_match_link_observation":True,
                           "release_authorized":False,"materials":[material("/opt/ffbuild/lib/one.a",b"stage 2")]}
        base=index({});before=index({"lib/one.a":b"stage 2"})
        raws=[whole.canonical(v) for v in (observed_material,base,before,before)]
        summary,resolved=observer.review_observation(plan,receipts,fact,collected,image,runtime_sha,*raws)
        self.assertEqual(summary["material_status_counts"],{"unique_observed_stage_output":1})
        self.assertEqual(summary["resolution_sha256"],p.canonical_sha(resolved))
        self.assertFalse(summary["raw_bytes_uploaded"])
        self.assertNotIn("materials",summary)
        for key in p.NEGATIVE:self.assertFalse(summary[key])
        with self.assertRaises(ValueError):observer.review_observation(plan,receipts,fact,collected,image,"d"*64,*raws)
        # No copy is attempted if the bounded reader returns an unexpected member.
        dest=self.root/"copyout-bad";calls.clear();inventory["members"].pop(next(iter(inventory["members"])))
        with patch.object(whole,"cmd",side_effect=docker),self.assertRaisesRegex(ValueError,"exact membership"):
            observer.collect_image(self.upstream,image,plan,fact,dest)
        self.assertNotIn("cp",[a[1] for a in calls]);self.assertFalse(dest.exists())

    def test_before_receipt_hash_and_module_index_checked(self):
        _, plan, fact = self.prepare(); desc = plan[0]
        before_sha = self.phase("before", desc, fact)
        (self.before/observer.receipt_name(desc)).write_bytes(b"{}\n")
        with self.assertRaisesRegex(ValueError, "before receipt changed"):
            self.phase("after", desc, fact, before_sha)
        self.assertFalse(self.receipts.exists())
        (self.upstream/observer.CONTEXT/"modules/whole_stage_observer.py").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "observer module changed"):
            self.phase("before", plan[1], fact)


if __name__ == "__main__":
    unittest.main()
