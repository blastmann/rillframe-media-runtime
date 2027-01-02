import hashlib
import json
from pathlib import Path
import shutil
import os
import stat
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import fresh_whole_prefix as p


class Fixtures(unittest.TestCase):
    def test_producer_base_matches_reviewed_immutable_candidate_lock(self):
        lock=json.loads(Path(__file__).with_name("base-image-candidate-lock.json").read_bytes())
        self.assertEqual(lock["schema"],"windows-base-oci-candidate-v1")
        self.assertEqual(p.BASE,lock["source"]+"@"+lock["manifest"])
        self.assertEqual(p.BASE_INDEX,lock["index"])
        self.assertEqual(p.BASE_CONFIG,lock["config"])
        self.assertEqual(p.ACQUISITION_BASE,"ghcr.io/ffmpeg-builds/ffmpeg-builds/base@sha256:8f47eef24882ca2f3ebcf2bd3d7cdb056a642ee99e21304cf0ae2e5add906d96")
        self.assertEqual(p.ACQUISITION_CONFIG,"sha256:a6d5b99b09f22994cf39bdc2190df982c5951df3edd927beae95f98c9378036d")

    def test_lcms2_lgpl_profile_only_disables_gpl_acceleration_plugins(self):
        raw=Path(__file__).with_name("lcms2_ffbuild_recipe.sh").read_bytes().replace(b"\r\n",b"\n")
        self.assertEqual(p.git_blob(raw),p.LCMS2_RECIPE_BLOB)
        effective=p.lcms2_lgpl_recipe(raw)
        self.assertEqual(p.sha(effective),p.LCMS2_LGPL_RECIPE_SHA)
        self.assertEqual(effective,raw.replace(b"-Dfastfloat=true",b"-Dfastfloat=false").replace(b"-Dthreaded=true",b"-Dthreaded=false"))
        self.assertIn(b"echo --enable-lcms2",effective)
        with self.assertRaisesRegex(ValueError,"upstream recipe identity"):
            p.lcms2_lgpl_recipe(raw+b"\n")

    def test_lcms2_core_and_link_guards_require_core_reject_plugin_inputs(self):
        core={"kind":"file"}; files={"lib/liblcms2.a":core,"include/lcms2.h":core}
        p.require_lcms2_core_only({"files":files})
        p.require_no_lcms2_plugin_link({"materials":[{"path":"/opt/ffbuild/lib/liblcms2.a"}],"unresolved_paths":[]})
        with self.assertRaisesRegex(ValueError,"core missing"):
            p.require_lcms2_core_only({"files":{}})
        for plugin in ("lib/liblcms2_fast_float.a","include/lcms2_threaded.h","lib/LCMS2-fastfloat.dll"):
            with self.subTest(plugin=plugin), self.assertRaisesRegex(ValueError,"GPL lcms2 plugin"):
                p.require_lcms2_core_only({"files":{**files, plugin:core}})
            for key in ("materials","unresolved_paths"):
                evidence={"materials":[],"unresolved_paths":[]}; evidence[key].append({"path":plugin})
                with self.subTest(key=key,plugin=plugin), self.assertRaisesRegex(ValueError,"actual linked input"):
                    p.require_no_lcms2_plugin_link(evidence)

    def test_graph_pins_only_external_base_and_selected_archives(self):
        src=(f"FROM {p.OLD_BASE} AS base-layer\nFROM base-layer AS zlib\n"
             "RUN --mount=src=scripts.d/00-zlib.sh,dst=/stage.sh --mount=src=.cache/downloads/zlib_"+("a"*64)+".tar.xz,dst=/cache.tar.xz run_stage /stage.sh\nFROM base-layer\n")
        graph,caches,recipes=p.graph(src)
        self.assertIn(p.BASE,graph)
        self.assertEqual(caches,[("zlib","a"*64)])
        self.assertEqual(recipes,["scripts.d/00-zlib.sh"])
        for bad in (src.replace("FROM base-layer\n","FROM evil:latest\n"),src.replace("zlib_"+("a"*64),"../bad"),src.replace(" FROM","FROM").replace("FROM base-layer\n","FROM "+p.OLD_BASE+" AS other\n")):
            with self.assertRaises(ValueError):p.graph(bad)

    def test_exact_material_match_and_changed_or_added_runtime_input(self):
        h=hashlib.sha256(b"x").hexdigest();f={"kind":"file","bytes":1,"sha256":h}
        before={"files":{"lib/libz.a":f}};after={"files":{"lib/libz.a":f,"lib/libavcodec.a":f}}
        m={"post_test_resolved_input_bytes_match_link_observation":True,"release_authorized":False,
           "materials":[{"domain":"opaque_ffbuild_prefix","path":"/opt/ffbuild/lib/libz.a","bytes":1,"sha256":h},
                        {"domain":"opaque_ffbuild_prefix","path":"/opt/ffbuild/lib/libavcodec.a","bytes":1,"sha256":h}]}
        r=p.bind_prefix(before,after,m)
        self.assertEqual(r["fresh_prefix_matching_materials"],1)
        self.assertEqual(r["runtime_added_or_changed_materials"],1)
        self.assertFalse(r["actual_link_closure_verified"])
        m["materials"][0]["sha256"]="b"*64
        with self.assertRaises(ValueError):p.bind_prefix(before,after,m)

    def test_noncanonical_and_external_imports_refused(self):
        src=(f"FROM {p.OLD_BASE} AS base-layer\nFROM base-layer AS zlib\n"
             "RUN --mount=src=scripts.d/00-zlib.sh,dst=/stage.sh --mount=src=.cache/downloads/zlib_"+("a"*64)+".tar.xz,dst=/cache.tar.xz run_stage /stage.sh\nFROM base-layer\n")
        for extra in (" from evil:latest\n","from evil:latest\n","COPY --from=evil:latest /a /b\n",
                      "RUN --mount=type=bind,from=evil:latest,source=/a,target=/b true\n",
                      'RUN --mount=type=bind,"from=external:tag",target=/x true\n',
                      "RUN --mount=type=bind,fr\\om=base-layer,target=/x true\n",
                      "RUN --mount=type=bind,source=a,src=b,target=/x true\n",
                      "RUN --mount=type=bind,source=a,target=/x,foo=bar true\n",
                      "RUN --mount=type=bind,source=a,target=/x,dst=/y true\n",
                      "ADD https://example.invalid/a /b\n","RUN --network=host true\n",
                      "RUN --mount=type=cache,target=/a true\n","COPY --from=evil:latest \\n /a /b\n"):
            with self.assertRaises(ValueError):p.graph(src+extra)

    def test_inherited_base_material_is_not_fresh(self):
        h=hashlib.sha256(b"x").hexdigest();f={"kind":"file","bytes":1,"sha256":h}
        base={"files":{"lib/libz.a":f}};fresh={"files":{"lib/libz.a":f,"lib/libnew.a":f}}
        m={"post_test_resolved_input_bytes_match_link_observation":True,"release_authorized":False,
           "materials":[{"domain":"opaque_ffbuild_prefix","path":"/opt/ffbuild/lib/libz.a","bytes":1,"sha256":h},
                        {"domain":"opaque_ffbuild_prefix","path":"/opt/ffbuild/lib/libnew.a","bytes":1,"sha256":h}]}
        r=p.bind_prefix(fresh,fresh,m,base)
        self.assertEqual(r["fresh_prefix_matching_materials"],1)
        self.assertEqual(r["base_inherited_matching_materials"],1)

    def test_file_digest_and_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/"data";f.write_bytes(b"abc")
            self.assertEqual(p.file_identity(f)["sha256"],hashlib.sha256(b"abc").hexdigest())
            with self.assertRaises(ValueError):p.file_identity(f,2)

    def test_material_token_distinguishes_windows_birthtime_and_posix_ctime(self):
        a={"st_dev":2,"st_ino":3,"st_mode":stat.S_IFREG|0o644,"st_size":4,
           "st_mtime_ns":111,"st_ctime_ns":222,"st_birthtime_ns":333,"st_file_attributes":0}
        token=lambda fields,windows:p.material_token(SimpleNamespace(**fields),windows=windows)
        b={**a,"st_ctime_ns":444}
        self.assertEqual(token(a,True),token(b,True))
        self.assertNotEqual(token(a,False),token(b,False))
        for field in ("st_dev","st_ino","st_size","st_mtime_ns","st_birthtime_ns"):
            with self.subTest(field=field):
                self.assertNotEqual(token(a,True),token({**a,field:a[field]+1},True))
        self.assertNotEqual(token(a,True),token({**a,"st_mode":stat.S_IFREG|0o600},True))
        for fields in ({**a,"st_file_attributes":stat.FILE_ATTRIBUTE_REPARSE_POINT},
                       {**a,"st_mode":stat.S_IFLNK|0o777},
                       {k:v for k,v in a.items() if k!="st_birthtime_ns"},
                       {k:v for k,v in a.items() if k!="st_file_attributes"}):
            with self.subTest(fields=fields),self.assertRaises(ValueError):token(fields,True)
        with self.assertRaises(ValueError):token({**a,"st_mode":stat.S_IFLNK|0o777},False)

    @unittest.skipUnless(os.name=="nt","Windows pathname/handle time semantics")
    def test_rewritten_windows_file_identity_does_not_depend_on_ctime(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/"data"
            for i in range(40):
                payload=bytes([i])*3;f.write_bytes(payload)
                self.assertEqual(p.file_identity(f),{"bytes":3,"sha256":hashlib.sha256(payload).hexdigest()})

    def test_file_identity_rejects_same_size_change_after_initial_stat(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/"data";f.write_bytes(b"abc")
            old=f.lstat();real_open=os.open
            def change_before_open(path,flags):
                f.write_bytes(b"xyz")
                os.utime(f,ns=(old.st_atime_ns,old.st_mtime_ns-2_000_000_000))
                return real_open(path,flags)
            with patch.object(p.os,"open",side_effect=change_before_open):
                with self.assertRaisesRegex(ValueError,"material changed"):p.file_identity(f)
            self.assertEqual(f.read_bytes(),b"xyz")

    def test_file_identity_rejects_actual_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);f=root/"data";f.write_bytes(b"abc");link=root/"alias"
            try:link.symlink_to(f)
            except (OSError,NotImplementedError):self.skipTest("symlink unavailable")
            with self.assertRaisesRegex(ValueError,"material shape/cap"):p.file_identity(link)

    @unittest.skipUnless(os.name=="nt","Windows pathname/handle time semantics")
    def test_file_identity_rejects_windows_same_handle_ctime_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/"data";f.write_bytes(b"abc")
            original=f.lstat();real_stat=os.fstat;observed=[]
            def mutate_on_final_handle_stat(fd):
                if not observed:
                    v=real_stat(fd);observed.append(v)
                    return v
                # Change actual bytes, then restore the exact mtime and size.
                f.write_bytes(b"xyz")
                os.utime(f,ns=(original.st_atime_ns,original.st_mtime_ns))
                v=real_stat(fd);before=observed[0]
                self.assertEqual(p.material_token(v,windows=True),p.material_token(before,windows=True))
                # Make the change-time signal deterministic even when both
                # operations happen within the filesystem clock resolution.
                fields=("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_birthtime_ns","st_file_attributes")
                return SimpleNamespace(**{k:getattr(v,k) for k in fields},st_ctime_ns=before.st_ctime_ns+1)
            with patch.object(p.os,"fstat",side_effect=mutate_on_final_handle_stat):
                with self.assertRaisesRegex(ValueError,"material changed"):p.file_identity(f)
            self.assertEqual(f.read_bytes(),b"xyz")
            self.assertEqual(f.lstat().st_mtime_ns,original.st_mtime_ns)

    @unittest.skipUnless(os.name=="nt","Windows pathname/handle time semantics")
    def test_file_identity_rejects_missing_windows_handle_ctime(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/"data";f.write_bytes(b"abc");real_stat=os.fstat
            fields=("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_birthtime_ns","st_file_attributes")
            for missing_call in (1,2):
                calls=[]
                def missing(fd):
                    v=real_stat(fd);calls.append(v)
                    if len(calls)==missing_call:return SimpleNamespace(**{k:getattr(v,k) for k in fields})
                    return v
                with self.subTest(missing_call=missing_call),patch.object(p.os,"fstat",side_effect=missing):
                    with self.assertRaisesRegex(ValueError,"material changed"):p.file_identity(f)

    def test_explicit_no_default_raw_upload(self):
        root=Path(__file__).parent.parent
        w=(root/".github/workflows/windows-whole-fresh-prefix.yml").read_text()
        self.assertIn("default: false",w)
        self.assertIn("  build:\n    if: inputs.base_image_qualification == false && (inputs.enable_whole_fresh_prefix || inputs.publish_release)\n",w)
        self.assertIn("windows/fresh_whole_prefix.py run",w)
        self.assertIn("rillframe-whole-fresh-prefix-review.json",w)
        self.assertNotIn("path: out/",w)
        self.assertNotIn("cache-from",w)

    def test_observed_source_notice_review_has_preflight_coverage(self):
        workflow=(Path(__file__).parent.parent/".github/workflows/windows-whole-fresh-prefix.yml").read_text()
        preflight=workflow.split("- name: Verify full graph and receipt boundaries\n",1)[1].split("\n      - name:",1)[0]
        self.assertEqual(preflight.count("python3 -B windows/test_whole_source_notice_index.py"),1)

    def test_registry_lock_refuses_git_or_unlocked_sources(self):
        lock=('version = 4\n\n[[package]]\nname = "foo"\nversion = "1.0.0"\nsource = "'+p.CRATES_IO
              +'"\nchecksum = "'+("a"*64)+'"\n').encode()
        self.assertEqual(p.registry_lock(lock),{("foo","1.0.0"):"a"*64})
        for bad in (lock.replace(p.CRATES_IO.encode(),b"git+https://example.invalid"),
                    lock.replace(b"checksum",b"unknown"),lock.replace(b"version = 4",b"version = 3"),
                    lock+lock.split(b"[[package]]",1)[1]):
            with self.subTest(bad=bad),self.assertRaises((ValueError,p.tomllib.TOMLDecodeError)):p.registry_lock(bad)

    def test_rav1e_recipe_transformed_only_after_pinned_input(self):
        raw=b'#!/bin/bash\n    cargo update cc\n    cargo cinstall -v "${myconf[@]}"\n'
        with self.assertRaises(ValueError):p.rust_recipe(raw)
        with patch.object(p,"RAV1E_RECIPE_BLOB",p.git_blob(raw)):
            effective=p.rust_recipe(raw)
        self.assertNotIn(b"cargo update cc",effective)
        self.assertIn(b"export CARGO_NET_OFFLINE=true",effective)
        self.assertIn(b'cargo cinstall --locked --offline -v "${myconf[@]}"',effective)

    def test_cargo_vendor_observes_exact_registry_and_file_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/".cargo").mkdir()
            config=root/".cargo/config.toml"
            config.write_text('[source.crates-io]\nreplace-with = "vendored-sources"\n[source.vendored-sources]\ndirectory = "vendor"\n')
            pkg=root/"vendor/foo-1.0.0";pkg.mkdir(parents=True)
            f=pkg/"lib.rs";f.write_bytes(b"abc")
            raw={'package':'a'*64,'files':{'lib.rs':hashlib.sha256(b"abc").hexdigest()}}
            (pkg/".cargo-checksum.json").write_text(json.dumps(raw))
            lock=('version = 4\n\n[[package]]\nname = "foo"\nversion = "1.0.0"\nsource = "'+p.CRATES_IO
                  +'"\nchecksum = "'+("a"*64)+'"\n').encode()
            obs=p.cargo_vendor_observation(root,lock)
            self.assertEqual((obs["registry_packages"],obs["vendor_members"],obs["vendor_payload_bytes"]),(1,1,3))
            f.write_bytes(b"tamper")
            with self.assertRaises(ValueError):p.cargo_vendor_observation(root,lock)
            f.write_bytes(b"abc")
            (pkg/"untracked.txt").write_bytes(b"x")
            with self.assertRaises(ValueError):p.cargo_vendor_observation(root,lock)
            (pkg/"untracked.txt").unlink()
            (root/"vendor/unexpected-1.0.0").mkdir()
            with self.assertRaises(ValueError):p.cargo_vendor_observation(root,lock)

    def test_cargo_vendor_official_comment_and_strict_manifest_shape(self):
        # Cargo's old and new writer shapes, using the exact new comment
        # from cargo/ops/cargo_vendor.rs (not a permissive arbitrary field).
        comment=("This file only protects against accidental modifications. "
                 "It is not a security mechanism and does not protect against malicious changes.")
        lock=('version = 4\n\n[[package]]\nname = "foo"\nversion = "1.0.0"\nsource = "'+p.CRATES_IO
              +'"\nchecksum = "'+("a"*64)+'"\n').encode()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/".cargo").mkdir()
            (root/".cargo/config.toml").write_text('[source.crates-io]\nreplace-with = "vendored-sources"\n[source.vendored-sources]\ndirectory = "vendor"\n')
            pkg=root/"vendor/foo-1.0.0";pkg.mkdir(parents=True)
            member=pkg/"lib.rs";member.write_bytes(b"abc")
            manifest=pkg/".cargo-checksum.json"
            old={"package":"a"*64,"files":{"lib.rs":hashlib.sha256(b"abc").hexdigest()}}
            modern={"$comment":comment,**old}
            def observe(data):
                manifest.write_bytes(json.dumps(data,separators=(",",":")).encode())
                return p.cargo_vendor_observation(root,lock)
            legacy=observe(old);current=observe(modern)
            for field in ("registry_packages","vendor_members","vendor_payload_bytes","vendor_config_sha256"):
                self.assertEqual(legacy[field],current[field])
            # Preserve the exact raw manifest digest in the inventory.
            self.assertNotEqual(legacy["registry_inventory_sha256"],current["registry_inventory_sha256"])
            self.assertEqual((legacy["legacy_manifest_count"],legacy["commented_manifest_count"]),(1,0))
            self.assertEqual((current["legacy_manifest_count"],current["commented_manifest_count"]),(0,1))
            for bad,reason in (
                ({**modern,"$comment":comment+" "},"manifest shape"),
                ({**modern,"$comment":None},"manifest shape"),
                ({**modern,"extra":True},"manifest shape"),
                ({**old,"comment":comment},"manifest shape"),
                ({"files":{}},"manifest shape"),
                ([], "manifest shape"),
                ({**modern,"package":"b"*64},"registry checksum"),
                ({**modern,"files":[]},"file table"),
                ({**modern,"files":{"lib.rs":7}},"unrecorded Cargo vendor member"),
                ({**modern,"files":{"other.rs":"a"*64}},"unrecorded Cargo vendor member"),
                ({**modern,"files":{"lib.rs":"a"*64}},"Cargo vendor member checksum"),
                ({**modern,"files":{**old["files"],"missing.rs":"a"*64}},"missing Cargo vendor member"),
            ):
                with self.subTest(reason=reason,bad=bad),self.assertRaisesRegex(ValueError,reason):
                    observe(bad)
            for invalid in (b'{',b'{"package":1,"package":2,"files":{}}',
                            b'{"files":{"lib.rs":1,"lib.rs":2},"package":"x"}'):
                manifest.write_bytes(invalid)
                with self.assertRaisesRegex(ValueError,r"Cargo vendor manifest JSON.*foo-1\.0\.0"):
                    p.cargo_vendor_observation(root,lock)
            observe(modern)
            member.write_bytes(b"tampered")
            # The identity fence may reject changed filesystem metadata
            # before hashing a freshly modified file; either must fail closed.
            with self.assertRaises(ValueError):
                p.cargo_vendor_observation(root,lock)

    def test_cargo_version_line_has_bounded_standard_shape(self):
        for text in (b"cargo 1.98.0 (abcdef123 2026-12-01)\n",
                     b"cargo 1.98.0-nightly (abcdef123 2026-12-01)\r\n",
                     b"cargo 1.98.0-beta.2 (abcdef123 2026-12-01)",
                     b"cargo 1.98.0\n"):
            self.assertEqual(p.cargo_version_line(text),text.decode().rstrip("\r\n"))
        for bad in (b"cargo 1.98.0\nsecond line",b"cargo 1.98.0 \x1b",b"cargo 1.98.0 (bad 2026-12-01)",
                    b"cargo "+b"1"*128,b"cargo 1.98.0 "+b"\xff"):
            with self.assertRaisesRegex(ValueError,"unexpected Cargo version output"):
                p.cargo_version_line(bad)

    def test_vendor_does_not_accept_remote_source_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/".cargo").mkdir()
            (root/".cargo/config.toml").write_text('[source.crates-io]\nreplace-with = "remote"\n[source.remote]\nregistry = "https://example.invalid"\n')
            lock=('version = 4\n\n[[package]]\nname = "foo"\nversion = "1.0.0"\nsource = "'+p.CRATES_IO
                  +'"\nchecksum = "'+("a"*64)+'"\n').encode()
            with self.assertRaises(ValueError):p.cargo_vendor_observation(root,lock)

    def test_invalid_download_bytes_refused(self):
        with self.assertRaises(ValueError):p.acquisition_script(b"#!/bin/bash\n")

    def test_all_three_submodule_stage_pins_and_exact_recipe_transform(self):
        self.assertEqual(set(p.SUBMODULE_STAGES),{"25-freetype","50-freetype","50-kvazaar"})
        self.assertEqual(p.SUBMODULE_STAGES["25-freetype"],p.SUBMODULE_STAGES["50-freetype"])
        self.assertEqual(p.git_blob(p.KVAZAAR_AUTOGEN),p.KVAZAAR_AUTOGEN_BLOB)
        kv=b'#!/bin/bash\n    ./autogen.sh\n    make install\n'
        dav=b'#!/bin/bash\n    meson "${myconf[@]}" ..\n    ninja -j$(nproc)\n'
        with self.assertRaises(ValueError):p.offline_subproject_recipe(p.KVAZAAR_RECIPE,kv)
        with self.assertRaises(ValueError):p.offline_subproject_recipe(p.DAV1D_RECIPE,dav)
        with patch.object(p,"KVAZAAR_RECIPE_BLOB",p.git_blob(kv)),patch.object(p,"DAV1D_RECIPE_BLOB",p.git_blob(dav)):
            self.assertEqual(p.offline_subproject_recipe(p.KVAZAAR_RECIPE,kv),
                             kv.replace(b"    ./autogen.sh\n",b"    test -f greatest/greatest.h\n    autoreconf -if\n"))
            self.assertEqual(p.offline_subproject_recipe(p.DAV1D_RECIPE,dav),
                             dav.replace(b"    meson ",b"    meson --wrap-mode=nodownload "))

    @unittest.skipUnless(shutil.which("git"),"fixture requires Git")
    def test_submodule_acquisition_binding_relocates_with_parent_and_rejects_drift(self):
        self.check_submodule_fixture("50-kvazaar","greatest","greatest")

    @unittest.skipUnless(shutil.which("git"),"fixture requires Git")
    def test_nested_freetype_submodule_acquisition_relocates(self):
        self.check_submodule_fixture("25-freetype","dlg","subprojects/dlg")

    def check_submodule_fixture(self,stage,name,child_path):
        # Build a real (tiny) local parent/child fixture. Only the new
        # acquisition command is redirected to the local fixture protocol;
        # all Git metadata and file reads/validation execute normally.
        git=p.git_at
        def init(root):
            root.mkdir();git(root,"init","-q");git(root,"config","core.autocrlf","false")
            git(root,"config","user.name","Fixture");git(root,"config","user.email","fixture@example.invalid")
        def commit(root):
            git(root,"add","--all");git(root,"commit","-qm","fixture")
            return tuple(git(root,"rev-parse",rev).decode().strip() for rev in ("HEAD","HEAD^{tree}"))
        with tempfile.TemporaryDirectory() as tmp:
            top=Path(tmp).resolve();origin=top/"origin";parent=top/"parent"
            init(origin);(origin/"greatest.h").write_bytes(b"header\n");(origin/"other.c").write_bytes(b"source\n")
            child_commit,child_tree=commit(origin)
            init(parent)
            # git add --cacheinfo records a gitlink without doing a network
            # checkout. Use a file URL only inside this local fixture.
            url=origin.as_uri();modules=f'[submodule "{name}"]\n\tpath = {child_path}\n\turl = {url}\n'.encode()
            (parent/".gitmodules").write_bytes(modules)
            (parent/"autogen.sh").write_bytes(p.KVAZAAR_AUTOGEN)
            git(parent,"update-index","--add","--cacheinfo",f"160000,{child_commit},{child_path}")
            # `git add --all` otherwise sees the absent gitlink as deletion.
            git(parent,"add",".gitmodules","autogen.sh");git(parent,"commit","-qm","fixture")
            pc,pt=(git(parent,"rev-parse",rev).decode().strip() for rev in ("HEAD","HEAD^{tree}"))
            pin={"parent":pc,"parent_tree":pt,"gitmodules_blob":p.git_blob(modules),"name":name,"path":child_path,
                 "url":url,"commit":child_commit,"tree":child_tree,"members":2,
                 "required_members":{"greatest.h":p.git_blob(b"header\n")}}
            calls=[]
            def local_fixture(root,*args,**kwargs):
                if "submodule" in args and "update" in args:
                    calls.append(args)
                    self.assertIn("protocol.file.allow=never",args)
                    args=tuple("protocol.file.allow=always" if x=="protocol.file.allow=never" else x for x in args)
                return git(root,*args,**kwargs)
            with patch.dict(p.SUBMODULE_STAGES,{stage:pin}),patch.object(p,"git_at",side_effect=local_fixture),patch.object(p,"write") as receipt:
                # Exercise the actual acquisition observer entry point and
                # both repository walks. Redirect only its /dldir output to
                # an in-memory receipt rather than a local absolute path.
                p.source_observation(parent,stage,"a"*64)
                receipt.assert_called_once()
                output,metadata=receipt.call_args.args
                self.assertEqual(output.name,f"rillframe-meta-{stage}_{'a'*64}.json")
                self.assertEqual(metadata["stage"],stage)
                self.assertEqual(metadata["download_command_sha256"],"a"*64)
                self.assertFalse(metadata["complete_source_verified"])
                self.assertIsNone(metadata["cargo_vendor"])
                obs=metadata["pinned_submodule"]
                self.assertEqual((obs["commit"],obs["tree"],obs["members"]),(child_commit,child_tree,2))
                self.assertEqual(len(calls),1)
                self.assertIn("--checkout",calls[0]);self.assertIn("--depth=1",calls[0]);self.assertEqual(calls[0][-2:],("--",child_path))
                repos=metadata["git_repositories"]
                self.assertEqual({r["relative_repository"] for r in repos},{".",child_path})
                p.validate_submodule_witness(stage,metadata)
                for bad in ({**obs,"commit":"b"*40},{**obs,"member_inventory_sha256":"bad"},{**obs,"members":3},None):
                    with self.assertRaises(ValueError):p.validate_submodule_witness(stage,{"pinned_submodule":bad,"git_repositories":repos})
                with self.assertRaises(ValueError):p.validate_submodule_witness(stage,{"pinned_submodule":obs,"git_repositories":repos[:1]})
                with self.assertRaises(ValueError):p.validate_submodule_witness("other-stage",{"pinned_submodule":obs})
                # Do not preserve NTFS timestamp metadata from the fixture
                # copy (unrelated lstat/fstat precision can otherwise fail
                # the production identity check). Content/Git bytes are exact.
                relocated=top/"relocated";shutil.copytree(parent,relocated,copy_function=shutil.copyfile)
                child=relocated/child_path
                self.assertEqual(Path(git(child,"rev-parse","--absolute-git-dir").decode().strip()).resolve(),relocated/".git/modules"/name)
                self.assertEqual(Path(git(child,"rev-parse","--show-toplevel").decode().strip()).resolve(),child)
                git(relocated,"-c","protocol.allow=never","submodule","update","--init","--depth=1","--checkout","--",child_path)
                self.assertEqual(p.verify_submodule_tree(child,pin)["member_inventory_sha256"],obs["member_inventory_sha256"])
                (child/"other.c").write_bytes(b"tampered\n")
                with self.assertRaises(ValueError):p.verify_submodule_tree(child,pin)
                (child/"other.c").write_bytes(b"source\n")
                (child/"untracked.txt").write_bytes(b"extra")
                with self.assertRaises(ValueError):p.verify_submodule_tree(child,pin)
                (child/"untracked.txt").unlink();(child/"greatest.h").unlink()
                with self.assertRaises(ValueError):p.verify_submodule_tree(child,pin)


if __name__=="__main__":unittest.main()
