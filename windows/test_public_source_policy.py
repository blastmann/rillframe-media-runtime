import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import public_source_policy as p


class PublicSourceTests(unittest.TestCase):
    def test_checked_policy_pins_and_explicit_exceptions(self):
        policy=p.public_pins(Path(__file__).with_name("public-source-origin-pins.json"))
        self.assertEqual(len(policy["ordinary_git"]),58)
        self.assertEqual(len(policy["unresolved_stages"]),32)
        self.assertEqual(policy["explicit_origin_candidates"]["50-libmp3lame"]["svn_revision"],7175)
        self.assertEqual(policy["explicit_origin_candidates"]["10-glib"]["wrap_source_sha256"],"f7a1cbd7579baaf575c66f9d99fb6295e9b0684a28b095967cfda17857595303")
        self.assertFalse(policy["distribution_rights_reviewed"])
        unknown=p.witness(Path("."),"50-amf","a"*64,[],policy)
        self.assertEqual(unknown["status"],"UNRESOLVED_SOURCE_ACQUISITION");self.assertFalse(unknown["selected"])
        self.assertEqual(len(policy["recursive_git"]),18)
        librsvg=policy["recursive_git"]["99-librsvg"]
        self.assertEqual(librsvg["git_repositories"][0]["gitlink_count"],2)
        self.assertEqual([x["update"] for x in librsvg["known_unacquired_gitlinks"]],["none","none"])
        self.assertEqual(librsvg["vendor_receipt"]["vendor"]["registry_packages"],350)

    def test_exact_generated_windows_credentials_module_is_public_source_not_a_secret(self):
        row={"path":"vendor/windows-sys-0.59.0/src/Windows/Win32/Security/Credentials/mod.rs","type":"file","mode":0o644,"bytes":56550,
             "content_sha256":"84b0634b59b1d591fcb4c11b95bbb80d61d4642f7341c3c1b6c83abbd5a62faf","link_target":None}
        commit="31435de9d76fddd38f6dcc31d4014574cebb2092"
        self.assertTrue(p.secret_name(row["path"]))
        self.assertTrue(p.public_vendor_binding(row,commit,True))
        for bad in ({**row,"bytes":1},{**row,"content_sha256":"a"*64},{**row,"mode":0o755},{**row,"path":row["path"]+".bak"},
                    {**row,"path":"tests/keys/id_rsa"}):
            self.assertFalse(p.public_vendor_binding(bad,commit,True))
        self.assertFalse(p.public_vendor_binding(row,commit,False))
        self.assertFalse(p.public_vendor_binding(row,"96cfcc3fd91df21ba982117dc8459f293837c908",True))

    def test_public_binding_source_archive_retains_exact_content_only(self):
        import io,tarfile
        import consumer_package as package
        import source_archive_member_manifest as archive
        import whole_candidate_handoff as handoff
        commit="31435de9d76fddd38f6dcc31d4014574cebb2092"
        name="vendor/windows-sys-0.59.0/src/Windows/Win32/Security/Credentials/mod.rs"
        raw=b"pub mod platform_api;"; digest=hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();source=root/"source.tar.xz"
            with tarfile.open(source,"w:xz") as z:
                row=tarfile.TarInfo(name);row.size=len(raw);row.mode=0o644;z.addfile(row,io.BytesIO(raw))
            identity=handoff.file_identity(source);selected=archive.checked_manifest(source,identity["sha256"])["members"]
            witness={"schema":p.SCHEMA,"stage":"50-rav1e","status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION","source_rights_reviewed":False,
                     "complete_corresponding_source_verified":False,"git_repository":{"commit":commit},"locked_vendor_members_verified":True,
                     "selected":selected,"excluded":[]}
            with patch.dict(p.PUBLIC_VENDOR_BINDINGS,{(commit,name):(len(raw),digest)}):
                result=package.source_without_git(source,identity,root/"filtered.tar.xz",witness)
                self.assertEqual(result["unknown_payload_member_count"],0)
                with tarfile.open(root/"filtered.tar.xz","r:xz") as z:self.assertEqual(z.extractfile(name).read(),raw)
                for i,bad in enumerate(({**witness,"stage":"99-librsvg"},{**witness,"locked_vendor_members_verified":False},
                                        {**witness,"git_repository":{"commit":"a"*40}})):
                    with self.assertRaisesRegex(ValueError,"unreviewed sensitive"):
                        package.source_without_git(source,identity,root/f"bad-{i}.tar.xz",bad)

    def test_unknown_acquisition_report_only_bounded_hashed_paths(self):
        known={"path":"src.c","type":"file","bytes":1};excluded={"path":"test.zip","reason":"nested_archive_unreviewed"}
        raw=[known,{"path":"test.zip","type":"file","bytes":1},{"path":".git/config","type":"file","bytes":20},
             {"path":"dir","type":"directory","bytes":0}]+[{"path":f"unknown/credentials-{i}","type":"file","bytes":i} for i in range(40)]
        unknown=p.unknown_acquisition_rows(raw,{"selected":[known],"excluded":[excluded]})
        self.assertEqual(len(unknown),40)
        report=p.unknown_acquisition_diagnostic(unknown)
        self.assertEqual(report["count"],40);self.assertEqual(len(report["members"]),32)
        self.assertNotIn("credentials",str(report));self.assertEqual(report["members"][0]["path_sha256"],hashlib.sha256(b"unknown/credentials-0").hexdigest())
        # No source disposition is silently granted to an unknown member.
        self.assertEqual(len(p.unknown_acquisition_rows(raw,{"selected":[known],"excluded":[excluded]})),40)

    def test_pinned_vendor_fixture_archive_remains_opaque_and_exact(self):
        import io,tarfile
        import consumer_package as package
        import source_archive_member_manifest as archive
        import whole_candidate_handoff as handoff
        commit="31435de9d76fddd38f6dcc31d4014574cebb2092";name="vendor/flate2-1.1.2/tests/good-file.gz"
        expected={"path":name,"type":"file","mode":0o644,"bytes":6766,"content_sha256":"87296963e53024a74752179ce7e54087565d358a85d3e65c3b37ef36eaa3d4a6","link_target":None}
        self.assertTrue(p.public_vendor_archive(expected,commit,True))
        self.assertFalse(p.public_vendor_archive({**expected,"content_sha256":"0"*64},commit,True))
        raw=b"\x1f\x8bexact synthetic opaque fixture";digest=hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();source=root/"source.tar.xz"
            with tarfile.open(source,"w:xz") as z:
                row=tarfile.TarInfo(name);row.size=len(raw);row.mode=0o644;z.addfile(row,io.BytesIO(raw))
            identity=handoff.file_identity(source);selected=archive.checked_manifest(source,identity["sha256"])["members"]
            witness={"schema":p.SCHEMA,"stage":"50-rav1e","status":"PINNED_PUBLIC_GIT_TRACKED_SELECTION","source_rights_reviewed":False,
                     "complete_corresponding_source_verified":False,"git_repository":{"commit":commit},"locked_vendor_members_verified":True,
                     "selected":selected,"excluded":[]}
            with patch.dict(p.PUBLIC_VENDOR_ARCHIVES,{(commit,name):(len(raw),digest)}):
                result=package.source_without_git(source,identity,root/"filtered.tar.xz",witness)
                self.assertEqual(result["unknown_payload_member_count"],0)
                with tarfile.open(root/"filtered.tar.xz","r:xz") as z:self.assertEqual(z.extractfile(name).read(),raw)
                for i,bad in enumerate(({**witness,"stage":"99-librsvg"},{**witness,"locked_vendor_members_verified":False},
                                        {**witness,"git_repository":{"commit":"a"*40}},{**witness,"selected":[{**selected[0],"content_sha256":"a"*64}]})):
                    with self.assertRaisesRegex(ValueError,"unreviewed sensitive or nested"):
                        package.source_without_git(source,identity,root/f"bad-{i}.tar.xz",bad)

    def test_finite_reviewed_checkout_stage_descriptors(self):
        pins=p.public_pins(Path(__file__).with_name("public-source-origin-pins.json"))["ordinary_git"]
        counts={"45-libffi":4,"45-libsamplerate":1,"45-xxhash":5,"45-zstd":33,
                "50-libcurl":4,"50-libwebp":1,"50-onevpl":6,"50-libopus":2}
        self.assertEqual(set(p.PINNED_CRLF_CHECKOUTS),{(stage,".") for stage in counts})
        self.assertEqual(sum(counts.values()),56)
        for (stage,relative),(origin,commit,attrs,files) in p.PINNED_CRLF_CHECKOUTS.items():
            if stage=="50-libopus":
                import opus_model_policy as opus
                self.assertEqual(origin,"https://github.com/xiph/opus.git")
                self.assertEqual(commit,opus.COMMIT)
            else:
                self.assertEqual(origin,pins[stage]["public_origin"])
                self.assertEqual(commit,pins[stage]["git_repository"]["commit"])
            self.assertEqual(len(files),counts[stage])
            self.assertEqual(set(attrs),{".gitattributes","projects/Windows/tmpl/.gitattributes"}
                if stage=="50-libcurl" else {".gitattributes"})
            for path,(oid,digest) in {**attrs,**files}.items():
                self.assertEqual(len(oid),40);self.assertTrue(p.SHA.fullmatch(digest));self.assertFalse(p.secret_name(path))
        self.assertIsNone(p.pinned_checkout_scope(Path("."),"45-libffi","unexpected",None,None,{}))

    def test_exact_libffi_crlf_checkout_transform(self):
        pins=p.public_pins(Path(__file__).with_name("public-source-origin-pins.json"))
        pin=pins["ordinary_git"]["45-libffi"]
        name="msvc_build/aarch64/Ffi_staticLib.vcxproj.user"
        oid,sha=p.LIBFFI_CRLF[name]
        # Exact pinned public blob: empty MSVC property group (UTF-8 BOM),
        # not an untracked local user configuration.
        raw=b'\xef\xbb\xbf<?xml version="1.0" encoding="utf-8"?>\n<Project ToolsVersion="15.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">\n  <PropertyGroup />\n</Project>'
        self.assertEqual(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),oid)
        listing=b"100644 blob "+p.LIBFFI_ATTRIBUTES_BLOB.encode()+b"\t.gitattributes\0"+b"".join(
            b"100644 blob "+blob.encode()+b"\t"+path.encode()+b"\0" for path,(blob,_) in p.LIBFFI_CRLF.items())
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();(root/".gitattributes").write_bytes(p.LIBFFI_ATTRIBUTES)
            p.pinned_checkout_scope(root,"45-libffi",".",pin["public_origin"],pin["git_repository"]["commit"],p.pinned_checkout_entries(listing))
            with self.assertRaisesRegex(ValueError,"source"):
                p.pinned_checkout_scope(root,"45-libffi",".","https://example.invalid",pin["git_repository"]["commit"],p.pinned_checkout_entries(listing))
            with self.assertRaisesRegex(ValueError,"attributes scope"):
                p.pinned_checkout_scope(root,"45-libffi",".",pin["public_origin"],pin["git_repository"]["commit"],p.pinned_checkout_entries(listing+b"100644 blob "+b"a"*40+b"\tother/.gitattributes\0"))
            path=root/name;path.parent.mkdir(parents=True);path.write_bytes(raw.replace(b"\n",b"\r\n"))
            with self.assertRaisesRegex(ValueError,"blob differs"):p.tracked_record(root,name,"100644",oid)
            with patch.object(p.subprocess,"check_output",return_value=raw):
                row,reason=p.pinned_checkout_record(root,p.LIBFFI_CRLF,name,"100644",oid)
                self.assertIsNone(reason);self.assertEqual(row["content_sha256"],sha);self.assertEqual(row["bytes"],165)
                for wrong in ("msvc_build/unknown.vcxproj.user",name+".tmp"):
                    with self.assertRaisesRegex(ValueError,"unreviewed pinned"):p.pinned_checkout_record(root,p.LIBFFI_CRLF,wrong,"100644",oid)
                with self.assertRaisesRegex(ValueError,"unreviewed pinned"):p.pinned_checkout_record(root,p.LIBFFI_CRLF,name,"100644","a"*40)
                path.write_bytes(raw)
                with self.assertRaisesRegex(ValueError,"checksum changed"):p.pinned_checkout_record(root,p.LIBFFI_CRLF,name,"100644",oid)
                path.write_bytes(raw.replace(b"\n",b"\r\n")+b"tampered")
                with self.assertRaisesRegex(ValueError,"checksum changed"):p.pinned_checkout_record(root,p.LIBFFI_CRLF,name,"100644",oid)
            with patch.object(p.subprocess,"check_output",return_value=raw+b"changed"):
                with self.assertRaisesRegex(ValueError,"source blob changed"):p.pinned_checkout_record(root,p.LIBFFI_CRLF,name,"100644",oid)
            (root/".gitattributes").write_bytes(b"unknown")
            with self.assertRaisesRegex(ValueError,"blob differs"):p.pinned_checkout_scope(root,"45-libffi",".",pin["public_origin"],pin["git_repository"]["commit"],p.pinned_checkout_entries(listing))

    def test_exact_libsamplerate_crlf_checkout_transform(self):
        pin=p.public_pins(Path(__file__).with_name("public-source-origin-pins.json"))["ordinary_git"]["45-libsamplerate"]
        attrs=b"# enforce correct file-extensions\n*.ac text eol=lf\n*.am text eol=lf\n*.m4 text eol=lf\n*.pc text eol=lf\n*.spec text eol=lf\n*.sh text eol=lf\n\n*.bat text eol=crlf\n*.def text eol=crlf\n*.msvc text eol=crlf\n\n# repository configuration excluded from the archive\n.git*      \texport-ignore\n.travis.yml\texport-ignore\n"
        raw=b"EXPORTS\n\nsrc_new \t\t\t\t@1\nsrc_delete\t\t\t\t@2\n\nsrc_get_name\t\t\t@10\nsrc_get_description\t\t@11\nsrc_get_version\t\t\t@12\n\nsrc_process\t\t\t\t@20\nsrc_reset\t\t\t\t@21\nsrc_set_ratio\t\t\t@22\nsrc_clone\t\t\t\t@23\n\nsrc_error\t\t\t\t@30\nsrc_strerror\t\t\t@31\n\nsrc_simple\t\t\t\t@40\n\nsrc_is_valid_ratio\t\t@50\n\nsrc_callback_new\t\t@60\nsrc_callback_read\t\t@61\n\nsrc_short_to_float_array\t@70\nsrc_float_to_short_array\t@71\nsrc_int_to_float_array\t\t@80\nsrc_float_to_int_array\t\t@81\n\nsrc_get_channels\t\t@90\n"
        name="Win32/libsamplerate-0.def";oid,digest=p.LIBSAMPLERATE_CRLF[name]
        entries={".gitattributes":("100644","blob",p.LIBSAMPLERATE_ATTRIBUTES_BLOB),name:("100644","blob",oid)}
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();(root/".gitattributes").write_bytes(attrs);dest=root/name;dest.parent.mkdir();dest.write_bytes(raw.replace(b"\n",b"\r\n"))
            files=p.pinned_checkout_scope(root,"45-libsamplerate",".",pin["public_origin"],pin["git_repository"]["commit"],entries)
            self.assertEqual(files,p.LIBSAMPLERATE_CRLF)
            self.assertIsNone(p.pinned_checkout_scope(root,"45-other",".",pin["public_origin"],pin["git_repository"]["commit"],entries))
            with self.assertRaisesRegex(ValueError,"blob differs.*path_sha256="):p.tracked_record(root,name,"100644",oid)
            with patch.object(p.subprocess,"check_output",return_value=raw):
                row,reason=p.pinned_checkout_record(root,files,name,"100644",oid)
                self.assertIsNone(reason);self.assertEqual(row["bytes"],477);self.assertEqual(row["content_sha256"],digest)
                dest.write_bytes(raw)
                with self.assertRaisesRegex(ValueError,"checksum changed"):p.pinned_checkout_record(root,files,name,"100644",oid)
            with self.assertRaisesRegex(ValueError,"tree member drift"):
                p.pinned_checkout_scope(root,"45-libsamplerate",".",pin["public_origin"],pin["git_repository"]["commit"],{**entries,name:("100644","blob","a"*40)})

    @unittest.skipUnless(shutil.which("git"),"Git fixture")
    def test_actual_git_blob_witness_excludes_untracked_sensitive_nested(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve()
            def git(*args):return subprocess.check_output(["git","-C",str(root),*args],stderr=subprocess.DEVNULL)
            git("init","-q");git("config","user.email","fixture@example.invalid");git("config","user.name","Fixture")
            for n,b in (("source.c",b"public tracked source"),(".env",b"sensitive named fixture"),("archive.data",b"PK\x03\x04unapproved nested archive")):(root/n).write_bytes(b)
            git("add","--all");git("commit","-qm","fixture")
            (root/"unknown.txt").write_bytes(b"untracked source")
            commit=git("rev-parse","HEAD").decode().strip();tree=git("rev-parse","HEAD^{tree}").decode().strip()
            listing=git("ls-tree","-r","-z","--full-tree",commit)
            repo={"relative_repository":".","commit":commit,"tree":tree,"git_tree_listing_sha256":hashlib.sha256(listing).hexdigest()}
            pins={"ordinary_git":{"fixture":{"download_command_sha256":"a"*64,"git_repository":repo,"public_origin":"https://example.invalid/public.git"}},"unresolved_stages":{}}
            result=p.witness(root,"fixture","a"*64,[repo],pins)
            self.assertEqual([x["path"] for x in result["selected"]],["source.c"])
            self.assertEqual({x["path"]:x["reason"] for x in result["excluded"]},{".env":"sensitive_name_unreviewed","archive.data":"nested_archive_unreviewed"})
            self.assertFalse(result["tracked_selection_complete"])
            (root/"source.c").write_bytes(b"changed by acquisition")
            with self.assertRaisesRegex(ValueError,"blob differs"):p.witness(root,"fixture","a"*64,[repo],pins)

    @unittest.skipUnless(shutil.which("git"),"Git fixture")
    def test_recursive_gitlinks_bind_actual_child_and_record_unacquired_source(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve()/"root";root.mkdir()
            child=root/"deps"/"child";child.mkdir(parents=True)
            leaf=child/"nested";leaf.mkdir()
            def git(repo,*args):return subprocess.check_output(["git","-C",str(repo),*args],stderr=subprocess.DEVNULL)
            def init(repo):
                git(repo,"init","-q");git(repo,"config","user.email","fixture@example.invalid");git(repo,"config","user.name","Fixture")
            def commit(repo):
                git(repo,"commit","-qm","fixture");return git(repo,"rev-parse","HEAD").decode().strip()
            def entry(repo,relative,commit_id):git(repo,"update-index","--add","--cacheinfo",f"160000,{commit_id},{relative}")
            def identity(repo,relative):
                head=git(repo,"rev-parse","HEAD").decode().strip();tree=git(repo,"rev-parse","HEAD^{tree}").decode().strip();listing=git(repo,"ls-tree","-r","-z","--full-tree",head)
                return {"relative_repository":relative,"commit":head,"tree":tree,"git_tree_listing_sha256":hashlib.sha256(listing).hexdigest(),
                        "raw_commit_sha256":hashlib.sha256(git(repo,"cat-file","commit",head)).hexdigest(),"gitlink_count":sum(r.startswith(b"160000 commit ") for r in listing.split(b"\0"))}
            init(leaf);(leaf/"leaf.c").write_text("leaf");git(leaf,"add","leaf.c");leaf_id=commit(leaf)
            init(child);(child/"child.c").write_text("child")
            (child/".gitmodules").write_text('[submodule "nested"]\npath = nested\nurl = https://github.com/example/leaf.git\n')
            git(child,"add","child.c",".gitmodules");entry(child,"nested",leaf_id);child_id=commit(child)
            init(root);(root/"root.c").write_text("root")
            (root/".gitmodules").write_text('[submodule "child"]\npath = deps/child\nurl = ../child.git\n[submodule "missing"]\npath = deps/missing\nurl = https://github.com/example/missing.git\nupdate = none\n')
            git(root,"add","root.c",".gitmodules");entry(root,"deps/child",child_id);entry(root,"deps/missing","c"*40);commit(root)
            repos=[identity(root,"."),identity(child,"deps/child"),identity(leaf,"deps/child/nested")]
            pin={"download_command_sha256":"d"*64,"public_origin":"https://github.com/example/root.git","git_repositories":repos}
            result=p.recursive_witness(root,"fixture","d"*64,repos,pin)
            self.assertEqual({r["path"] for r in result["selected"]},{".gitmodules","root.c","deps/child/.gitmodules","deps/child/child.c","deps/child/nested/leaf.c"})
            self.assertEqual(result["acquired_gitlinks"][0]["public_origin"],"https://github.com/example/child.git")
            self.assertEqual(result["unresolved_gitlinks"],[{"path":"deps/missing","commit":"c"*40,"public_origin":"https://github.com/example/missing.git","update":"none"}])
            self.assertFalse(result["tracked_selection_complete"])
            bad=[dict(r) for r in repos];bad[1]["commit"]="b"*40
            with self.assertRaisesRegex(ValueError,"commit differs from parent"):
                p.recursive_witness(root,"fixture","d"*64,bad,{**pin,"git_repositories":bad})
            (root/"deps"/"missing").mkdir();(root/"deps"/"missing"/"unknown").write_bytes(b"not proven")
            with self.assertRaisesRegex(ValueError,"unobserved Gitlink directory"):
                p.recursive_witness(root,"fixture","d"*64,repos,pin)

    def test_exact_custom_recipe_pins_and_two_parent_gitlink_overrides(self):
        pins=p.public_pins(Path(__file__).with_name("public-source-origin-pins.json"))["custom_git"]
        self.assertEqual(set(pins),{"10-mingw","40-libpsl","45-opencl","45-vulkan-loader","50-ffnvcodec","50-openapv","50-svtav1","50-uavs3d","50-shaderc"})
        self.assertEqual(sum(len(pin["git_repositories"]) for pin in pins.values()),21)
        self.assertEqual(pins["40-libpsl"]["gitlink_overrides"]["list"]["parent_commit"],"e1b8015c3b2f0f4f8c18659c2480fc1a22c07b20")
        self.assertEqual(pins["40-libpsl"]["root_origins"]["list"]["actual_commit"],"fb7b2f6c14cfb03225337305b59adbc9a0fadc1e")
        self.assertEqual(pins["45-vulkan-loader"]["gitlink_overrides"]["Vulkan-Headers"]["parent_commit"],"b5c8f996196ba4aa6d8f97e52b5d3b6e70f7e4e2")
        self.assertEqual(pins["45-vulkan-loader"]["root_origins"]["Vulkan-Headers"]["recipe_revision"],"v1.4.372")

    @unittest.skipUnless(shutil.which("git"),"Git fixture")
    def test_explicit_recipe_override_and_multi_root_checkout(self):
        with tempfile.TemporaryDirectory() as t:
            home=Path(t).resolve();root=home/"root";root.mkdir();child=root/"list";child.mkdir()
            def git(repo,*args):return subprocess.check_output(["git","-C",str(repo),*args],stderr=subprocess.DEVNULL)
            def init(repo):
                git(repo,"init","-q");git(repo,"config","user.email","fixture@example.invalid");git(repo,"config","user.name","Fixture")
            def commit(repo):
                git(repo,"commit","-qm","fixture");return git(repo,"rev-parse","HEAD").decode().strip()
            def identity(repo,relative):
                head=git(repo,"rev-parse","HEAD").decode().strip();tree=git(repo,"rev-parse","HEAD^{tree}").decode().strip();listing=git(repo,"ls-tree","-r","-z","--full-tree",head)
                return {"relative_repository":relative,"commit":head,"tree":tree,"git_tree_listing_sha256":hashlib.sha256(listing).hexdigest(),
                        "raw_commit_sha256":hashlib.sha256(git(repo,"cat-file","commit",head)).hexdigest(),"gitlink_count":sum(r.startswith(b"160000 commit ") for r in listing.split(b"\0"))}
            init(child);(child/"list.txt").write_text("explicit source override");git(child,"add","list.txt");child_id=commit(child)
            init(root);(root/"root.c").write_text("root")
            (root/".gitmodules").write_text('[submodule "list"]\npath = list\nurl = https://github.com/example/list\n')
            git(root,"add","root.c",".gitmodules");original="c"*40;git(root,"update-index","--add","--cacheinfo",f"160000,{original},list");root_id=commit(root)
            repos=[identity(root,"."),identity(child,"list")]
            roots={".":{"public_origin":"https://github.com/example/root.git","recipe_revision":root_id,"actual_commit":root_id},
                   "list":{"public_origin":"https://github.com/example/list.git","recipe_revision":child_id,"actual_commit":child_id}}
            override={"parent_commit":original,"parent_origin":"https://github.com/example/list","parent_update":"default","actual_commit":child_id,"actual_origin":"https://github.com/example/list.git"}
            pin={"download_command_sha256":"a"*64,"git_repositories":repos,"root_origins":roots,"gitlink_overrides":{"list":override},"archive_root_relative":"."}
            result=p.recursive_witness(root,"fixture","a"*64,repos,pin,archive_cwd=root)
            self.assertEqual({r["path"] for r in result["selected"]},{".gitmodules","root.c","list/list.txt"})
            self.assertEqual(result["recipe_overridden_gitlinks"],[{"path":"list",**override,"parent_gitlink_acquired":False}])
            self.assertEqual(result["acquired_gitlinks"][0]["commit"],child_id)
            self.assertFalse(result["complete_corresponding_source_verified"])
            with self.assertRaisesRegex(ValueError,"recipe Gitlink override identity drift"):
                p.recursive_witness(root,"fixture","a"*64,repos,{**pin,"gitlink_overrides":{"list":{**override,"parent_commit":"d"*40}}},archive_cwd=root)
            with self.assertRaisesRegex(ValueError,"Gitlink commit differs from parent"):
                p.recursive_witness(root,"fixture","a"*64,repos,{**pin,"gitlink_overrides":{}},archive_cwd=root)
            outer=home/"multi";outer.mkdir();multi_repos=[];multi_roots={}
            for rel in ("headers","loader"):
                repo=outer/rel;repo.mkdir();init(repo);(repo/"source.c").write_text(rel);git(repo,"add","source.c");cid=commit(repo)
                multi_repos.append(identity(repo,rel));multi_roots[rel]={"public_origin":"https://github.com/example/"+rel+".git","recipe_revision":cid,"actual_commit":cid}
            multi={"download_command_sha256":"a"*64,"git_repositories":multi_repos,"root_origins":multi_roots,"gitlink_overrides":{},"archive_root_relative":"."}
            actual=p.recursive_witness(outer,"multi","a"*64,multi_repos,multi,archive_cwd=outer)
            self.assertEqual({r["path"] for r in actual["selected"]},{"headers/source.c","loader/source.c"})
            with self.assertRaisesRegex(ValueError,"unbound recursive source repository"):
                p.recursive_witness(outer,"multi","a"*64,multi_repos,{**multi,"root_origins":{"headers":multi_roots["headers"]}},archive_cwd=outer)
            nested={"download_command_sha256":"a"*64,"git_repositories":[multi_repos[0]],"root_origins":{"headers":multi_roots["headers"]},"gitlink_overrides":{},"archive_root_relative":"headers"}
            selected=p.recursive_witness(outer,"nested","a"*64,[multi_repos[0]],nested,archive_cwd=outer/"headers")
            self.assertEqual({r["path"] for r in selected["selected"]},{"source.c"})
            self.assertEqual(selected["archive_root_relative"],"headers")
            with self.assertRaisesRegex(ValueError,"archive root differs"):
                p.recursive_witness(outer,"nested","a"*64,[multi_repos[0]],nested,archive_cwd=outer)

    def test_shaderc_fixed_deps_parser_does_not_execute_expressions(self):
        raw=b"use_relative_paths = True\nvars = {'org':'https://github.com/example', 'rev':'"+b"a"*40+b"'}\ndeps = {'third_party/dep': Var('org') + '/dep.git@' + Var('rev')}\n"
        actual=p.shaderc_deps_roots(raw)
        self.assertEqual(actual,{"third_party/dep":{"public_origin":"https://github.com/example/dep.git","recipe_revision":"a"*40,"actual_commit":"a"*40}})
        for bad in (raw.replace(b"Var('org')",b"__import__('os').system('not executed')"),
                    raw.replace(b"'third_party/dep'",b"'../outside'"),raw.replace(b"https://github.com/example",b"https://user@github.com/example"),
                    raw+b"deps = {}\n",raw.replace(b"Var('rev')",b"Var('unknown')")):
            with self.subTest(bad=bad),self.assertRaises(ValueError):p.shaderc_deps_roots(bad)

    @unittest.skipUnless(shutil.which("git"),"Git fixture")
    def test_shaderc_deps_and_acquisition_driver_bound_to_root_git_tree(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();(root/"utils").mkdir()
            def git(*args):return subprocess.check_output(["git","-C",str(root),*args],stderr=subprocess.DEVNULL)
            git("init","-q");git("config","user.email","fixture@example.invalid");git("config","user.name","Fixture")
            origins={f"third_party/dep{i}":{"public_origin":f"https://github.com/example/dep{i}.git","recipe_revision":"a"*40,"actual_commit":"a"*40} for i in range(7)}
            raw=("use_relative_paths = True\nvars = {}\ndeps = "+repr({n:r["public_origin"]+"@"+r["actual_commit"] for n,r in origins.items()})+"\n").encode()
            (root/"DEPS").write_bytes(raw);(root/"utils"/"git-sync-deps").write_bytes(b"public fixture driver\n")
            git("add","--all");git("commit","-qm","fixture")
            head=git("rev-parse","HEAD").decode().strip();tree=git("rev-parse","HEAD^{tree}").decode().strip();listing=git("ls-tree","-r","-z","--full-tree",head)
            pin={"git_repositories":[{"relative_repository":".","commit":head,"tree":tree,"git_tree_listing_sha256":hashlib.sha256(listing).hexdigest(),"gitlink_count":0}],
                 "shaderc_deps_git_blob":git("hash-object","DEPS").decode().strip(),"shaderc_driver_git_blob":git("hash-object","utils/git-sync-deps").decode().strip(),
                 "root_origins":{".":{"public_origin":"https://github.com/example/root.git","recipe_revision":head,"actual_commit":head},**origins}}
            p.verify_shaderc_deps(root,pin)
            with self.assertRaisesRegex(ValueError,"exact fixed dependency scope differs"):
                p.verify_shaderc_deps(root,{**pin,"root_origins":{".":pin["root_origins"]["."]}})
            (root/"utils"/"git-sync-deps").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError,"blob differs"):p.verify_shaderc_deps(root,pin)

    def test_source_witness_excludes_symlink_chain_escape_without_copying_target(self):
        rows=[{"path":"dir/ln","type":"symlink","link_target":".."},
              {"path":"dir/link","type":"symlink","link_target":"ln/../outside"},
              {"path":"dir/file","type":"file","link_target":None},
              {"path":"dir/valid","type":"symlink","link_target":"file"},
              {"path":"dir/dependent","type":"symlink","link_target":"link"}]
        excluded=[];selected=p.prune_unresolved_links(rows,excluded)
        self.assertEqual({r["path"] for r in selected},{"dir/ln","dir/file","dir/valid"})
        self.assertEqual({r["path"] for r in excluded},{"dir/link","dir/dependent"})

    def test_public_gitlink_url_scope(self):
        origin="https://github.com/owner/root.git"
        self.assertEqual(p.exact_public_git_url(origin,"../child.git"),"https://github.com/owner/child.git")
        for url in ("file:///private/repo","https://user@github.com/owner/child.git","https://github.com/owner/child.git?token=x","https://unknown.invalid/repo","../../../../private/../bad","//unknown.invalid/repo"):
            with self.subTest(url=url):
                self.assertIsNone(p.exact_public_git_url(origin,url))

    def test_fixed_vendor_selection_checks_lock_and_per_file_digest(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve()
            def put(name,raw):
                f=root/name;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(raw);return hashlib.sha256(raw).hexdigest()
            digest="a"*64
            lock=f'[[package]]\nname="demo"\nversion="1.0.0"\nsource="registry+https://github.com/rust-lang/crates.io-index"\nchecksum="{digest}"\n'.encode()
            locksha=put("Cargo.lock",lock);config=put(".cargo/config.toml",b"reviewed fixed config")
            file_sha=put("vendor/demo-1.0.0/src.rs",b"source")
            put("vendor/demo-1.0.0/.cargo-checksum.json",json.dumps({"files":{"src.rs":file_sha},"package":digest}).encode())
            rust={"source_commit":"b"*40,"effective_lock_sha256":locksha,"tracked_lock_git_blob":"c"*40,"tracked_lock_sha256":locksha,
                  "vendor":{"registry_inventory_sha256":"d"*64,"registry_packages":1,"vendor_config_sha256":config,"vendor_members":1,"vendor_payload_bytes":6}}
            values=list(p.vendor_rows(root,rust,{"vendor_receipt":rust}))
            self.assertEqual({r["path"] for r,_ in values},{".cargo/config.toml","vendor/demo-1.0.0/.cargo-checksum.json","vendor/demo-1.0.0/src.rs"})
            (root/"vendor/demo-1.0.0/src.rs").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError,"checksum changed"):list(p.vendor_rows(root,rust,{"vendor_receipt":rust}))


if __name__=="__main__":unittest.main()
