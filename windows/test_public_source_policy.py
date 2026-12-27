import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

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
