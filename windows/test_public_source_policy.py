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
        librsvg=policy["explicit_origin_candidates"]["99-librsvg"]
        self.assertEqual(librsvg["git_repository"]["gitlink_count"],2)
        unresolved=p.witness(Path("."),"99-librsvg",librsvg["download_command_sha256"],[librsvg["git_repository"]],policy,rust=librsvg["vendor_receipt"])
        self.assertEqual(unresolved["status"],"UNRESOLVED_SOURCE_ACQUISITION")
        self.assertFalse(unresolved["selected"]);self.assertFalse(unresolved["tracked_selection_complete"])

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
