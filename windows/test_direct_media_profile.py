import hashlib
import json
import unittest
from dataclasses import replace
from unittest.mock import patch

import direct_media_profile as d
import fresh_ffbuild_source_stage as stage
import fresh_libiconv_index as index


class DirectMediaProfile(unittest.TestCase):
    def test_fixed_partitions_and_caps(self):
        self.assertEqual(d.PARTITIONS, ("core", "direct-libs", "windows-rs", "wraps-and-cppwinrt", "subrandr-crates"))
        seen = []
        for name, _, cap in d.GIT_PARTITIONS:
            pins, actual_cap = d.fixed_partition(name)
            self.assertEqual(actual_cap, cap)
            self.assertLessEqual(sum(x.byte_cap for x in pins), cap)
            self.assertLessEqual(cap, stage.RAW_CAP)
            seen.extend(x.role for x in pins)
            for p in pins:
                self.assertEqual(p.spec()[1], p.spec()[2])
                self.assertEqual(p.spec()[-1], "sources/"+p.role)
        self.assertEqual(seen, [x.role for x in d.GIT])
        self.assertEqual(len(set(seen)), 9)
        pins,cap=d.fixed_partition("direct-libs")
        winmd=[p for p in pins if p.role=="winmd"]
        self.assertEqual(len(winmd),1)
        self.assertEqual((winmd[0].url,winmd[0].commit,winmd[0].tree,winmd[0].blobs,winmd[0].observed_bytes,winmd[0].byte_cap),
            ("https://github.com/microsoft/winmd.git","0f1eae3bfa63fa2ba3c2912cbfe72a01db94cc5a","aa5cc24ff545e9eeee75661bb704f9565cb05874",39,823978,823978))
        for v in (None, 1, True, "core/../windows-rs", "external", "subrandr-crates", "wraps-and-cppwinrt"):
            with self.assertRaises(ValueError):
                d.fixed_partition(v)

    def test_actual_inventory_checks(self):
        oid = hashlib.sha1(b"blob 5\0hello").hexdigest()
        rows = [("x", "100644", oid)]
        sizes = {oid: 5}
        pin = replace(d.GIT[0], tree=stage.tree_hash(rows), blobs=1, observed_bytes=5, byte_cap=5)
        self.assertEqual(d.validate_inventory(pin, rows, sizes), 5)
        for bad in ((rows, {oid: 4}), (rows, {oid: True}), (rows, {oid: 5, "x": 0}),
                    (rows+rows, sizes), ([("x", "120000", oid)], sizes), ([("y", "100644", oid)], sizes)):
            with self.assertRaises(ValueError):
                d.validate_inventory(pin, *bad)
        self.assertEqual(d.validate_inventory(replace(pin, observed_bytes=None), rows, sizes), 5)
        with self.assertRaises(ValueError):
            d.validate_inventory(replace(pin, observed_bytes=None, byte_cap=4), rows, sizes)

    def test_same_fetch_metadata_seam(self):
        # Tiny synthetic authentic commit and single shallow marker; no Git
        # process, filesystem extraction, network or real repository required.
        oid = hashlib.sha1(b"blob 5\0hello").hexdigest()
        rows = [("x", "100644", oid)]
        tree = stage.tree_hash(rows)
        body = f"tree {tree}\nparent {'1'*40}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nfixture\n".encode()
        commit = hashlib.sha1(index.raw_object("commit", body)).hexdigest()
        pin = replace(d.GIT[0], tree=tree, commit=commit, blobs=1, observed_bytes=5, byte_cap=5)
        shallow = (commit+"\n").encode()
        with patch.object(d, "GIT", (pin,)), patch.object(d, "GIT_PARTITIONS", (("core", ("mpv",), 10),)), \
             patch.object(stage, "prepare", return_value=("owned", {}, rows, {oid:5})) as prepare, \
             patch.object(index, "capture_metadata", return_value=(body, shallow, {})) as capture:
            result = d.prepare_git_partition("runner", "core")
            self.assertEqual(result[0][-1]["commit_object"]["commit"], commit)
            self.assertEqual(result[0][-1]["schema"], "direct-media-git-metadata-v1")
            self.assertFalse(result[0][-1]["index_reconstructed"])
            self.assertTrue(result[0][-1]["metadata_from_same_fetch"])
            prepare.assert_called_once_with("runner", pin.spec())
            capture.assert_called_once_with("runner", "owned", commit, tree)
            capture.return_value = (body+b"changed", shallow, {})
            with self.assertRaises(ValueError):
                d.prepare_git_partition("runner", "core")

    def synthetic_packages(self):
        return [dict(name=f"crate_{i}",version="1.0.0",source=d.REGISTRY,checksum="a"*64) for i in range(255)] + [dict(name=f"ws{i}",version="0.1.0") for i in range(9)]

    def test_crate_registry_exact_shape(self):
        rows = self.synthetic_packages()
        plan = d._crate_plan(rows)
        self.assertEqual(len(plan), 255)
        self.assertEqual(plan[0]["url"], "https://static.crates.io/crates/crate_0/crate_0-1.0.0.crate")
        for change in ({"source":"git+https://example.invalid/#123"}, {"source":"registry+https://elsewhere.invalid"},
                       {"checksum":"z"*64}, {"name":"../escape"}, {"version":"1.0.0/escape"}, {"name":"crate_1"}):
            bad = list(rows); bad[0] = dict(bad[0], **change)
            with self.assertRaises(ValueError):
                d._crate_plan(bad)
        bad = list(rows); bad[-1] = dict(bad[-1], checksum="a"*64)
        with self.assertRaises(ValueError):
            d._crate_plan(bad)
        with self.assertRaises(ValueError):
            d._crate_plan(rows[:-1])

    def test_plan_deterministic_and_all_claims_false(self):
        packages = self.synthetic_packages()
        with patch.object(d, "verify_small") as verify, patch.object(d.tomllib, "loads", return_value={"version":4,"package":packages}):
            raw = d.canonical_plan(b"fixture")
            self.assertEqual(raw, d.canonical_plan(b"fixture"))
            verify.assert_called_with("subrandr/Cargo.lock", b"fixture")
        p = json.loads(raw)
        self.assertEqual(p["schema"], "direct-media-v1")
        self.assertEqual(p["observed_producer_revision"], "b670371cb88516420d54138609befb6737e7ac8b")
        self.assertEqual(p["producer_build_recipe_revision"], "2016db5553d3d244ebc3bfba0b1732a8b2d154eb")
        self.assertEqual(tuple(x["name"] for x in p["partitions"]), d.PARTITIONS)
        self.assertEqual(p["partitions"][-1]["crate_count"], 255)
        for field in ("full_source_acquired", "complete_source_verified", "build_executed", "historical_correspondence_verified", "notice_policy_approved", "release_authorized"):
            self.assertIs(p[field], False)
        self.assertIs(p["partitions"][-1]["actual_vendor_acquired"], False)
        with self.assertRaises(ValueError):
            d.material_plan(b"fixture")  # exact committed lock checked before TOML

    def test_exact_small_and_archive_identity_gates(self):
        raw = b"fixture"
        digest = hashlib.sha256(raw).hexdigest()
        with patch.object(d, "SMALL", (("file", 7, digest),)), patch.object(d, "WRAP_ASSETS", (("wrap", 1, 7, digest),)), patch.object(d, "CPP_ARCHIVE", ("cpp", "fixed", 7, digest)):
            d.verify_small("file", raw)
            d.verify_archive("wrap", raw)
            d.verify_archive("cpp", raw)
            for fn, role in ((d.verify_small, "file"),(d.verify_archive,"wrap"),(d.verify_archive,"cpp")):
                for wrong in (b"change!", raw+b"x", bytearray(raw)):
                    with self.assertRaises(ValueError):
                        fn(role, wrong)
                with self.assertRaises(ValueError):
                    fn("unknown", raw)


if __name__ == "__main__":
    unittest.main()
