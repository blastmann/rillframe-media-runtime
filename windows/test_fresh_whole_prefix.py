import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import fresh_whole_prefix as p


class Fixtures(unittest.TestCase):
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

    def test_explicit_no_default_raw_upload(self):
        root=Path(__file__).parent.parent
        w=(root/".github/workflows/windows-whole-fresh-prefix.yml").read_text()
        self.assertIn("default: false",w)
        self.assertIn("if: inputs.enable_whole_fresh_prefix",w)
        self.assertIn("windows/fresh_whole_prefix.py run",w)
        self.assertIn("rillframe-whole-fresh-prefix-review.json",w)
        self.assertNotIn("path: out/",w)
        self.assertNotIn("cache-from",w)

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


if __name__=="__main__":unittest.main()
