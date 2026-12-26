import hashlib
from pathlib import Path
import tempfile
import unittest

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

    def test_invalid_download_bytes_refused(self):
        with self.assertRaises(ValueError):p.acquisition_script(b"#!/bin/bash\n")


if __name__=="__main__":unittest.main()
