import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import tarfile
import unittest
from unittest.mock import patch

import public_source_policy as ordinary
import special_source_policy as special
import fresh_whole_prefix as whole
import consumer_package as package
import whole_candidate_handoff as handoff


def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args]).decode().strip()


def create(root, paths):
    root.mkdir(parents=True)
    git(root,"init","-q")
    git(root,"config","core.autocrlf","false")
    git(root,"config","user.email","fixture@example.invalid")
    git(root,"config","user.name","Fixture")
    for name,content in paths.items():
        dest=root/name
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(content)
    git(root,"add",".")
    git(root,"commit","-q","-m","fixture")
    return git(root,"rev-parse","HEAD"),git(root,"rev-parse","HEAD^{tree}")


class SpecialSourceTests(unittest.TestCase):
    def test_exact_original_recipe_instrumentation(self):
        pins=ordinary.public_pins(Path(__file__).with_name("public-source-origin-pins.json"))
        cases={
            "50-amf":'git-mini-clone "https://github.com/GPUOpen-LibrariesAndSDKs/AMF.git" "57ee0cfb0e1a08d9041f77435653794c1b012be0" "."\nrm -rf .git Thirdparty',
            "20-libiconv":'retry-tool sh -c "rm -rf iconv && git clone \'git://git.git.savannah.gnu.org/libiconv.git\' iconv" && git -C iconv checkout "71d2eed23e94264abb1fff81a2caedff0a6ce170"\ncd iconv && retry-tool sh -c "rm -rf gnulib && git clone --filter=blob:none \'https://github.com/coreutils/gnulib.git\' gnulib" && git -C gnulib checkout "8682727b796eb810e023bcdbe9a92f3ae6089952" && rm -rf gnulib/.git',
        }
        for stage, original in cases.items():
            digest=pins["explicit_origin_candidates"][stage]["download_command_sha256"]
            self.assertEqual(special.command_hash(original),digest)
            actual=special.instrument_command(stage,digest,original,pins=pins)
            needle,rel,_=special.SPECIAL[stage]
            call=f"python3 -B /special_source_policy.py snapshot {stage} {digest} {rel} && "
            self.assertIn(call+needle,actual)
            self.assertEqual(actual.replace(call,""),original)
            with self.assertRaises(ValueError):
                special.instrument_command(stage,digest,original+"\necho injected",pins=pins)
        self.assertEqual(special.instrument_command("ordinary","x","echo x",pins=pins),"echo x")

    def test_observed_package_shell_mount_and_original_hash_order(self):
        fixture = r"""
	STAGENAME="$(basename "$STAGE" | sed 's/.sh$//')"
		DLHASH="\$(sha256sum <<<"\$STG" | cut -d" " -f1)"
		eval "set -e; \$STG"
docker run -v "${DL_SCRIPT_DIR}":/stages -v "${PWD}/scripts.d":/scripts.d -v "${PWD}/util/dl_functions.sh":/dl_functions.sh "${REGISTRY}/${REPO}/base:latest${DOCKER_TAG_SUFFIX:-}"
""".encode()
        with patch.dict(whole.PINS,{"download.sh":whole.git_blob(fixture)}):
            ordinary=whole.acquisition_script(fixture)
            observed=whole.acquisition_script(fixture,track_public_sources=True)
        self.assertNotIn("/special_source_policy.py",ordinary)
        self.assertIn(':/special_source_policy.py:ro ',observed)
        hook='STG="\\$(python3 -B /special_source_policy.py instrument "\\$DLNAME" "\\$DLHASH" "\\$STG")"'
        self.assertIn(hook,observed)
        self.assertLess(observed.index("DLHASH="),observed.index(hook))
        self.assertLess(observed.index(hook),observed.index('eval "set -e; \\$STG"'))
        self.assertIn("observe-public-download",observed)

    def test_amf_preserves_only_verified_retained_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"amf"
            commit,tree=create(root,{"amf/public/include/core.h":b"public header\n", "Thirdparty/readme":b"pruned\n", ".env":b"no\n"})
            digest="a"*64
            pin={"commit":commit,"tree":tree,"download_command_sha256":digest,
                 "excluded_path":"Thirdparty","origin":"https://example.invalid/amf"}
            pins={"explicit_origin_candidates":{special.AMF:pin}}
            pre=special.capture(root,special.AMF,digest,pins)
            (root/".git").rename(Path(d)/"removed-amf-git")
            shutil.rmtree(root/"Thirdparty")
            (root/"untracked.txt").write_bytes(b"must not select")
            result=special.final_witness(root,special.AMF,digest,[],pins,pre,archive_cwd=root)
            self.assertEqual([r["path"] for r in result["selected"]],["amf/public/include/core.h"])
            self.assertEqual({r["reason"] for r in result["excluded"]},{"recipe_removed","sensitive_name_unreviewed"})
            self.assertFalse(result["tracked_selection_complete"])
            self.assertFalse(result["source_rights_reviewed"])
            (root/"amf/public/include/core.h").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                special.final_witness(root,special.AMF,digest,[],pins,pre,archive_cwd=root)

    def test_gnulib_pre_prune_and_iconv_post_download(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            iconv=root/"iconv"
            outer,outer_tree=create(iconv,{"configure.ac":b"configure\n"})
            gnulib=iconv/"gnulib"
            commit,tree=create(gnulib,{"lib/gnulib.c":b"gnulib\n",".env":b"unreviewed\n"})
            digest="b"*64
            pin={"gnulib_commit":commit,"gnulib_tree":tree,"download_command_sha256":digest,
                 "origin":"https://example.invalid/iconv","gnulib_origin":"https://example.invalid/gnulib"}
            pins={"explicit_origin_candidates":{special.ICONV:pin}}
            pre=special.capture(gnulib,special.ICONV,digest,pins)
            (gnulib/".git").rename(root/"removed-gnulib-git")
            repo,_=special.identity(iconv,outer,tree=outer_tree,relative="iconv")
            with patch.object(special,"ICONV_COMMIT",outer):
                result=special.final_witness(root,special.ICONV,digest,[repo],pins,pre,archive_cwd=iconv)
                self.assertEqual([r["path"] for r in result["selected"]],["configure.ac","gnulib/lib/gnulib.c"])
                self.assertFalse(result["tracked_selection_complete"])
                self.assertEqual(result["excluded"],[{"path":"gnulib/.env","reason":"sensitive_name_unreviewed"}])
                self.assertEqual(result["archive_root_relative"],"iconv")
                for invalid in ("iconv/../bad","iconv/","iconv//bad"):
                    with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                        special.final_witness(root,special.ICONV,digest,[repo],pins,
                            {**pre,"excluded":[{"path":invalid,"reason":"sensitive_name_unreviewed"}]},archive_cwd=iconv)
                with self.assertRaisesRegex(ValueError,"archive root differs"):
                    special.final_witness(root,special.ICONV,digest,[repo],pins,pre,archive_cwd=root)
                # Upstream tar executes after cd iconv, not at WORKDIR.
                source=root/"source.tar.xz"
                with tarfile.open(source,"w:xz") as tar:
                    for rel in ("configure.ac","gnulib/lib/gnulib.c","gnulib/.env"):
                        tar.add(iconv/rel,arcname=rel,recursive=False)
                dest=root/"selected.tar.xz"
                receipt=package.source_without_git(source,handoff.file_identity(source),dest,result)
                self.assertEqual(receipt["unknown_payload_member_count"],0)
                with tarfile.open(dest,"r:xz") as tar:
                    self.assertEqual(set(tar.getnames()),{"configure.ac","gnulib/lib/gnulib.c"})
                with self.assertRaises(ValueError):
                    special.final_witness(root,special.ICONV,digest,[],pins,pre,archive_cwd=iconv)
                (gnulib/"lib/gnulib.c").write_bytes(b"tampered")
                with self.assertRaises(ValueError):
                    special.final_witness(root,special.ICONV,digest,[repo],pins,pre,archive_cwd=iconv)

    def test_pristine_snapshot_rejects_drift_and_duplicate_json(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"git"
            commit,tree=create(root,{"one":b"one"})
            with self.assertRaises(ValueError):
                special.selection(root,commit,tree="0"*40)
            (root/"one").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                special.selection(root,commit,tree=tree)
            path=Path(d)/"witness"
            path.write_bytes(b'{"a":1,"a":2}\n')
            with self.assertRaises(ValueError):
                special.read_snapshot(path)


if __name__=="__main__":
    unittest.main()
