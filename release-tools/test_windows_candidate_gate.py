"""A structural ZIP check cannot authorize fresh Windows candidate distribution."""
import importlib.util
import json
from tempfile import TemporaryDirectory
from zipfile import ZipFile
from pathlib import Path
import unittest
from unittest.mock import patch
import sys

spec = importlib.util.spec_from_file_location("media_release", Path(__file__).with_name("release-runtime.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class WindowsGateTests(unittest.TestCase):
    def test_windows_check_or_publish_rejects_before_artifact_or_release_access(self):
        for publish in ([], ["--publish"]):
            argv = ["release-runtime.py","--platform","windows","--version","0.2.0","--run-id","42",*publish]
            with self.subTest(publish=publish), patch.object(sys,"argv",argv), \
                 patch.object(module,"run_metadata") as run, patch.object(module,"original_artifact") as artifact, \
                 patch.object(module,"release") as release:
                with self.assertRaisesRegex(ValueError,"corresponding sources, notices, actual link closure and relink"):
                    module.main()
                run.assert_not_called()
                artifact.assert_not_called()
                release.assert_not_called()

    def test_candidate_does_not_pass_legacy_media_check_even_if_crafted(self):
        # No claimed receipt can bypass the unimplemented closure verifier.
        with TemporaryDirectory() as tmp:
            path = Path(tmp)/"runtime.zip"
            with self.assertRaisesRegex(ValueError,"Windows promotion blocked"):
                module.check_media(path,"windows","a"*40)
            for missing in ("full_corresponding_source_verified","notice_completeness_verified",
                            "actual_link_closure_verified","relink_verified",None):
                receipt = {key:True for key in ("full_corresponding_source_verified",
                            "notice_completeness_verified","actual_link_closure_verified",
                            "relink_verified","release_authorized") if key != missing}
                with ZipFile(path,"w") as archive:
                    archive.writestr("build/fresh-candidate.json",json.dumps(receipt))
                    archive.writestr("runtime/libmpv-2.dll",b"synthetic")
                with self.subTest(missing=missing), self.assertRaisesRegex(ValueError,"Windows promotion blocked"):
                    module.check_media(path,"windows","a"*40)

    def test_android_remains_on_existing_validation_lane(self):
        module.require_supported_promotion("android")
