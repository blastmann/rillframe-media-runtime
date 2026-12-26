import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from candidate_manifest import manifest

REV = "a" * 40
ENV = {
    "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "blastmann/rillframe-media-runtime",
    "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_RUN_ID": "42", "GITHUB_SHA": REV, "RILLFRAME_CANDIDATE_VERSION": "0.2.0",
}


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "out"
        self.evidence = Path(self.tmp.name) / "evidence"
        (self.out / "build").mkdir(parents=True)
        (self.out / "runtime").mkdir()
        self.evidence.mkdir()
        (self.out / "build/recipe.txt").write_bytes((REV+"\n").encode())
        self.binary = self.out / "runtime/libmpv-2.dll"
        self.binary.write_bytes(b"synthetic DLL")
        self.intake = {
            "schema": "rillframe-windows-media-link-evidence-intake-v1", "recipe_revision": REV,
            "run_id": 42, "run_attempt": 1, "linked_binary_sha256": "c"*64,
            "packaged_binary_sha256": hashlib.sha256(self.binary.read_bytes()).hexdigest(),
            "strip_reproduction_matches": True, "materials": [],
            "producer_receipt_shape_complete": False, "actual_link_closure_verified": False,
            "release_authorized": False,
        }
        self.pointer = {
            "schema": "rillframe-windows-media-link-intake-pointer-v1", "recipe_revision": REV,
            "run_id": 42, "run_attempt": 1, "linked_binary_sha256": "c"*64,
            "runtime_binary_sha256": self.intake["packaged_binary_sha256"],
            "review_artifact_name": "rillframe-media-windows-link-evidence-"+REV,
            "release_authorized": False, "producer_link_intake_sha256": "",
        }
        self.save()

    def save(self):
        raw = json.dumps(self.intake).encode()
        (self.evidence / "producer-link-intake.json").write_bytes(raw)
        self.pointer["producer_link_intake_sha256"] = hashlib.sha256(raw).hexdigest()
        (self.out / "build/link-evidence-identity.json").write_text(json.dumps(self.pointer))

    def read(self, env=ENV):
        return manifest(self.out, self.evidence, env)

    def test_candidate_has_versioned_isolated_names_and_false_claims(self):
        data = self.read()
        self.assertEqual(data["runtime_artifact_name"], "rillframe-media-windows-x64-candidate-0.2.0-"+REV)
        self.assertEqual(data["link_evidence_artifact_name"], self.pointer["review_artifact_name"])
        self.assertTrue(data["same_run_link_evidence_bound"])
        for key in ("full_corresponding_source_verified", "notice_completeness_verified",
                    "actual_link_closure_verified", "source_assembly_verified", "relink_verified",
                    "historical_binary_correspondence_verified", "release_authorized"):
            self.assertIs(data[key], False)
        self.assertNotIn("artifact_id", data)
        self.assertNotIn("artifact_zip_sha256", data)

    def test_wrong_dispatch_or_version_rejected(self):
        for key, value in {"GITHUB_ACTIONS":"false", "GITHUB_REPOSITORY":"other/repo",
                           "GITHUB_EVENT_NAME":"push", "GITHUB_RUN_ATTEMPT":"2",
                           "GITHUB_RUN_ID":"43", "GITHUB_SHA":"b"*40,
                           "RILLFRAME_CANDIDATE_VERSION":"0.2.0\n"}.items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.read({**ENV,key:value})

    def test_false_closure_or_mismatched_run_cannot_be_forged(self):
        for field, wrong in {"actual_link_closure_verified": True,
                             "producer_receipt_shape_complete": True,
                             "release_authorized": True,
                             "strip_reproduction_matches": False,
                             "run_id": 43, "run_attempt": True}.items():
            original = self.intake[field]
            with self.subTest(field=field):
                self.intake[field] = wrong
                self.save()
                with self.assertRaises(ValueError):
                    self.read()
            self.intake[field] = original
        self.save()
        self.binary.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.read()

    def test_missing_link_evidence_rejected(self):
        (self.evidence / "producer-link-intake.json").unlink()
        with self.assertRaises(ValueError):
            self.read()
