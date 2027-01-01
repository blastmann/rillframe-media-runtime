"""Admission and verifier contracts. No public requests, source collection or NDK."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import android_link_trusted_job as J
import android_link_trusted_verify as V
import test_android_link_trusted_owner as owner_fixture

D, E, T = J.D, J.E, J.T
ROOT = Path(J.__file__).resolve().parents[1]


class JobTests(unittest.TestCase):
    def setUp(self):
        fixture = owner_fixture.OwnerTests()
        fixture.setUp()
        self.env = dict(fixture.env, RF_RECIPE_SHA="a"*40, GITHUB_ACTIONS="true",
                        RF_EXECUTOR="github-hosted", RUNNER_OS="Linux", GITHUB_JOB="build",
                        RF_GPL_REVIEW="a"*40 + ":0.2.1")
        self.head = "a"*40
        self.ref = "refs/heads/rf-review/gpl/0.2.1/123-1"
        self.rows = [self.head + "\t" + r for r in (self.ref, D.MAIN)]

    def test_review_requires_remote_main_and_exact_run(self):
        with patch.object(subprocess, "check_output", return_value=self.head):
            with patch.object(D, "lookup", return_value=self.rows) as read:
                subject = D.approve(self.env)
                read.assert_called_once_with(self.ref)
                self.assertEqual(D.receipt(subject)["ref"], self.ref)
            for values in ([], self.rows[1:], self.rows[:1],
                           [self.rows[0].replace("123-1", "124-1"), self.rows[1]],
                           [self.rows[0], self.rows[1].replace(self.head, "b"*40)],
                           [self.rows[0].replace(self.head, "b"*40), self.rows[1]]):
                with self.subTest(rows=values), patch.object(D, "lookup", return_value=values), self.assertRaises(ValueError):
                    D.approve(self.env)

    def test_private_review_index_is_late_bound_and_run_specific(self):
        subject = D.request(self.env)
        prefix = "refs/heads/rf-intake/gpl/0.2.1/123-1/"
        pin = "d"*64
        row = self.head + "\t" + prefix + pin
        with patch.object(D, "lookup", return_value=[self.rows[1], row]) as read:
            self.assertEqual(D.intake_pin(subject), pin)
            read.assert_called_once_with(prefix + "*")
        for bad in (row.replace("123-1", "124-1"), row.replace(self.head, "0"*40), row + "x"):
            with patch.object(D, "lookup", return_value=[self.rows[1], bad]), self.assertRaises(ValueError):
                D.intake_pin(subject)

    def test_approval_wait_is_bounded(self):
        with patch.object(subprocess, "check_output", return_value=self.head), \
                patch.object(D, "lookup", return_value=self.rows[1:]), \
                patch.object(D.time, "monotonic", side_effect=[0, 601]), self.assertRaisesRegex(ValueError, "RUN_UNAPPROVED"):
            D.approve(self.env, wait=True)

    def test_invalid_request_never_reads_remote(self):
        with patch.object(D, "lookup") as remote:
            for key in J.CONTEXT:
                env = dict(self.env)
                env.pop(key)
                with self.subTest(key=key), self.assertRaises((ValueError, KeyError)):
                    D.approve(env)
            for version in ("0.2.0", "0.1.0", "0.0.1"):
                with self.assertRaises(ValueError):
                    D.approve(dict(self.env, RILLFRAME_CANDIDATE_VERSION=version,
                                   RF_GPL_REVIEW=self.head + ":" + version))
            remote.assert_not_called()

    def test_workflow_is_single_job_private_route(self):
        source = (ROOT / ".github/workflows/android.yml").read_text()
        self.assertNotIn("secrets.", source)
        self.assertIn("contents: read", source)
        self.assertIn("persist-credentials: false", source)
        self.assertEqual(source.count("actions/upload-artifact@"), 1)
        self.assertLess(source.index("job.py authorize"), source.index("Prepare Linux build tools"))
        self.assertLess(source.index("job.py authorize"), source.index("job.py collect"))
        for name in ("Build and inspect three Android ABIs", "Save verified immutable", "actions/upload-artifact@"):
            step = next(part for part in source.split("\n      - ") if name in part)
            self.assertIn("if: inputs.trusted_evidence != true", step)
        build = (ROOT / "android/build.sh").read_text()
        stop = build.index('if [[ "$trusted_mode" != off ]]; then')
        self.assertLess(build.index("source_evidence.py finalize"), stop)
        self.assertLess(build.index("exit 0", stop), build.index("source include/depinfo.sh"))

    def test_verifier_missing_intake_holds(self):
        with self.assertRaisesRegex(ValueError, "INTAKE_MISSING"):
            V.normalize(Path("/not-read"), {}, "", 123)

    def test_observation_is_closed_and_cannot_downgrade_live(self):
        fields = dict.fromkeys(J.Result.OBSERVATION_KEYS, "a"*64)
        fields["reviewRulesSha256"] = J.A.review_rules()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            J.Result.emit("COMPLETE", J.Result.OBSERVED, **fields, evidenceSha256=E.digest(E.canonical(fields)))
        raw = out.getvalue().encode()
        row = E.strict_json(raw)
        self.assertIsNone(row["candidateArtifactSha256"])
        self.assertEqual(J.response(raw, 0, "", "a"*64)[1], J.Result.OBSERVED)
        for intake in ("missing", "invalid", "b"*64):
            with self.assertRaises(ValueError):
                J.response(raw, 0, intake, "a"*64)
        for delta in (dict(selectedOutputsSha256="c"*64), dict(archiveOccurrencesSha256="d"*64),
                      dict(candidateArtifactSha256="a"*64), dict(normalizedVerified=True),
                      dict(sourceAttributionVerified=True), dict(path="/private"), dict(reason="OK")):
            with self.assertRaises(ValueError):
                J.response(E.canonical(dict(row, **delta)), 0, "", "a"*64)
        with self.assertRaises(ValueError):
            J.response(raw, 0, "", "b"*64)

    def test_live_missing_fails_after_native_check(self):
        hashes, marks = {}, []
        with patch.object(V, "verify_native", return_value="a"*64), patch.object(V, "inventory"), \
                self.assertRaisesRegex(ValueError, "INTAKE_MISSING"):
            V.finish(None, {"subject": {"runId": 123}}, {}, "missing", marks.append, hashes)
        self.assertEqual(marks, ["INVENTORY", "NORMALIZE"])
        self.assertEqual(hashes, {"nativeSha256": "a"*64})

    def test_final_approval_required_before_any_verified_hash_is_returned(self):
        subject = D.request(self.env)
        for phase, code in (("COMPLETE", J.Result.OBSERVED), ("NORMALIZE", "INTAKE_MISSING"), ("COMPLETE", "OK")):
            result = phase, code, {"nativeSha256": "a"*64}
            marks, public = [], {}
            with patch.object(subprocess, "check_output", return_value=self.head), \
                    patch.object(D, "lookup", return_value=self.rows[1:]), self.assertRaisesRegex(ValueError, "RUN_UNAPPROVED"):
                public.update(J.approved_result(result, self.env, subject, marks.append)[2])
            self.assertEqual((marks, public), (["ADMISSION"], {}))
            with patch.object(D, "approve", return_value=dict(subject, runId=456)), self.assertRaisesRegex(
                    ValueError, "ADMISSION_CHANGED"):
                J.approved_result(result, self.env, subject, marks.append)
            with patch.object(D, "approve", return_value=subject):
                self.assertEqual(J.approved_result(result, self.env, subject, marks.append), result)

    def test_public_receipt_is_closed(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            J.Result.emit("NORMALIZE", "INTAKE_MISSING", nativeSha256="a"*64)
        row = E.strict_json(out.getvalue().encode())
        self.assertEqual(J.response(E.canonical(row), 125)[1], "INTAKE_MISSING")
        for delta in (dict(path="/private/secret"), dict(nativeSha256="private"), dict(stage="arbitrary"),
                      dict(reason="OK"), dict(releaseAuthorized=True), dict(normalizedSha256="b"*64)):
            with self.assertRaises(ValueError):
                J.response(E.canonical(dict(row, **delta)), 125)
        self.assertEqual(J.Result.reason(ValueError("confidential string")), "INVALID_DATA")

    @unittest.skipUnless(sys.platform == "linux" and os.getuid(), "requires nonroot Linux")
    def test_isolated_verifier_rejects_untrusted_observation(self):
        with tempfile.TemporaryDirectory() as tmp:
            private = Path(tmp).resolve()
            for n in ("home", "tmp"):
                (private / n).mkdir(mode=0o700)
            T.write_json(private / "observations.json", {"subject":{"toolSha256": "0"*64}})
            pin = J.C.digest(private / "observations.json")
            stage, code, hashes = J.verifier(ROOT, private, pin, self.env, "")
            self.assertEqual((stage, code, hashes), ("VERIFY", "TRUSTED_SOURCE_TOOL", {}))
