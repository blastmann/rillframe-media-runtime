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


@unittest.skipUnless(sys.platform == "linux" and os.getuid(), "requires nonroot Linux")
class SourceStartupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.repo = self.base / "repo"
        self.script = self.repo / "android/build.sh"
        fixture = JobTests()
        fixture.setUp()
        # Block every network transport even on the real script's first fetch.
        self.env = dict(fixture.env, GIT_ALLOW_PROTOCOL="file", GIT_CONFIG_NOSYSTEM="1")
        self.report = {}

    def run_source(self, script=None):
        if script is not None:
            self.script.parent.mkdir(parents=True)
            self.script.write_text('set -euo pipefail\n[[ "$1" == --trusted-sources-only ]]\n' + script)
        try:
            J.sources(self.repo, self.base, self.env, self.report)
        finally:
            print("source-fixture", self._testMethodName, self.report, flush=True)
            self.assertTrue(self.report["cleanupVerified"])
            self.assertNotIn(str(self.base), str(self.report))

    def test_real_startup_blocks_network_at_first_git_fetch(self):
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        J.checkout(ROOT, self.repo, revision)
        with self.assertRaisesRegex(ValueError, "SOURCE_FAILED"):
            self.run_source()
        self.assertEqual((self.report["ordinal"], self.report["rootState"], self.report["primary"]),
                         (1, "EXITED", "FATAL_128"))
        self.assertIn(self.report["marker"], ("INIT", "FETCH"))
        self.assertFalse((self.repo / "out/android-runtime.zip").exists())

    def test_local_git_tree_substitutions_and_no_auto_maintenance(self):
        self.run_source("""
            git init -q seed
            echo fixture > seed/file
            git -C seed add file
            git -C seed -c user.name=Fixture -c user.email=test@example.invalid commit -qm fixture
            pin=$(git -C seed rev-parse HEAD)
            git init -q clone
            [[ $(git -C clone config --get maintenance.auto) == false ]]
            git -C clone fetch --quiet --depth=1 "file://$PWD/seed" "$pin"
            git -C clone checkout -q --detach FETCH_HEAD
            [[ $(git -C clone rev-parse HEAD) == "$pin" ]]
            mkdir -p out/build
            touch out/build/source-evidence.json
        """)
        self.assertEqual((self.report["primary"], self.report["adoptedOrdinal"]), ("OK", 0))

    def test_completed_subshell_reaped_while_root_active(self):
        self.run_source("""
            value=$(sleep .02 & echo done)
            [[ "$value" == done ]]
            sleep .35
            mkdir -p out/build
            touch out/build/source-evidence.json
        """)
        self.assertEqual((self.report["primary"], self.report["reaped"]), ("OK", 1))
        self.assertEqual(self.report["session"], "SAME")
        self.assertEqual(self.report["rootAtAdoption"], "ALIVE")

    def test_primary_failure_not_masked_by_completed_child(self):
        with self.assertRaisesRegex(ValueError, "SOURCE_FAILED"):
            self.run_source("sleep .03; sleep .01 & exit 23")
        self.assertEqual((self.report["primary"], self.report["adoptedState"], self.report["reaped"]),
                         ("NONZERO", "EXITED", 1))

    def test_adopted_failure_cannot_turn_into_success(self):
        with self.assertRaisesRegex(T.Refused, "ORPHAN"):
            self.run_source("sleep .03; (exit 2) & exit 0")
        self.assertEqual((self.report["primary"], self.report["reaped"]), ("OK", 0))

    def test_exited_detached_adoption_is_still_refused(self):
        with self.assertRaisesRegex(T.Refused, "ORPHAN"):
            self.run_source("sleep .03; (setsid /bin/true &); sleep .35")
        self.assertEqual((self.report["session"], self.report["adoptedState"]), ("OTHER", "EXITED"))

    def check_live(self, prefix, session, end):
        with self.assertRaisesRegex(T.Refused, "ORPHAN"):
            self.run_source(f"sleep .03; ({prefix}sleep 30 & echo $! > pid); {end}")
        self.assertEqual((self.report["adoptedState"], self.report["session"]), ("LIVE", session))
        self.assertIn(self.report["pidfdRole"], ("FIRST_DIRECT", "TRACKED_DESCENDANT"))
        self.assertFalse(Path("/proc", (self.repo / "pid").read_text().strip()).exists())

    def test_live_same_session_killed_after_primary_failure(self):
        self.check_live("", "SAME", "exit 23")
        self.assertEqual(self.report["primary"], "NONZERO")

    def test_detached_killed_even_with_root_alive(self):
        self.check_live("setsid ", "OTHER", "sleep 30")
        self.assertEqual(self.report["rootState"], "ALIVE")

    def test_tracked_descendant_reparent_keeps_pidfd_and_fails(self):
        with self.assertRaisesRegex(T.Refused, "ORPHAN"):
            self.run_source("(sleep 30 & echo $! > pid; sleep .6); sleep 30")
        self.assertEqual(self.report["pidfdRole"], "TRACKED_DESCENDANT")
        self.assertEqual(self.report["adoptedState"], "LIVE")
        self.assertFalse(Path("/proc", (self.repo / "pid").read_text().strip()).exists())
