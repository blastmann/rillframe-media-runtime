"""Check that the Android producer cannot bypass the original-artifact promoter."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PRODUCER = ROOT / ".github/workflows/android.yml"
PROMOTER = ROOT / ".github/workflows/promote-runtime.yml"


class AndroidProducerGateTests(unittest.TestCase):
    def test_producer_is_manual_read_only_and_preserves_original_artifact(self):
        source = PRODUCER.read_text()
        trigger, jobs = source.split("\njobs:\n", 1)
        self.assertEqual(re.findall(r"^  ([a-z_]+):\s*$", trigger.split("on:\n", 1)[1].split("permissions:\n")[0], re.M),
                         ["workflow_dispatch"])
        self.assertTrue(trigger.endswith("permissions:\n  contents: read"))
        self.assertEqual(re.findall(r"^  ([a-z_]+):\s*$", jobs, re.M), ["build"])
        self.assertNotIn("contents: write", source)
        self.assertNotIn("GH_TOKEN", source)
        self.assertNotIn("gh release", source)
        self.assertNotIn("download-artifact", source)
        self.assertIn("run: bash android/build.sh", source)
        self.assertIn('name="rillframe-media-android-$GITHUB_SHA"', source)
        self.assertIn('name="rillframe-media-android-candidate-$VERSION-$GITHUB_SHA"', source)
        self.assertIn("name: ${{ steps.candidate.outputs.runtime_name }}\n", source)
        self.assertIn("path: out/\n", source)

    def gate_script(self):
        source = PRODUCER.read_text()
        first_step = source.split("    steps:\n", 1)[1].split("\n      - uses:", 1)[0]
        self.assertTrue(first_step.startswith("      - name: Validate candidate request and reject direct publication\n"))
        self.assertIn("          PUBLISH: ${{ inputs.publish_release }}\n", first_step)
        script = first_step.split("        run: |\n", 1)[1]
        self.assertIn('[[ "$PUBLISH" == false ]] ||', script)
        self.assertIn("exit 1", script)
        return "\n".join(line[10:] for line in script.splitlines())

    def test_first_step_rejects_direct_publication_before_checkout(self):
        self.gate_script()

    def test_gate_actual_shell_accepts_only_false_and_exact_caller(self):
        script = self.gate_script()
        bash = Path("/bin/bash") if os.name == "posix" else Path("C:/Program Files/Git/bin/bash.exe")
        if not bash.is_file(): self.skipTest("No fixed Bash; do not invoke WSL")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "github-output"
            standalone = "blastmann/rillframe-media-runtime/.github/workflows/android.yml@refs/heads/main"
            unified = "blastmann/rillframe-media-runtime/.github/workflows/build-runtime-candidate.yml@refs/heads/main"
            env = {**os.environ, "PUBLISH": "false", "PROFILE": "gpl", "VERSION": "", "GITHUB_REPOSITORY": "blastmann/rillframe-media-runtime",
                   "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_SHA": "a"*40, "GITHUB_WORKFLOW_REF": standalone,
                   "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_OUTPUT": output.as_posix()}
            def run(overrides, expected):
                output.write_text("")
                actual = {**env, **overrides}
                if actual.get("PUBLISH") is None: actual.pop("PUBLISH", None)
                proc = subprocess.run([str(bash), "-c", script], env=actual, capture_output=True, timeout=10)
                if expected is None:
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertEqual(output.read_text(), "")
                else:
                    self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors="replace"))
                    self.assertEqual(output.read_text(), "runtime_name=" + expected + "\n")
            run({}, "rillframe-media-android-" + "a"*40)
            for value in ("true", "", "unexpected", None):
                run({"PUBLISH": value}, None)
            selected = {"VERSION": "0.2.0", "GITHUB_WORKFLOW_REF": standalone}
            run(selected, "rillframe-media-android-candidate-0.2.0-" + "a"*40)
            for overrides in ({"PUBLISH": "true"}, {"GITHUB_RUN_ATTEMPT": "2"},
                              {"GITHUB_REF": "refs/heads/other"}, {"GITHUB_EVENT_NAME": "push"},
                              {"GITHUB_WORKFLOW_REF": "other"}, {"GITHUB_WORKFLOW_REF": unified}):
                run({**selected, **overrides}, None)
            lgpl = {**selected, "PROFILE": "lgpl"}
            run(lgpl, "rillframe-media-android-candidate-lgpl-0.2.0-" + "a"*40)
            for overrides in ({"PUBLISH": "true"}, {"VERSION": ""}, {"GITHUB_RUN_ATTEMPT": "2"},
                              {"GITHUB_REF": "refs/heads/other"}, {"GITHUB_EVENT_NAME": "push"},
                              {"GITHUB_WORKFLOW_REF": unified}, {"PROFILE": "LGPL"}, {"PROFILE": ""}):
                run({**lgpl, **overrides}, None)
            run({"PROFILE":"lgpl"}, None)
            evidence={"LINK_EVIDENCE":"true","VERSION":"0.2.1"}
            run(evidence,None)
            for overrides in ({"PUBLISH":"true"},{"VERSION":"0.2.0"},{"VERSION":""},
                              {"PROFILE":"lgpl"},{"RELEASE_VERSION":"0.2.1"},{"GITHUB_RUN_ATTEMPT":"2"},
                              {"GITHUB_REF":"refs/heads/other"},{"GITHUB_WORKFLOW_REF":unified},
                              {"LINK_EVIDENCE":"unexpected"}):
                run({**evidence,**overrides},None)
            preflight={"LINK_PREFLIGHT":"true"}
            run(preflight,"rillframe-media-android-evidence-preflight-"+"a"*40)
            for overrides in ({"PUBLISH":"true"},{"VERSION":"0.2.1"},{"RELEASE_VERSION":"0.2.1"},
                              {"PROFILE":"lgpl"},{"GITHUB_RUN_ATTEMPT":"2"},{"LINK_EVIDENCE":"true"},
                              {"GITHUB_REF":"refs/heads/other"},{"GITHUB_WORKFLOW_REF":unified}):
                run({**preflight,**overrides},None)
            trusted={"TRUSTED_PREFLIGHT":"true"}
            run(trusted,"rillframe-media-android-trusted-evidence-preflight-"+"a"*40)
            for overrides in ({"PUBLISH":"true"},{"VERSION":"0.2.1"},{"RELEASE_VERSION":"0.2.1"},
                              {"PROFILE":"lgpl"},{"GITHUB_RUN_ATTEMPT":"2"},{"LINK_EVIDENCE":"true"},
                              {"LINK_PREFLIGHT":"true"},{"TRUSTED_EVIDENCE":"true"},
                              {"GITHUB_REF":"refs/heads/other"},{"GITHUB_WORKFLOW_REF":unified}):
                run({**trusted,**overrides},None)
            run({"TRUSTED_EVIDENCE":"true","VERSION":"0.2.1"},None)
            observed = dict(TRUSTED_EVIDENCE="true", VERSION="0.2.1", GITHUB_RUN_ID="123",
                            RF_GPL_REVIEW="a"*40 + ":0.2.1")
            run(observed, "rillframe-media-android-observation-123")
            for bad in ({"PROFILE":"lgpl"}, {"TRUSTED_PREFLIGHT":"true"}, {"LINK_PREFLIGHT":"true"},
                        {"LINK_EVIDENCE":"true"}, {"GITHUB_RUN_ID": "0"}, {"GITHUB_RUN_ATTEMPT":"2"},
                        {"RF_GPL_REVIEW":""}, {"VERSION":"0.2.0"}, {"RELEASE_VERSION":"0.2.1"},
                        {"PUBLISH":"true"}, {"GITHUB_REF":"refs/heads/other"}):
                run({**observed, **bad}, None)

    def test_unified_actual_shell_profile_android_only(self):
        source = (ROOT / "docs/experiments/workflows/build-runtime-candidate.yml").read_text()
        step = source.split("        run: |\n", 1)[1].split("\n  windows:", 1)[0]
        script = "\n".join(line[10:] for line in step.splitlines())
        bash = Path("/bin/bash") if os.name == "posix" else Path("C:/Program Files/Git/bin/bash.exe")
        if not bash.is_file(): self.skipTest("No fixed Bash; do not invoke WSL")
        env = {**os.environ, "VERSION": "0.2.0", "GITHUB_REPOSITORY": "blastmann/rillframe-media-runtime",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_SHA": "a"*40,
               "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ATTEMPT": "1"}
        for profile, platform, accepted in (("gpl","both",True),("gpl","windows",True),("gpl","android",True),
                                            ("lgpl","android",True),("lgpl","both",False),("lgpl","windows",False),
                                            ("LGPL","android",False),("","android",False)):
            with self.subTest(profile=profile,platform=platform):
                proc = subprocess.run([str(bash),"-c",script], env={**env,"ANDROID_PROFILE":profile,"PLATFORM":platform},
                                      capture_output=True,timeout=10)
                self.assertEqual(proc.returncode==0,accepted,proc.stderr.decode(errors="replace"))

    def test_separate_main_promoter_still_accepts_android(self):
        source = PROMOTER.read_text()
        self.assertIn("options: [windows, android]", source)
        self.assertIn("if: github.ref == 'refs/heads/main' && !inputs.publish", source)
        self.assertIn("if: github.ref == 'refs/heads/main' && inputs.publish", source)
        self.assertIn('release-tools/release-runtime.py --platform "$PLATFORM" --version "$VERSION" --run-id "$RUN_ID"', source)
