"""Check that the Android producer cannot bypass the original-artifact promoter."""
import os
from pathlib import Path
import re
import subprocess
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
        self.assertIn("name: rillframe-media-android-${{ github.sha }}\n", source)
        self.assertIn("path: out/\n", source)

    def gate_script(self):
        source = PRODUCER.read_text()
        first_step = source.split("    steps:\n", 1)[1].split("\n      - uses:", 1)[0]
        self.assertTrue(first_step.startswith("      - name: Reject deprecated direct publication\n"))
        self.assertIn("          PUBLISH: ${{ inputs.publish_release }}\n", first_step)
        script = first_step.split("        run: |\n", 1)[1]
        self.assertIn('[[ "$PUBLISH" == false ]] ||', script)
        self.assertIn("exit 1", script)
        return "\n".join(line[10:] for line in script.splitlines())

    def test_first_step_rejects_direct_publication_before_checkout(self):
        self.gate_script()

    @unittest.skipUnless(os.name == "posix", "requires POSIX bash; do not invoke WSL")
    def test_gate_actual_shell_accepts_only_false(self):
        script = self.gate_script()
        for value, success in (("false", True), ("true", False), ("", False), ("unexpected", False), (None, False)):
            with self.subTest(value=value):
                env = dict(os.environ)
                env.pop("PUBLISH", None)
                if value is not None:
                    env["PUBLISH"] = value
                proc = subprocess.run(["bash", "-c", script], env=env, capture_output=True, timeout=5)
                self.assertEqual(proc.returncode == 0, success)

    def test_separate_main_promoter_still_accepts_android(self):
        source = PROMOTER.read_text()
        self.assertIn("options: [windows, android]", source)
        self.assertIn("if: github.ref == 'refs/heads/main' && !inputs.publish", source)
        self.assertIn("if: github.ref == 'refs/heads/main' && inputs.publish", source)
        self.assertIn('release-tools/release-runtime.py --platform "$PLATFORM" --version "$VERSION" --run-id "$RUN_ID"', source)
