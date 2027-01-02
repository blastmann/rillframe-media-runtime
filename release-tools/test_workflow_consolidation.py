"""Three entry points; historical recipes remain ordinary immutable files."""
import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ACTIVE = {"android.yml", "windows-whole-fresh-prefix.yml", "promote-runtime.yml"}


class WorkflowConsolidationTests(unittest.TestCase):
    def test_only_three_manual_entrypoints(self):
        workflows = ROOT / ".github/workflows"
        self.assertEqual({p.name for p in workflows.iterdir() if p.suffix in (".yml", ".yaml")}, ACTIVE)
        for name in ACTIVE:
            text = (workflows / name).read_text(encoding="utf-8")
            trigger = text.split("\njobs:\n", 1)[0]
            self.assertIn("  workflow_dispatch:", trigger)
            self.assertNotIn("  workflow_call:", trigger)
            self.assertNotIn("  push:", trigger)
            self.assertNotIn("  schedule:", trigger)
            self.assertNotIn("uses: ./.github/workflows/", text)

    def test_historical_recipe_hashes_cover_every_archived_file(self):
        archive = ROOT / "docs/experiments/workflows"
        rows = {}
        for row in (archive / "SHA256SUMS").read_text(encoding="ascii").splitlines():
            digest, name = row.split("  ", 1)
            self.assertNotIn(name, rows)
            self.assertEqual(name, Path(name).name)
            rows[name] = digest
        self.assertEqual(len(rows), 18)
        self.assertEqual(set(rows), {p.name for p in archive.iterdir()} - {"README.md", "SHA256SUMS"})
        self.assertEqual(len(set(rows) & ACTIVE), 0)
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((archive / name).read_bytes()).hexdigest(), digest, name)

    def test_explicit_windows_same_run_intent_shell_gate(self):
        import os,subprocess
        producer=(ROOT/".github/workflows/windows-whole-fresh-prefix.yml").read_text(encoding="utf-8")
        body=producer.split("      - name: Require explicit compatible same-run publication intent before build\n",1)[1].split("      - uses:",1)[0].split("        run: |\n",1)[1]
        script="\n".join(line[10:] for line in body.splitlines())
        bash=Path("/bin/bash") if os.name=="posix" else Path("C:/Program Files/Git/bin/bash.exe")
        if not bash.is_file():self.skipTest("No fixed Bash, no WSL")
        env={**os.environ,"GITHUB_REPOSITORY":"blastmann/rillframe-media-runtime","GITHUB_EVENT_NAME":"workflow_dispatch",
             "GITHUB_REF":"refs/heads/main","GITHUB_RUN_ATTEMPT":"1",
             "GITHUB_WORKFLOW_REF":"blastmann/rillframe-media-runtime/.github/workflows/windows-whole-fresh-prefix.yml@refs/heads/main",
             "WHOLE":"true","OFFLINE":"true","OBSERVED":"true","PACKAGE":"true","UPLOAD":"true",
             "VERSION":"0.6.1","SCOPE_SHA":"a"*64}
        def run(overrides,tag_result=2):
            # Mock only remote tag query; no network or actual publication.
            return subprocess.run([str(bash),"-c",f"git() {{ return {tag_result}; }}\n"+script],
                                  env={**env,**overrides},capture_output=True,timeout=10).returncode
        self.assertEqual(run({}),0)
        for k in ("WHOLE","OFFLINE","OBSERVED","PACKAGE","UPLOAD","GITHUB_REF","GITHUB_RUN_ATTEMPT",
                  "GITHUB_WORKFLOW_REF","GITHUB_EVENT_NAME","VERSION","SCOPE_SHA"):
            with self.subTest(k=k):self.assertNotEqual(run({k:"bad"}),0)
        self.assertNotEqual(run({},0),0)
        self.assertNotEqual(run({},128),0)

    def test_modern_windows_producer_and_promotion_still_separate(self):
        producer = (ROOT / ".github/workflows/windows-whole-fresh-prefix.yml").read_text(encoding="utf-8")
        promoter = (ROOT / ".github/workflows/promote-runtime.yml").read_text(encoding="utf-8")
        build,release=producer.split("\n  release:\n",1)
        self.assertNotIn("contents: write", build)
        self.assertNotIn("GH_TOKEN", build)
        self.assertIn("needs: build",release)
        self.assertIn("contents: write",release)
        self.assertIn("actions: read",release)
        self.assertIn("inputs.publish_release == true && needs.build.result == 'success'",release)
        self.assertIn("--same-run-windows --publish",release)
        self.assertIn("artifact_sha256: ${{ steps.package_upload.outputs.artifact-digest }}",build)
        self.assertIn("Require explicit compatible same-run publication intent before build",build)
        self.assertNotIn("gh release", producer)
        for value in ("verify-reviewed-scope-request", "run-direct-offline-observed-package",
                      "upload_reviewed_candidate_package"):
            self.assertIn(value, producer)
        self.assertIn("actions/upload-artifact@", producer)
        self.assertIn("package_set_sha256", promoter)
        self.assertIn("reviewed_scope_sha256", promoter)
        self.assertIn("!inputs.publish && !inputs.review_unified_candidate", promoter)
        self.assertIn("inputs.publish && !inputs.review_unified_candidate", promoter)
        self.assertIn("contents: write", promoter)


if __name__ == "__main__":
    unittest.main()
