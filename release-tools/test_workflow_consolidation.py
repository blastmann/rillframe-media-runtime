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

    def test_modern_windows_producer_and_promotion_still_separate(self):
        producer = (ROOT / ".github/workflows/windows-whole-fresh-prefix.yml").read_text(encoding="utf-8")
        promoter = (ROOT / ".github/workflows/promote-runtime.yml").read_text(encoding="utf-8")
        self.assertNotIn("contents: write", producer)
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
