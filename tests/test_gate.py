import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from gate import evaluate, render


class GateTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        self.limits = json.loads(Path("policy.json").read_text())
        self.write("semgrep", {"errors": [], "results": []})
        self.write("gitleaks", [])
        self.write("dependencies", {"Results": []})
        self.write("image", {"Results": []})
        self.write("zap", {"site": [{"alerts": []}]})

    def write(self, name, data):
        (self.folder / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")

    def test_remediation(self):
        self.write("semgrep", {"errors": [], "results": [
            {"check_id": "<script>", "extra": {"severity": "ERROR"}}
        ]})
        blocked = evaluate(self.folder, self.limits)
        self.assertFalse(blocked["passed"])
        self.assertIn("&lt;script&gt;", render(blocked))
        self.write("semgrep", {"errors": [], "results": []})
        self.assertTrue(evaluate(self.folder, self.limits)["passed"])

    def test_missing_report_blocks_deployment(self):
        (self.folder / "image.json").unlink()
        result = evaluate(self.folder, self.limits)
        self.assertFalse(result["passed"])
        self.assertEqual(result["errors"], ["image"])

    def test_scanner_error_blocks_deployment(self):
        self.write("semgrep", {"errors": [{"message": "failed"}], "results": []})
        self.assertFalse(evaluate(self.folder, self.limits)["passed"])

    def test_empty_object_is_not_a_valid_clean_report(self):
        self.write("gitleaks", {})
        self.assertEqual(evaluate(self.folder, self.limits)["errors"], ["gitleaks"])

    def test_detected_secret_blocks_deployment_without_leaking_value(self):
        self.write("gitleaks", [{"RuleID": "fixture", "Secret": "sensitive value"}])
        result = evaluate(self.folder, self.limits)
        self.assertFalse(result["passed"])
        self.assertNotIn("sensitive value", render(result))

