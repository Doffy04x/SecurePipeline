from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import app


class DashboardTests(unittest.TestCase):
    def test_dashboard_and_security_headers(self):
        with TemporaryDirectory() as directory:
            report = Path(directory) / "security.html"
            with patch("app.REPORT", report), TestClient(app) as client:
                self.assertEqual(client.get("/healthz").json(), {"status": "ok"})
                self.assertIn("No security report", client.get("/").text)
                report.write_text("<h1>Verified test artifact</h1>", encoding="utf-8")
                response = client.get("/")
                self.assertEqual(response.status_code, 200)
                self.assertIn("Verified test artifact", response.text)
                self.assertEqual(response.headers["x-content-type-options"], "nosniff")

