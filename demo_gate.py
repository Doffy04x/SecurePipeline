"""Generate two explicitly synthetic quality-gate reports."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    root = Path(__file__).parent
    examples = {
        "gitleaks": [],
        "dependencies": {"Results": []},
        "image": {"Results": []},
        "zap": {"site": [{"alerts": []}]},
    }
    output = root / "reports" / "demo"
    output.mkdir(parents=True, exist_ok=True)
    alert = {"check_id": "synthetic-tls-finding", "extra": {"severity": "ERROR"}}
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        for name, value in examples.items():
            (folder / f"{name}.json").write_text(json.dumps(value), encoding="utf-8")
        for state, alerts, expected in (("blocked", [alert], 1), ("passed", [], 0)):
            (folder / "semgrep.json").write_text(json.dumps({"errors": [], "results": alerts}), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(root / "gate.py"), "--reports", directory, "--policy", str(root / "policy.json")],
                check=False,
            )
            if result.returncode != expected:
                raise RuntimeError(f"Unexpected {state} gate exit code: {result.returncode}")
            report = (folder / "security.html").read_text(encoding="utf-8")
            report = report.replace("<h1>SecurePipeline</h1>", "<h1>SecurePipeline</h1><p>Synthetic scanner data</p>")
            (output / f"{state}.html").write_text(report, encoding="utf-8")
            print(f"{state}: exit {result.returncode}")


if __name__ == "__main__":
    main()

