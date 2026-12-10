import argparse
import html
import json
import logging
from pathlib import Path

LEVELS = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SOURCES = ("semgrep", "gitleaks", "dependencies", "image", "zap")


def records(value):
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError("Expected scanner records")
    return value


def normalize(source, document):
    if source == "gitleaks":
        return [(item["RuleID"], "CRITICAL") for item in records(document)]
    if source == "semgrep":
        if records(document["errors"]):
            raise ValueError("Semgrep reported analysis errors")
        levels = {"INFO": "LOW", "WARNING": "MEDIUM", "ERROR": "HIGH"}
        return [(item["check_id"], levels[item["extra"]["severity"]]) for item in records(document["results"])]
    if source == "zap":
        levels = {"0": "LOW", "1": "LOW", "2": "MEDIUM", "3": "HIGH"}
        sites = records(document["site"])
        if not sites:
            raise ValueError("ZAP report contains no observed site")
        return [(item["pluginid"], levels[item["riskcode"]])
                for site in sites for item in records(site["alerts"])]
    return [(item["VulnerabilityID"], item["Severity"].upper())
            for result in records(document["Results"])
            for item in records([] if result.get("Vulnerabilities") is None else result["Vulnerabilities"])]


def evaluate(folder, limits):
    if set(limits) != set(LEVELS) or any(type(limit) is not int or limit < 0 for limit in limits.values()):
        raise ValueError("Policy must provide a nonnegative integer for every severity")
    findings, errors = [], []
    for source in SOURCES:
        try:
            rows = normalize(source, json.loads((folder / f"{source}.json").read_text(encoding="utf-8")))
            if any(not isinstance(rule, str) or level not in LEVELS for rule, level in rows):
                raise ValueError("Invalid finding")
            findings.extend({"source": source, "rule": rule, "severity": level} for rule, level in rows)
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            logging.warning("%s report rejected (%s)", source, type(exc).__name__)
            errors.append(source)
    counts = {level: sum(row["severity"] == level for row in findings) for level in LEVELS}
    exceeded = [level for level in LEVELS if counts[level] > limits[level]]
    return {"passed": not (errors or exceeded), "errors": errors, "counts": counts,
            "exceeded": exceeded, "findings": findings}


def render(result):
    verdict = "PASS" if result["passed"] else "BLOCKED"
    cards = "".join(f"<div><span>{level}</span><strong>{count}</strong></div>" for level, count in result["counts"].items())
    notes = []
    if result["errors"]:
        notes.append("Unavailable reports: " + ", ".join(result["errors"]))
    if result["exceeded"]:
        notes.append("Policy limits exceeded: " + ", ".join(result["exceeded"]))
    detail = "<p>" + html.escape(" · ".join(notes)) + "</p>" if notes else ""
    rows = "".join("<tr>" + "".join(f"<td>{html.escape(row[key])}</td>" for key in ("source", "severity", "rule")) + "</tr>"
                   for row in result["findings"])
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>SecurePipeline</title><style>
body{{margin:0;background:#0d1728;color:#e9f1fb;font:16px system-ui}}main{{max-width:980px;margin:6vh auto;padding:24px}}
h1{{font-size:clamp(2rem,6vw,4rem);margin:.2em 0}}section{{display:grid;grid-template-columns:repeat(auto-fit,minmax(125px,1fr));gap:12px}}
section div{{background:#16263d;border:1px solid #28415f;padding:18px;border-radius:12px}}strong{{display:block;font-size:2rem}}
span{{color:#aec8de}}table{{border-collapse:collapse;width:100%;margin-top:24px}}td,th{{text-align:left;padding:12px;border-bottom:1px solid #28415f}}
.badge{{display:inline-block;background:#285178;padding:8px 14px;border-radius:8px}}td{{overflow-wrap:anywhere}}
</style><main><h1>SecurePipeline</h1><p class="badge">Deployment gate · {verdict}</p>{detail}
<section aria-label="Findings by severity">{cards}</section><table><caption>Scanner findings</caption>
<thead><tr><th>Scanner</th><th>Severity</th><th>Rule</th></tr></thead><tbody>{rows}</tbody></table></main></html>"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports", type=Path, default=Path("reports"))
    parser.add_argument("--policy", type=Path, default=Path("policy.json"))
    args = parser.parse_args()
    result = evaluate(args.reports, json.loads(args.policy.read_text(encoding="utf-8")))
    (args.reports / "summary.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (args.reports / "security.html").write_text(render(result), encoding="utf-8")
    logging.warning("Deployment gate %s", "passed" if result["passed"] else "blocked")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

