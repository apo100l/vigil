import json

from vigil.models import Finding, Severity
from vigil.report import render_markdown
from vigil.sarif import to_sarif


def _bundle():
    f = Finding("semgrep", "r1", "SQL injection", Severity.HIGH, "sast", "app.py", 12, message="untrusted input",
                cwe=["CWE-89"], trace=["app.py:3: source", "app.py:12: sink"])
    g = Finding("osv", "CVE-2020-1", "requests vuln", Severity.CRITICAL, "sca", package="requests", version="2.19.0",
                fixed_version="2.20.0", vuln_id="CVE-2020-1")
    return {
        "repo": {"name": "svc", "branch": "main"},
        "generated_at": "2026-01-01T00:00:00Z",
        "scrub": {"unique_secrets": 2, "commits": 10, "passes": 1},
        "tool_runs": [{"tool": "semgrep", "status": "ok", "findings": 1, "note": ""}],
        "findings": [f.to_dict(), g.to_dict()],
    }


def test_markdown_contains_findings():
    md = render_markdown(_bundle())
    assert "# vigil report: svc" in md
    assert "SQL injection" in md
    assert "requests@2.19.0" in md
    assert "CWE-89" in md
    assert "app.py:3: source" in md  # dataflow trace rendered


def test_sarif_shape():
    findings = [Finding.from_dict(f) for f in _bundle()["findings"]]
    s = to_sarif(findings)
    assert s["version"] == "2.1.0"
    run = s["runs"][0]
    assert len(run["results"]) == 2
    first = run["results"][0]
    assert first["level"] in ("error", "warning", "note")
    assert "partialFingerprints" in first
    # dataflow finding exposes codeFlows
    assert any("codeFlows" in r for r in run["results"])
    # serializable
    json.dumps(s)
