"""Export findings to SARIF 2.1.0 so CI (GitHub code scanning, GitLab) can ingest them."""

from __future__ import annotations

import json
from pathlib import Path

from . import __version__
from .models import Finding, Severity

_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
          Severity.LOW: "note", Severity.INFO: "note"}


def to_sarif(findings: list[Finding], tool_name: str = "vigil", version: str = __version__) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rid = f"{f.tool}/{f.rule_id}" if f.rule_id else f.tool
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": f.title[:120] or rid},
                "properties": {"security-severity": _sec_severity(f.severity), "tags": ["security", f.category]},
            }
            if f.url:
                rules[rid]["helpUri"] = f.url
        result = {
            "ruleId": rid,
            "level": _LEVEL.get(f.severity, "warning"),
            "message": {"text": f.title + (f"\n{f.message}" if f.message else "")},
            "partialFingerprints": {"vigil/v1": f.fingerprint},
            "properties": {"category": f.category, "severity": f.severity.label},
        }
        ex = (f.extra or {}).get("exploit")
        if ex:
            result["properties"]["exploit"] = ex.get("level", "none")
            if ex.get("epss"):
                result["properties"]["epss"] = ex["epss"]["score"]
            if ex.get("level") in ("kev", "weaponized", "poc"):
                result["message"]["text"] += f"\nExploit evidence: {ex['level']}"
        if f.path:
            result["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.path},
                    "region": {"startLine": max(1, f.line)} if f.line else {"startLine": 1},
                }
            }]
        if f.trace:
            result["codeFlows"] = [_codeflow(f)]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": tool_name, "version": version, "informationUri": "https://github.com/apo100l/vigil",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }


def _codeflow(f: Finding) -> dict:
    locs = []
    for step in f.trace:
        path, _, rest = step.partition(":")
        line, _, msg = rest.partition(":")
        try:
            ln = int(line.strip())
        except ValueError:
            ln = 1
        locs.append({"location": {
            "physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": max(1, ln)}},
            "message": {"text": msg.strip()},
        }})
    return {"threadFlows": [{"locations": locs}]}


def _sec_severity(sev: Severity) -> str:
    return {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
            Severity.LOW: "3.0", Severity.INFO: "0.0"}[sev]


def write(findings: list[Finding], path: Path) -> None:
    path.write_text(json.dumps(to_sarif(findings), indent=2))
