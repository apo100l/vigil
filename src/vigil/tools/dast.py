"""DAST: active checks against a running DEV/staging target.

STRICT SAFETY MODEL:
- never runs as part of a normal scan; only via `vigil dast <target>`;
- the target host MUST be listed in [dast].allowed_hosts in the USER config (a scanned repo cannot add
  hosts — see guard.py). This is what keeps the tool from ever touching production or a third party.
Tools: nuclei (templated checks) and the OWASP ZAP baseline (passive + light active spider).
"""

from __future__ import annotations

import json
from pathlib import Path

from .. import docker
from ..config import Config
from ..guard import assert_target_allowed
from ..models import Finding, Severity
from .base import ToolRun


def run_dast(target: str, cfg: Config, out: Path, tools: list[str] | None = None) -> list[ToolRun]:
    assert_target_allowed(target, cfg.dast_allowed_hosts)  # GuardError propagates
    tools = tools or ["nuclei", "zap"]
    runs = []
    if "nuclei" in tools:
        runs.append(_nuclei(target, cfg, out))
    if "zap" in tools:
        runs.append(_zap(target, cfg, out))
    return runs


def _nuclei(target: str, cfg: Config, out: Path) -> ToolRun:
    d = out / "nuclei"
    res = docker.run(cfg.images["nuclei"],
                     ["-u", target, "-jsonl", "-o", "/out/nuclei.jsonl", "-severity", "low,medium,high,critical",
                      "-rate-limit", "30", "-timeout", "10", "-disable-update-check"],
                     output_dir="/out", host_out=d, network=True,
                     volumes={"vigil-nuclei-templates": "/root/nuclei-templates"}, timeout=1800)
    report = d / "nuclei.jsonl"
    if not report.is_file():
        return ToolRun("nuclei", "failed", note=(res.stderr or res.stdout)[-400:], network=True)
    findings = []
    for line in report.read_text().splitlines():
        if not line.strip():
            continue
        j = json.loads(line)
        info = j.get("info", {})
        findings.append(Finding(
            tool="nuclei", rule_id=j.get("template-id", ""), title=(info.get("name") or j.get("template-id"))[:160],
            severity=Severity.parse(info.get("severity"), Severity.LOW), category="dast",
            path=j.get("matched-at", target), message=info.get("description", "")[:400],
            url=(info.get("reference") or [""])[0] if isinstance(info.get("reference"), list) else "",
            extra={"matched_at": j.get("matched-at", ""), "type": j.get("type", "")},
        ))
    return ToolRun("nuclei", "ok", findings, raw=["nuclei/nuclei.jsonl"], network=True)


def _zap(target: str, cfg: Config, out: Path) -> ToolRun:
    d = out / "zap"
    res = docker.run(cfg.images["zap"],
                     ["zap-baseline.py", "-t", target, "-J", "/zap/wrk/zap.json", "-I", "-m", "2"],
                     output_dir="/zap/wrk", host_out=d, network=True, workdir="/zap", timeout=1800)
    report = d / "zap.json"
    if not report.is_file():
        return ToolRun("zap", "failed", note=(res.stderr or res.stdout)[-400:], network=True)
    findings = []
    for site in json.loads(report.read_text() or "{}").get("site", []):
        for alert in site.get("alerts", []):
            findings.append(Finding(
                tool="zap", rule_id=alert.get("pluginid", ""), title=(alert.get("name") or "")[:160],
                severity=_zap_sev(alert.get("riskcode")), category="dast",
                path=(alert.get("instances") or [{}])[0].get("uri", target),
                message=_strip_html(alert.get("desc", ""))[:400], url=alert.get("reference", ""),
                cwe=[f"CWE-{alert['cweid']}"] if alert.get("cweid") not in (None, "", "-1") else [],
            ))
    return ToolRun("zap", "ok", findings, raw=["zap/zap.json"], network=True)


def _zap_sev(riskcode) -> Severity:
    return {"3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW, "0": Severity.INFO}.get(str(riskcode), Severity.INFO)


def _strip_html(text: str) -> str:
    import re
    return re.sub(r"<[^>]+>", "", text or "").strip()
