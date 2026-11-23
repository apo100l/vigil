"""Code-level scanners: gitleaks (secrets), Semgrep (SAST + vigil's own LLM/AI rules)."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path

from .. import docker
from ..config import Config
from ..models import Finding, Severity
from ..scrub import PLACEHOLDER_PREFIX
from .base import Tool, ToolRun, rel


class Gitleaks(Tool):
    """After the scrub this should only see placeholders — any real hit means the scrub missed something."""

    name, category = "gitleaks", "secret"

    def run(self, repo: Path, cfg: Config, out: Path) -> ToolRun:
        d = out / "gitleaks"
        res = docker.run(cfg.images["gitleaks"],
                         ["dir", "/src", "--exit-code", "0", "--no-banner", "--no-color",
                          "--report-format", "json", "--report-path", "/out/gitleaks.json"],
                         inputs={"/src": repo}, output_dir="/out", host_out=d)
        report = d / "gitleaks.json"
        if not report.is_file():
            return ToolRun(self.name, "failed", note=(res.stderr or res.stdout)[-400:])
        findings = []
        for leak in json.loads(report.read_text() or "[]") or []:
            secret = leak.get("Secret") or ""
            if secret.startswith(PLACEHOLDER_PREFIX):
                continue
            findings.append(Finding(
                tool=self.name, rule_id=leak.get("RuleID", ""), title=f"Secret: {leak.get('Description') or leak.get('RuleID')}",
                severity=Severity.HIGH, category=self.category, path=rel(leak.get("File", "")),
                line=int(leak.get("StartLine") or 0), end_line=int(leak.get("EndLine") or 0),
                message="Possible hard-coded secret (value withheld).",
            ))
        return ToolRun(self.name, "ok", findings, raw=["gitleaks/gitleaks.json"])


def bundled_rules_dir() -> Path:
    return Path(str(resources.files("vigil") / "rules" / "semgrep"))


class Semgrep(Tool):
    name, category = "semgrep", "sast"

    def run(self, repo: Path, cfg: Config, out: Path) -> ToolRun:
        d = out / "semgrep"
        args = ["semgrep", "scan", "--metrics=off", "--json", "--output", "/out/semgrep.json",
                "--timeout", "30", "--max-target-bytes", "2000000", "--config", "/vigil-rules"]
        network = not cfg.semgrep_offline
        for c in cfg.semgrep_configs:
            # Registry rulesets (p/...) need network; local paths are mounted below.
            if c.startswith(("p/", "r/")) and not network:
                continue
            if c.startswith(("p/", "r/")):
                args += ["--config", c]
        for ex in cfg.excludes:
            args += ["--exclude", ex]
        args.append("/src")
        inputs = {"/src": repo, "/vigil-rules": bundled_rules_dir()}
        for i, c in enumerate(cfg.semgrep_configs):
            if not c.startswith(("p/", "r/")) and Path(c).expanduser().exists():
                inputs[f"/user-rules-{i}"] = Path(c).expanduser()
                args[-1:-1] = ["--config", f"/user-rules-{i}"]
        res = docker.run(cfg.images["semgrep"], args, inputs=inputs, output_dir="/out", host_out=d,
                         network=network, timeout=1800)
        report = d / "semgrep.json"
        if not report.is_file():
            return ToolRun(self.name, "failed", note=(res.stderr or res.stdout)[-400:], network=network)
        data = json.loads(report.read_text())
        findings = []
        for r in data.get("results", []):
            extra = r.get("extra", {})
            meta = extra.get("metadata", {}) or {}
            cwe = meta.get("cwe") or []
            cwe = [cwe] if isinstance(cwe, str) else list(cwe)
            rule = r.get("check_id", "")
            is_vigil = "vigil" in rule
            findings.append(Finding(
                tool=self.name, rule_id=rule, title=(extra.get("message") or rule).split("\n")[0][:160],
                severity=Severity.parse(extra.get("severity"), Severity.MEDIUM),
                category="llm" if is_vigil and "llm" in rule else self.category,
                path=rel(r.get("path", "")), line=r.get("start", {}).get("line", 0), end_line=r.get("end", {}).get("line", 0),
                message=extra.get("message", ""), cwe=cwe,
                url=(meta.get("source") or (meta.get("references") or [""])[0] if isinstance(meta.get("references"), list) else meta.get("source", "")) or "",
                extra={"confidence": meta.get("confidence", ""), "likelihood": meta.get("likelihood", "")},
            ))
        errors = len(data.get("errors", []))
        return ToolRun(self.name, "ok", findings, note=f"{errors} parse error(s)" if errors else "",
                       raw=["semgrep/semgrep.json"], network=network)
