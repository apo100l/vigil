"""Infrastructure scanners: Checkov (IaC), Hadolint (Dockerfile), zizmor (GitHub Actions)."""

from __future__ import annotations

import json
from pathlib import Path

from .. import docker
from ..config import Config
from ..models import Finding, Severity
from .base import Tool, ToolRun, rel


class Checkov(Tool):
    name, category = "checkov", "iac"

    def run(self, repo: Path, cfg: Config, out: Path) -> ToolRun:
        d = out / "checkov"
        res = docker.run(cfg.images["checkov"],
                         ["-d", "/src", "-o", "json", "--output-file-path", "/out", "--compact", "--quiet"],
                         inputs={"/src": repo}, output_dir="/out", host_out=d, timeout=900)
        report = d / "results_json.json"
        if not report.is_file():
            # Checkov writes results_json.json; some versions print to stdout only.
            txt = res.stdout.strip()
            if not txt.startswith(("{", "[")):
                return ToolRun(self.name, "failed", note=(res.stderr or res.stdout)[-400:])
            data = json.loads(txt)
        else:
            data = json.loads(report.read_text() or "{}")
        blocks = data if isinstance(data, list) else [data]
        findings = []
        for block in blocks:
            for c in (block.get("results", {}) or {}).get("failed_checks", []):
                findings.append(Finding(
                    tool=self.name, rule_id=c.get("check_id", ""), title=(c.get("check_name") or c.get("check_id"))[:160],
                    severity=Severity.parse(c.get("severity"), Severity.MEDIUM), category=self.category,
                    path=rel(c.get("file_path", ""), "/src/").lstrip("/"),
                    line=(c.get("file_line_range") or [0])[0] or 0,
                    message=c.get("check_name", ""), url=c.get("guideline", "") or "",
                ))
        return ToolRun(self.name, "ok", findings, raw=["checkov/results_json.json"])


class Hadolint(Tool):
    name, category = "hadolint", "container"

    def run(self, repo: Path, cfg: Config, out: Path) -> ToolRun:
        dockerfiles = [p for p in repo.rglob("*") if p.is_file()
                       and (p.name == "Dockerfile" or p.name.startswith("Dockerfile.") or p.suffix == ".dockerfile")
                       and not any(part in cfg.excludes for part in p.parts)]
        if not dockerfiles:
            return ToolRun(self.name, "skipped", note="no Dockerfile found")
        findings = []
        d = out / "hadolint"
        d.mkdir(parents=True, exist_ok=True)
        for df in dockerfiles:
            relpath = df.relative_to(repo)
            res = docker.run(cfg.images["hadolint"], ["hadolint", "-f", "json", "/in/Dockerfile"],
                             inputs={"/in/Dockerfile": df}, timeout=120)
            out_txt = res.stdout.strip()
            if not out_txt:
                continue
            try:
                items = json.loads(out_txt)
            except json.JSONDecodeError:
                continue
            for h in items:
                findings.append(Finding(
                    tool=self.name, rule_id=h.get("code", ""), title=f"{h.get('code')}: {h.get('message')}"[:160],
                    severity=_hadolint_sev(h.get("level")), category=self.category,
                    path=str(relpath), line=h.get("line", 0) or 0, message=h.get("message", ""),
                    url=f"https://github.com/hadolint/hadolint/wiki/{h.get('code')}" if h.get("code", "").startswith("DL") else "",
                ))
        (d / "hadolint.json").write_text(json.dumps([f.to_dict() for f in findings], indent=2))
        return ToolRun(self.name, "ok", findings, note=f"{len(dockerfiles)} Dockerfile(s)", raw=["hadolint/hadolint.json"])


def _hadolint_sev(level: str) -> Severity:
    return {"error": Severity.HIGH, "warning": Severity.MEDIUM, "info": Severity.LOW, "style": Severity.INFO}.get(level, Severity.LOW)


class Zizmor(Tool):
    """Audit GitHub Actions workflows (injection, excessive permissions, dangerous triggers)."""

    name, category, needs_network = "zizmor", "ci", False

    def run(self, repo: Path, cfg: Config, out: Path) -> ToolRun:
        wf_dir = repo / ".github" / "workflows"
        if not wf_dir.is_dir() or not any(wf_dir.glob("*.y*ml")):
            return ToolRun(self.name, "skipped", note="no .github/workflows")
        d = out / "zizmor"
        res = docker.run(cfg.images["zizmor"],
                         ["--format", "json", "--offline", "--persona", "regular", "/src/.github/workflows"],
                         inputs={"/src": repo}, timeout=300, network=False)
        txt = res.stdout.strip()
        if not txt.startswith("["):
            return ToolRun(self.name, "ok" if res.returncode in (0, 13, 14) else "failed",
                           note=(res.stderr or "no output")[-400:])
        findings = []
        for item in json.loads(txt):
            locs = item.get("locations", [])
            loc = locs[0].get("symbolic", {}) if locs else {}
            path = rel((loc.get("key", {}) or {}).get("Local", {}).get("given_path", ""), "/src/")
            region = (locs[0].get("concrete", {}) or {}).get("location", {}).get("start_point", {}) if locs else {}
            findings.append(Finding(
                tool=self.name, rule_id=item.get("ident", ""), title=(item.get("desc") or item.get("ident"))[:160],
                severity=_zizmor_sev(item.get("determinations", {}).get("severity")), category=self.category,
                path=path, line=(region.get("row", 0) or 0) + 1,
                message=item.get("desc", ""), url=item.get("url", ""),
            ))
        return ToolRun(self.name, "ok", findings, raw=[])


def _zizmor_sev(level: str) -> Severity:
    return {"High": Severity.HIGH, "Medium": Severity.MEDIUM, "Low": Severity.LOW,
            "Informational": Severity.INFO, "Unknown": Severity.LOW}.get(level, Severity.LOW)
