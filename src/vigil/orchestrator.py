"""Run the deterministic scan: scrub -> tools -> normalized findings bundle."""

from __future__ import annotations

import concurrent.futures
import json
import platform
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import intel, tools
from .config import Config
from .models import Finding, dedupe, merge_dependency_findings
from .scrub import ScrubResult


@dataclass
class ScanBundle:
    schema_version: int
    generated_at: str
    repo: dict
    config: dict
    tool_runs: list[dict]
    findings: list[dict]
    scrub: dict
    host: dict = field(default_factory=dict)
    intel: dict = field(default_factory=dict)

    def write(self, path: Path) -> None:
        path.write_text(json.dumps(asdict(self), indent=2, ensure_ascii=False))


def run_tools(repo: Path, cfg: Config, out: Path, selected: list[str], jobs: int = 4) -> list[tools.ToolRun]:
    out.mkdir(parents=True, exist_ok=True)
    names = [t for t in selected if t in tools.REGISTRY]
    results: dict[str, tools.ToolRun] = {}

    def _run(name: str) -> tools.ToolRun:
        try:
            return tools.get(name).run(repo, cfg, out)
        except Exception as e:
            return tools.ToolRun(name, "failed", note=f"{type(e).__name__}: {e}"[:400])

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
        for name, res in zip(names, ex.map(_run, names)):
            results[name] = res
    return [results[n] for n in names]


def apply_intel(findings: list[Finding], cfg: Config, log=lambda msg: None) -> dict:
    """Offline exploit-intel enrichment (+ opt-in CIRCL). Never fails the scan."""
    if not cfg.intel_enabled:
        return {"enabled": False}
    st = intel.status(cfg.work_dir)
    db = intel.load(cfg.work_dir)
    warnings = []
    if not db.loaded:
        warnings.append("no exploit-intel feeds cached — run `vigil intel update`")
    stale = [n for n, s in st.items() if s.get("present") and s.get("stale")]
    if stale:
        warnings.append(f"stale feeds (> {intel.STALE_DAYS} days): {', '.join(stale)} — run `vigil intel update`")
    circl = None
    if cfg.intel_circl:
        cves = sorted({c for f in findings for c in intel.finding_cves(f)})
        if cves:
            log(f"CIRCL: looking up {len(cves)} CVE ID(s) online (intel.circl = true)")
            circl = intel.circl_sightings(cves)
    summary = intel.enrich(findings, db, circl)
    summary["enabled"] = True
    summary["warnings"] = warnings
    summary["feed_status"] = st
    return summary


def build_bundle(scrub_result: ScrubResult, cfg: Config, runs: list[tools.ToolRun], log=lambda msg: None) -> ScanBundle:
    all_findings: list[Finding] = []
    for r in runs:
        all_findings.extend(r.findings)
    findings = dedupe(merge_dependency_findings(all_findings))
    intel_summary = apply_intel(findings, cfg, log)
    # Within a severity, findings with stronger exploit evidence come first.
    findings.sort(key=lambda f: (-f.severity, intel.exploit_rank(f.to_dict()), f.category, f.path, f.line))
    return ScanBundle(
        schema_version=1,
        generated_at=datetime.now(timezone.utc).isoformat(),
        repo={"name": scrub_result.repo_name, "branch": scrub_result.branch,
              "source_root": scrub_result.source_root, "sanitized_root": scrub_result.sanitized_root},
        config={"tools": cfg.tools, "fail_on": cfg.fail_on, "sources": cfg.sources, "warnings": cfg.warnings,
                "fail_on_exploit": cfg.fail_on_exploit},
        tool_runs=[r.summary() for r in runs],
        findings=[f.to_dict() for f in findings],
        scrub=scrub_result.to_dict(),
        host={"platform": platform.platform(), "python": platform.python_version()},
        intel=intel_summary,
    )
