"""Dependency & supply-chain scanners: osv-scanner, Trivy (vuln+secret+misconfig), SBOM (syft+grype)."""

from __future__ import annotations

import json
from pathlib import Path

from .. import docker, osvdb
from ..config import Config
from ..models import Finding, Severity
from .base import Tool, ToolRun, rel, score_to_severity


class OsvScanner(Tool):
    name, category, needs_network = "osv", "sca", True

    def run(self, repo: Path, cfg: Config, out: Path) -> ToolRun:
        d = out / "osv"
        args = ["--format", "json", "--output", "/out/osv.json", "-r", "/src"]
        if cfg.online_resolution:
            # Opt-in: package names/versions/hashes go to api.osv.dev (+ api.deps.dev for Maven resolution).
            res = docker.run(cfg.images["osv"], args, inputs={"/src": repo}, output_dir="/out", host_out=d, network=True)
            mode = "online (dependency list sent to osv.dev)"
        else:
            if not osvdb.present(cfg.work_dir):
                return ToolRun(self.name, "skipped", note="no local OSV database — run `vigil intel update`")
            res = docker.run(cfg.images["osv"], ["--offline", *args], inputs={"/src": repo}, output_dir="/out",
                             host_out=d, network=False, volumes={osvdb.VOLUME: f"{osvdb.CONTAINER_DIR}:ro"},
                             env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": osvdb.CONTAINER_DIR})
            mode = "offline (no network)"
        network = cfg.online_resolution
        report = d / "osv.json"
        if not report.is_file():
            return ToolRun(self.name, "failed", note=(res.stderr or res.stdout)[-400:], network=network)
        findings = []
        for result in json.loads(report.read_text() or "{}").get("results", []):
            src = rel((result.get("source", {}) or {}).get("path", ""))
            for pkg in result.get("packages", []):
                info = pkg.get("package", {})
                for v in pkg.get("vulnerabilities", []):
                    sev = _osv_severity(v)
                    findings.append(Finding(
                        tool=self.name, rule_id=v.get("id", ""), title=f"{info.get('name')}: {v.get('summary') or v.get('id')}"[:160],
                        severity=sev, category=self.category, path=src,
                        package=info.get("name", ""), version=info.get("version", ""),
                        fixed_version=_osv_fixed(v), vuln_id=v.get("id", ""),
                        aliases=[a for a in v.get("aliases", []) or [] if isinstance(a, str)],
                        message=(v.get("summary") or "")[:400],
                        url=(v.get("references") or [{}])[0].get("url", ""),
                        cwe=[c for c in (v.get("database_specific", {}) or {}).get("cwe_ids", [])],
                    ))
        return ToolRun(self.name, "ok", findings, note=mode, raw=["osv/osv.json"], network=network)


def _osv_severity(v: dict) -> Severity:
    for s in v.get("severity", []) or []:
        if s.get("type", "").startswith("CVSS") and s.get("score"):
            # CVSS vector string -> we only need the label here; delegate exact scoring to cvss.py downstream.
            from ..cvss import score, CvssError
            try:
                return Severity.parse(score(s["score"]).severity)
            except CvssError:
                pass
    eco = (v.get("database_specific", {}) or {}).get("severity")
    return Severity.parse(eco, Severity.MEDIUM)


def _osv_fixed(v: dict) -> str:
    for a in v.get("affected", []):
        for r in a.get("ranges", []):
            for ev in r.get("events", []):
                if ev.get("fixed"):
                    return ev["fixed"]
    return ""


class Trivy(Tool):
    name, category, needs_network = "trivy", "sca", True

    def run(self, repo: Path, cfg: Config, out: Path) -> ToolRun:
        d = out / "trivy"
        args = ["fs", "--quiet", "--scanners", "vuln,secret,misconfig", "--format", "json",
                "--output", "/out/trivy.json"]
        if not cfg.online_resolution:
            args.append("--offline-scan")  # no Maven Central lookups; network is used only for the vuln DB
        res = docker.run(cfg.images["trivy"], [*args, "/src"],
                         inputs={"/src": repo}, output_dir="/out", host_out=d, network=True,
                         volumes={"vigil-trivy-cache": "/root/.cache/trivy"}, timeout=1200)
        report = d / "trivy.json"
        if not report.is_file():
            return ToolRun(self.name, "failed", note=(res.stderr or res.stdout)[-400:], network=True)
        findings = []
        for r in json.loads(report.read_text() or "{}").get("Results", []):
            target = rel(r.get("Target", ""))
            cls = r.get("Class", "")
            for v in r.get("Vulnerabilities", []) or []:
                findings.append(Finding(
                    tool=self.name, rule_id=v.get("VulnerabilityID", ""), title=f"{v.get('PkgName')}: {v.get('Title') or v.get('VulnerabilityID')}"[:160],
                    severity=Severity.parse(v.get("Severity"), Severity.MEDIUM), category="sca",
                    path=target, package=v.get("PkgName", ""), version=v.get("InstalledVersion", ""),
                    fixed_version=v.get("FixedVersion", ""), vuln_id=v.get("VulnerabilityID", ""),
                    aliases=[a for a in v.get("VendorIDs", []) or [] if isinstance(a, str)],
                    url=v.get("PrimaryURL", ""), message=(v.get("Description") or "")[:400],
                    cwe=list(v.get("CweIDs", []) or []),
                ))
            for m in r.get("Misconfigurations", []) or []:
                findings.append(Finding(
                    tool=self.name, rule_id=m.get("ID", ""), title=(m.get("Title") or m.get("ID"))[:160],
                    severity=Severity.parse(m.get("Severity"), Severity.MEDIUM), category="iac",
                    path=target, line=(m.get("CauseMetadata", {}) or {}).get("StartLine", 0) or 0,
                    message=(m.get("Message") or m.get("Description") or "")[:400], url=m.get("PrimaryURL", ""),
                ))
            for s in r.get("Secrets", []) or []:
                findings.append(Finding(
                    tool=self.name, rule_id=s.get("RuleID", ""), title=f"Secret: {s.get('Title') or s.get('RuleID')}"[:160],
                    severity=Severity.parse(s.get("Severity"), Severity.HIGH), category="secret",
                    path=target, line=s.get("StartLine", 0) or 0, message="Possible hard-coded secret (value withheld).",
                ))
        return ToolRun(self.name, "ok", findings, raw=["trivy/trivy.json"], network=True)


class Sbom(Tool):
    """Generate an SBOM with syft, then scan it with grype (so the component inventory is a deliverable too)."""

    name, category, needs_network = "sbom", "sbom", True

    def run(self, repo: Path, cfg: Config, out: Path) -> ToolRun:
        d = out / "sbom"
        gen = docker.run(cfg.images["syft"], ["scan", "dir:/src", "-o", "cyclonedx-json=/out/sbom.cdx.json"],
                         inputs={"/src": repo}, output_dir="/out", host_out=d, network=True,
                         volumes={"vigil-syft-cache": "/tmp/syft-cache"}, timeout=900)
        sbom = d / "sbom.cdx.json"
        if not sbom.is_file():
            return ToolRun(self.name, "failed", note=(gen.stderr or gen.stdout)[-400:], network=True)
        scan = docker.run(cfg.images["grype"], ["sbom:/in/sbom.cdx.json", "-o", "json", "--file", "/out/grype.json"],
                          inputs={"/in/sbom.cdx.json": sbom}, output_dir="/out", host_out=d, network=True,
                          volumes={"vigil-grype-cache": "/root/.cache/grype"}, timeout=900)
        report = d / "grype.json"
        comp_count = len(json.loads(sbom.read_text() or "{}").get("components", []))
        findings = []
        if report.is_file():
            for m in json.loads(report.read_text() or "{}").get("matches", []):
                vuln = m.get("vulnerability", {})
                art = m.get("artifact", {})
                findings.append(Finding(
                    tool="grype", rule_id=vuln.get("id", ""), title=f"{art.get('name')}: {vuln.get('id')}"[:160],
                    severity=Severity.parse(vuln.get("severity"), Severity.MEDIUM), category="sca",
                    package=art.get("name", ""), version=art.get("version", ""),
                    fixed_version=", ".join((vuln.get("fix", {}) or {}).get("versions", []) or []),
                    vuln_id=vuln.get("id", ""), url=vuln.get("dataSource", ""),
                    aliases=[r.get("id", "") for r in m.get("relatedVulnerabilities", []) or [] if r.get("id")],
                ))
        return ToolRun(self.name, "ok", findings, note=f"SBOM: {comp_count} components",
                       raw=["sbom/sbom.cdx.json", "sbom/grype.json"], network=True)
