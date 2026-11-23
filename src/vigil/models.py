"""Normalized finding model shared by every tool adapter, the SARIF exporter and the report."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str | None, default: "Severity" = None) -> "Severity":
        if value is None:
            return default if default is not None else cls.INFO
        v = str(value).strip().lower()
        aliases = {
            "critical": cls.CRITICAL, "crit": cls.CRITICAL,
            "high": cls.HIGH, "error": cls.HIGH,
            "medium": cls.MEDIUM, "moderate": cls.MEDIUM, "warning": cls.MEDIUM,
            "low": cls.LOW, "note": cls.LOW,
            "info": cls.INFO, "informational": cls.INFO, "negligible": cls.INFO,
            "unknown": cls.INFO, "none": cls.INFO, "style": cls.INFO,
        }
        if v in aliases:
            return aliases[v]
        return default if default is not None else cls.INFO

    @property
    def label(self) -> str:
        return self.name.capitalize()


DEPS_TOOL = "deps"  # merged dependency finding (osv / trivy / grype)

CATEGORIES = ("sast", "dataflow", "sca", "secret", "iac", "container", "ci", "sbom", "dast", "llm")


@dataclass
class Finding:
    tool: str
    rule_id: str
    title: str
    severity: Severity
    category: str
    path: str = ""
    line: int = 0
    end_line: int = 0
    message: str = ""
    cwe: list[str] = field(default_factory=list)
    package: str = ""
    version: str = ""
    fixed_version: str = ""
    vuln_id: str = ""
    url: str = ""
    # Optional source->sink trace (CodeQL); each step "path:line: description".
    trace: list[str] = field(default_factory=list)
    # Other IDs of the same advisory (GHSA/PYSEC/CVE…), used to match exploit intel by CVE.
    aliases: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Stable identity across runs: tool + rule + location (+ package for SCA).

        Merged dependency findings (tool "deps") are keyed by package + version + advisory only, so the
        fingerprint does not change when another scanner starts or stops reporting the same advisory."""
        if self.tool == DEPS_TOOL:
            key = "|".join([self.tool, package_key(self.package), version_key(self.version), self.vuln_id])
            return hashlib.sha1(key.encode()).hexdigest()[:16]
        key = "|".join([self.tool, self.rule_id, self.path, str(self.line), self.package, self.version, self.vuln_id])
        return hashlib.sha1(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.label
        d["fingerprint"] = self.fingerprint
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        known = {f for f in cls.__dataclass_fields__}
        kw = {k: v for k, v in d.items() if k in known}
        kw["severity"] = Severity.parse(d.get("severity"))
        return cls(**kw)


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Drop exact duplicates (same fingerprint), keeping the highest severity."""
    best: dict[str, Finding] = {}
    for f in findings:
        cur = best.get(f.fingerprint)
        if cur is None or f.severity > cur.severity:
            best[f.fingerprint] = f
    return sorted(best.values(), key=lambda f: (-f.severity, f.category, f.path, f.line))


# ---------------------------------------------------------------------------
# Cross-scanner merge of dependency findings
# ---------------------------------------------------------------------------
def package_key(name: str) -> str:
    """'org.apache.logging.log4j:log4j-core' (osv/trivy) and 'log4j-core' (grype) -> 'log4j-core';
    'PyYAML' / 'pyyaml' / 'py_yaml' -> 'pyyaml'-ish (PEP 503 style: case and -_. folded)."""
    name = (name or "").strip().lower()
    if ":" in name:
        name = name.rsplit(":", 1)[1]
    return re.sub(r"[-_.]+", "-", name)


def version_key(version: str) -> str:
    """'5.3.0' == '5.3' == 'v5.3'; leaves non-numeric versions (e.g. '1.0-rc1') alone apart from case."""
    v = (version or "").strip().lower().removeprefix("v")
    parts = v.split(".")
    while len(parts) > 1 and parts[-1] == "0" and all(p.isdigit() for p in parts):
        parts.pop()
    return ".".join(parts)


def _advisory_ids(f: Finding) -> set[str]:
    return {i.strip().upper() for i in [f.vuln_id, f.rule_id, *f.aliases] if i and i.strip()}


# IDs that name ONE vulnerability and are safe to cluster on. Vendor bulletins (DSA-, DLA-, RHSA-, USN-, ALAS-,
# openSUSE-SU-…) bundle many CVEs; linking on them would wrongly merge distinct vulnerabilities.
_LINKABLE = re.compile(r"^(CVE|GHSA|PYSEC|GO|RUSTSEC|GSD|OSV|MAL|BIT|RSEC|CGA|DRUPAL)-", re.IGNORECASE)


def _link_ids(f: Finding) -> set[str]:
    return {i for i in _advisory_ids(f) if _LINKABLE.match(i)}


def merge_dependency_findings(findings: list[Finding]) -> list[Finding]:
    """One finding per (package, version, advisory), whichever scanners reported it and under which ID.

    Findings of the same package+version are clustered when they share ANY advisory ID (CVE, GHSA, PYSEC…,
    incl. aliases) — so osv's GHSA-… and trivy's CVE-… for Log4Shell become one finding. The merged finding
    keeps the highest severity, the union of aliases / fixed versions / CWEs / locations, and every source's
    own ID and severity in extra["sources"]. Non-dependency findings pass through unchanged.
    """
    out: list[Finding] = []
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        if f.category != "sca" or not f.package:
            out.append(f)
            continue
        groups.setdefault((package_key(f.package), version_key(f.version)), []).append(f)

    for fs in groups.values():
        parent = list(range(len(fs)))

        def find(i: int) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        owner: dict[str, int] = {}
        for i, f in enumerate(fs):
            for vid in _link_ids(f):
                if vid in owner:
                    parent[find(i)] = find(owner[vid])
                else:
                    owner[vid] = i
        clusters: dict[int, list[Finding]] = {}
        for i, f in enumerate(fs):
            clusters.setdefault(find(i), []).append(f)
        out.extend(_merge(c) for c in clusters.values())
    return out


def _merge(fs: list[Finding]) -> Finding:
    # Compare IDs case-insensitively but keep their original spelling (GHSA-jfh8-… is canonical lower-case).
    spelled: dict[str, str] = {}
    for f in fs:
        for i in [f.vuln_id, f.rule_id, *f.aliases]:
            if i and i.strip():
                spelled.setdefault(i.strip().upper(), i.strip())
    ids = set(spelled)
    cves = sorted(i for i in ids if i.startswith("CVE-"))
    primary_key = cves[0] if cves else sorted(ids)[0] if ids else ""
    primary = spelled.get(primary_key, primary_key)
    # Prefer the most descriptive record (an advisory title beats a bare ID) as the base.
    base = max(fs, key=lambda f: (f.severity, len(f.message), len(f.title)))
    fixed: list[str] = []
    for f in fs:
        for v in (f.fixed_version or "").split(","):
            if v.strip() and v.strip() not in fixed:
                fixed.append(v.strip())
    paths = sorted({f.path for f in fs if f.path})
    pkg = max((f.package for f in fs), key=lambda n: (":" in n, len(n)))  # keep Maven group:artifact if known
    return Finding(
        tool=DEPS_TOOL, rule_id=primary, title=f"{pkg}: {_strip_pkg(base.title) or primary}"[:160],
        severity=max(f.severity for f in fs), category="sca", path=paths[0] if paths else "",
        message=base.message, cwe=sorted({c for f in fs for c in f.cwe}), package=pkg,
        version=max((f.version for f in fs), key=len), fixed_version=", ".join(fixed), vuln_id=primary,
        url=next((f.url for f in fs if f.url and "nvd.nist.gov" in f.url), "") or next((f.url for f in fs if f.url), ""),
        aliases=sorted(spelled[i] for i in ids - {primary_key}),
        extra={"sources": sorted(({"tool": f.tool, "id": f.vuln_id or f.rule_id, "severity": f.severity.label}
                                  for f in fs), key=lambda d: (d["tool"], d["id"])),
               "locations": paths},
    )


def _strip_pkg(title: str) -> str:
    return title.split(": ", 1)[1] if ": " in title else title
