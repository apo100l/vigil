"""Normalized finding model shared by every tool adapter, the SARIF exporter and the report."""

from __future__ import annotations

import hashlib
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
        """Stable identity across runs: tool + rule + location (+ package for SCA)."""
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
