"""Tool adapter contract."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..config import Config
from ..models import Finding


@dataclass
class ToolRun:
    tool: str
    status: str  # ok | skipped | failed
    findings: list[Finding] = field(default_factory=list)
    note: str = ""
    raw: list[str] = field(default_factory=list)  # raw report files (relative to the run dir)
    network: bool = False  # did the container have network access (DB / ruleset download)?

    def summary(self) -> dict:
        return {"tool": self.tool, "status": self.status, "findings": len(self.findings),
                "note": self.note, "raw": self.raw, "network": self.network}


class Tool:
    name: str = ""
    category: str = ""
    needs_network: bool = False

    def run(self, repo: Path, cfg: Config, out: Path) -> ToolRun:  # pragma: no cover - interface
        raise NotImplementedError


def rel(path: str, prefix: str = "/src/") -> str:
    """Container path -> repo-relative path."""
    path = path or ""
    if path.startswith(prefix):
        return path[len(prefix):]
    return path.lstrip("/") if path.startswith("/src") else path


def score_to_severity(value) -> str:
    """CVSS numeric score (as number or string) -> severity label."""
    try:
        s = float(value)
    except (TypeError, ValueError):
        return "medium"
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s > 0:
        return "low"
    return "info"
