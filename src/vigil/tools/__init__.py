"""Tool registry."""

from __future__ import annotations

from .base import Tool, ToolRun
from .checklist import Checklist
from .code import Gitleaks, Semgrep
from .codeql import CodeQL
from .deps import OsvScanner, Sbom, Trivy
from .infra import Checkov, Hadolint, Zizmor

REGISTRY: dict[str, type[Tool]] = {
    "gitleaks": Gitleaks,
    "checklist": Checklist,
    "semgrep": Semgrep,
    "osv": OsvScanner,
    "trivy": Trivy,
    "sbom": Sbom,
    "checkov": Checkov,
    "hadolint": Hadolint,
    "zizmor": Zizmor,
    "codeql": CodeQL,
}


def get(name: str) -> Tool:
    return REGISTRY[name]()


__all__ = ["Tool", "ToolRun", "REGISTRY", "get"]
