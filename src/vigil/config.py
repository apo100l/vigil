"""Configuration: user-level (~/.config/vigil/config.toml) merged with repo-level (.vigil.toml).

Safety-relevant lists (guard.blocked, dast.allowed_hosts) are handled asymmetrically:
- guard.blocked: UNION of user + repo + env — a repo can add blocks but never remove the user's.
- dast.allowed_hosts: USER-LEVEL ONLY (+ env) — a scanned repo must not be able to point DAST at a host.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_IMAGES = {
    "gitleaks": "zricethezav/gitleaks:latest",
    "semgrep": "semgrep/semgrep:latest",
    "osv": "ghcr.io/google/osv-scanner:latest",
    "trivy": "aquasec/trivy:latest",
    "checkov": "bridgecrew/checkov:latest",
    "hadolint": "hadolint/hadolint:latest",
    "syft": "anchore/syft:latest",
    "grype": "anchore/grype:latest",
    "zizmor": "ghcr.io/zizmorcore/zizmor:latest",
    "nuclei": "projectdiscovery/nuclei:latest",
    "zap": "ghcr.io/zaproxy/zaproxy:stable",
}

# CodeQL is opt-in: its license only covers open-source code / academic research unless you
# hold a GitHub Advanced Security (or equivalent) license for private code.
DEFAULT_TOOLS = ["gitleaks", "checklist", "semgrep", "osv", "trivy", "checkov", "hadolint", "sbom", "zizmor"]
ALL_TOOLS = DEFAULT_TOOLS + ["codeql"]

DEFAULT_EXCLUDES = ["node_modules", "vendor", ".venv", "venv", "dist", "build", "target", ".git"]


def user_config_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "vigil" / "config.toml"


@dataclass
class Config:
    blocked: list[str] = field(default_factory=list)
    dast_allowed_hosts: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=lambda: list(DEFAULT_TOOLS))
    images: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_IMAGES))
    excludes: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    semgrep_configs: list[str] = field(default_factory=lambda: ["p/default"])
    semgrep_offline: bool = False
    fail_on: str = "high"
    work_dir: Path = field(default_factory=lambda: Path(os.environ.get("VIGIL_WORK_DIR") or Path.home() / ".cache" / "vigil"))
    sources: list[str] = field(default_factory=list)


def _read(path: Path) -> dict:
    with path.open("rb") as fh:
        return tomllib.load(fh)


def _split_env(name: str) -> list[str]:
    return [s.strip() for s in os.environ.get(name, "").split(",") if s.strip()]


def load(repo: Path | None = None, explicit: Path | None = None) -> Config:
    cfg = Config()
    user_path = user_config_path()
    user = _read(user_path) if user_path.is_file() else {}
    if user:
        cfg.sources.append(str(user_path))

    repo_data: dict = {}
    if explicit:
        repo_data = _read(explicit)
        cfg.sources.append(str(explicit))
    elif repo and (repo / ".vigil.toml").is_file():
        repo_data = _read(repo / ".vigil.toml")
        cfg.sources.append(str(repo / ".vigil.toml"))

    # Guard: union, never removable by the repo.
    cfg.blocked = list(dict.fromkeys(
        user.get("guard", {}).get("blocked", []) + repo_data.get("guard", {}).get("blocked", []) + _split_env("VIGIL_BLOCKED")
    ))
    # DAST allowlist: user-level + env only.
    cfg.dast_allowed_hosts = list(dict.fromkeys(user.get("dast", {}).get("allowed_hosts", []) + _split_env("VIGIL_DAST_ALLOWED")))

    # Everything else: repo overrides user overrides defaults.
    for layer in (user, repo_data):
        tools = layer.get("tools", {})
        if "enabled" in tools:
            cfg.tools = [t for t in tools["enabled"] if t in ALL_TOOLS]
        if tools.get("codeql") and "codeql" not in cfg.tools:
            cfg.tools.append("codeql")
        cfg.images.update(layer.get("images", {}))
        scan = layer.get("scan", {})
        if "exclude" in scan:
            cfg.excludes = list(scan["exclude"])
        sg = layer.get("semgrep", {})
        if "configs" in sg:
            cfg.semgrep_configs = list(sg["configs"])
        if "offline" in sg:
            cfg.semgrep_offline = bool(sg["offline"])
        if "fail_on" in layer.get("ci", {}):
            cfg.fail_on = layer["ci"]["fail_on"]
        if "work_dir" in layer.get("paths", {}):
            cfg.work_dir = Path(os.path.expanduser(layer["paths"]["work_dir"]))
    if os.environ.get("VIGIL_TOOLS"):
        cfg.tools = [t for t in _split_env("VIGIL_TOOLS") if t in ALL_TOOLS]
    return cfg
