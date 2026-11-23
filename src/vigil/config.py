"""Configuration: user-level (~/.config/vigil/config.toml) merged with repo-level (.vigil.toml).

Trust model: the user config, an explicit `--config` file and env vars are TRUSTED. The scanned repo's
`.vigil.toml` is UNTRUSTED input (the repo may be hostile), so it may only make the scan stricter or tune it
in ways that cannot reach the host:

- guard.blocked: UNION of user + repo + env — a repo can add blocks but never remove the user's.
- dast.allowed_hosts: user-level only (+ env) — a repo must not be able to point DAST at a host.
- images, paths.work_dir, local semgrep rule paths: trusted layers only — a repo must not choose which
  code runs in Docker (with network) or which host files are copied into a container.
- tools.enabled / tools.codeql: a repo can ENABLE more tools, never disable one.
- semgrep.configs: a repo can ADD registry packs (p/..., r/...); semgrep.offline: a repo can only turn it ON.
- ci.fail_on: a repo can only make it STRICTER.
- scan.exclude: a repo can ADD excludes (vendored code etc.), never drop the defaults.
Anything a repo tries beyond that is ignored and recorded in Config.warnings.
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
    warnings: list[str] = field(default_factory=list)


def _read(path: Path) -> dict:
    with path.open("rb") as fh:
        return tomllib.load(fh)


def _split_env(name: str) -> list[str]:
    return [s.strip() for s in os.environ.get(name, "").split(",") if s.strip()]


FAIL_ORDER = ["never", "critical", "high", "medium", "low"]  # later = stricter


def _is_registry(c: str) -> bool:
    return c.startswith(("p/", "r/"))


def _apply_trusted(cfg: Config, layer: dict) -> None:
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


def _apply_untrusted(cfg: Config, layer: dict, src: str) -> None:
    def ignore(what: str) -> None:
        cfg.warnings.append(f"{src}: ignored {what} (repo config may only tighten the scan)")

    tools = layer.get("tools", {})
    if "enabled" in tools:
        wanted = [t for t in tools["enabled"] if t in ALL_TOOLS]
        dropped = [t for t in cfg.tools if t not in wanted]
        cfg.tools += [t for t in wanted if t not in cfg.tools]
        if dropped:
            ignore(f"tools.enabled disabling {', '.join(dropped)}")
    if tools.get("codeql") and "codeql" not in cfg.tools:
        cfg.tools.append("codeql")
    if layer.get("images"):
        ignore(f"images ({', '.join(sorted(layer['images']))})")
    if "work_dir" in layer.get("paths", {}):
        ignore("paths.work_dir")
    scan = layer.get("scan", {})
    if "exclude" in scan:
        cfg.excludes += [e for e in scan["exclude"] if e not in cfg.excludes]
    sg = layer.get("semgrep", {})
    if "configs" in sg:
        local = [c for c in sg["configs"] if not _is_registry(c)]
        cfg.semgrep_configs += [c for c in sg["configs"] if _is_registry(c) and c not in cfg.semgrep_configs]
        if local:
            ignore(f"local semgrep.configs {local}")
    if sg.get("offline") is True:
        cfg.semgrep_offline = True
    elif sg.get("offline") is False and cfg.semgrep_offline:
        ignore("semgrep.offline = false")
    fail_on = layer.get("ci", {}).get("fail_on")
    if fail_on is not None:
        if fail_on in FAIL_ORDER and cfg.fail_on in FAIL_ORDER and FAIL_ORDER.index(fail_on) > FAIL_ORDER.index(cfg.fail_on):
            cfg.fail_on = fail_on
        elif fail_on != cfg.fail_on:
            ignore(f"ci.fail_on = {fail_on!r} (looser than {cfg.fail_on!r})")


def load(repo: Path | None = None, explicit: Path | None = None) -> Config:
    cfg = Config()
    user_path = user_config_path()
    user = _read(user_path) if user_path.is_file() else {}
    if user:
        cfg.sources.append(str(user_path))

    # An explicit --config is chosen by the user on the command line -> trusted. Otherwise the repo's own
    # .vigil.toml is untrusted.
    trusted_extra: dict = {}
    repo_data: dict = {}
    repo_src = ""
    if explicit:
        trusted_extra = _read(explicit)
        cfg.sources.append(str(explicit))
    elif repo and (repo / ".vigil.toml").is_file():
        repo_src = str(repo / ".vigil.toml")
        repo_data = _read(repo / ".vigil.toml")
        cfg.sources.append(repo_src)

    # Guard: union, never removable.
    cfg.blocked = list(dict.fromkeys(
        user.get("guard", {}).get("blocked", []) + trusted_extra.get("guard", {}).get("blocked", [])
        + repo_data.get("guard", {}).get("blocked", []) + _split_env("VIGIL_BLOCKED")
    ))
    # DAST allowlist: user-level + env only.
    cfg.dast_allowed_hosts = list(dict.fromkeys(user.get("dast", {}).get("allowed_hosts", []) + _split_env("VIGIL_DAST_ALLOWED")))

    for layer in (user, trusted_extra):
        _apply_trusted(cfg, layer)
    if repo_data:
        _apply_untrusted(cfg, repo_data, repo_src)
    if os.environ.get("VIGIL_TOOLS"):
        cfg.tools = [t for t in _split_env("VIGIL_TOOLS") if t in ALL_TOOLS]
    return cfg
