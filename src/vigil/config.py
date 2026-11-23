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
- ci.fail_on / ci.fail_on_exploit: a repo can only make them STRICTER.
- intel.circl (online lookups that disclose CVE IDs): trusted layers only; intel.enabled: repo can't turn it off.
- scan.online_resolution (dependency list sent to osv.dev/deps.dev/Maven Central): trusted layers only;
  scan.osv_ecosystems: a repo can ADD ecosystems to the offline OSV download.
- dast.* (incl. auth): user-level only.
- sandbox: a repo may describe how its app runs (dockerfile, context, port, health_path, ready_timeout, env, vars);
  build_network / memory / cpus are trusted-only. Running the sandbox at all is an explicit `vigil validate`.
- scan.exclude: a repo can ADD excludes (vendored code etc.), never drop the defaults.
Anything a repo tries beyond that is ignored and recorded in Config.warnings.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

# Pinned by multi-arch index digest (tag kept for readability; Docker resolves by digest, the tag is ignored).
# A moved/compromised tag upstream cannot change what runs. Bump deliberately: re-resolve with
#   docker buildx imagetools inspect <repo>:<tag> --format '{{json .Manifest}}'
# Override per image in the USER config [images] (e.g. to a mirror); a scanned repo cannot.
DEFAULT_IMAGES = {
    "gitleaks": "zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",
    "semgrep": "semgrep/semgrep:1.185.0@sha256:67518c174185a2043fdbed16c70631b79209499b3671178e7194379b48295a0d",
    "osv": "ghcr.io/google/osv-scanner:v2.7.1@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde",
    "trivy": "aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb",
    "checkov": "bridgecrew/checkov:3.4.7@sha256:2df9b825a73bf4d09f0ab0d71b12844801454c3c35430162e7e2cf0e60e34e40",
    "hadolint": "hadolint/hadolint:v2.15.1@sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d",
    "syft": "anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a",
    "grype": "anchore/grype:v0.122.1@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c",
    "zizmor": "ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516",
    "nuclei": "projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb",
    "zap": "ghcr.io/zaproxy/zaproxy:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af",
    # PoC runner for `vigil validate` (stdlib-only script, runs inside the sandbox network)
    "runner": "python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90",
}

# CodeQL is opt-in: its license only covers open-source code / academic research unless you
# hold a GitHub Advanced Security (or equivalent) license for private code.
DEFAULT_TOOLS = ["gitleaks", "checklist", "semgrep", "osv", "trivy", "checkov", "hadolint", "sbom", "zizmor"]
ALL_TOOLS = DEFAULT_TOOLS + ["codeql"]

_OSV_DEFAULT = ["npm", "PyPI", "Maven", "Go", "crates.io", "RubyGems", "Packagist", "NuGet", "Pub", "Hex",
                "SwiftURL", "GitHub Actions", "Hackage", "CRAN"]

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
    # Dependency scanners resolve/look up packages ONLINE only if the user opts in (osv -> api.osv.dev +
    # api.deps.dev, trivy -> Maven Central). Default: osv --offline (no network), trivy --offline-scan.
    online_resolution: bool = False
    osv_ecosystems: list[str] = field(default_factory=lambda: list(_OSV_DEFAULT))
    intel_enabled: bool = True          # offline exploit-intel enrichment from cached feeds
    intel_circl: bool = False           # online CIRCL lookups (sends CVE IDs) — trusted layers only
    fail_on_exploit: str = "never"      # never | poc | weaponized | kev
    # DAST auth header (user config / env only). The VALUE is read from an env var, never stored in config.
    dast_auth_header: str = "Authorization"
    dast_auth_value_env: str = ""
    # Sandbox (`vigil validate`): how to build/run the app. A repo may describe how it runs (sandbox_app);
    # resource limits and build networking are trusted-only.
    sandbox_app: dict = field(default_factory=dict)
    sandbox_build_network: bool = True
    sandbox_memory: str = "2g"
    sandbox_cpus: str = "2"


def _read(path: Path) -> dict:
    with path.open("rb") as fh:
        return tomllib.load(fh)


def _split_env(name: str) -> list[str]:
    return [s.strip() for s in os.environ.get(name, "").split(",") if s.strip()]


FAIL_ORDER = ["never", "critical", "high", "medium", "low"]  # later = stricter
SANDBOX_APP_KEYS = ("dockerfile", "context", "port", "health_path", "ready_timeout", "env", "vars")
EXPLOIT_FAIL_ORDER = ["never", "kev", "weaponized", "poc"]  # later = stricter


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
    if "online_resolution" in scan:
        cfg.online_resolution = bool(scan["online_resolution"])
    if "osv_ecosystems" in scan:
        cfg.osv_ecosystems = [str(e) for e in scan["osv_ecosystems"]]
    sg = layer.get("semgrep", {})
    if "configs" in sg:
        cfg.semgrep_configs = list(sg["configs"])
    if "offline" in sg:
        cfg.semgrep_offline = bool(sg["offline"])
    if "fail_on" in layer.get("ci", {}):
        cfg.fail_on = layer["ci"]["fail_on"]
    if "work_dir" in layer.get("paths", {}):
        cfg.work_dir = Path(os.path.expanduser(layer["paths"]["work_dir"]))
    if "fail_on_exploit" in layer.get("ci", {}):
        cfg.fail_on_exploit = layer["ci"]["fail_on_exploit"]
    intel = layer.get("intel", {})
    if "enabled" in intel:
        cfg.intel_enabled = bool(intel["enabled"])
    if "circl" in intel:
        cfg.intel_circl = bool(intel["circl"])
    sbx = layer.get("sandbox", {})
    cfg.sandbox_app.update({k: v for k, v in sbx.items() if k in SANDBOX_APP_KEYS})
    if "build_network" in sbx:
        cfg.sandbox_build_network = bool(sbx["build_network"])
    if "memory" in sbx:
        cfg.sandbox_memory = str(sbx["memory"])
    if "cpus" in sbx:
        cfg.sandbox_cpus = str(sbx["cpus"])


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
    if scan.get("online_resolution"):
        ignore("scan.online_resolution (sending the dependency list out is a user decision)")
    if "osv_ecosystems" in scan:  # downloading more public dumps reveals nothing; dropping some would weaken
        cfg.osv_ecosystems += [str(e) for e in scan["osv_ecosystems"] if str(e) not in cfg.osv_ecosystems]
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
    fx = layer.get("ci", {}).get("fail_on_exploit")
    if fx is not None:
        o = EXPLOIT_FAIL_ORDER
        if fx in o and cfg.fail_on_exploit in o and o.index(fx) > o.index(cfg.fail_on_exploit):
            cfg.fail_on_exploit = fx
        elif fx != cfg.fail_on_exploit:
            ignore(f"ci.fail_on_exploit = {fx!r} (looser than {cfg.fail_on_exploit!r})")
    sbx = layer.get("sandbox", {})
    cfg.sandbox_app.update({k: v for k, v in sbx.items() if k in SANDBOX_APP_KEYS})
    for k in sorted(set(sbx) - set(SANDBOX_APP_KEYS)):
        ignore(f"sandbox.{k}")
    intel = layer.get("intel", {})
    if "circl" in intel:
        ignore("intel.circl (online lookups are a user decision)")
    if intel.get("enabled") is False:
        ignore("intel.enabled = false")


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
    auth = user.get("dast", {}).get("auth", {})
    cfg.dast_auth_header = auth.get("header", cfg.dast_auth_header)
    cfg.dast_auth_value_env = auth.get("value_env", "") or ("VIGIL_DAST_AUTH" if os.environ.get("VIGIL_DAST_AUTH") else "")

    for layer in (user, trusted_extra):
        _apply_trusted(cfg, layer)
    if repo_data:
        _apply_untrusted(cfg, repo_data, repo_src)
    if os.environ.get("VIGIL_TOOLS"):
        cfg.tools = [t for t in _split_env("VIGIL_TOOLS") if t in ALL_TOOLS]
    return cfg
