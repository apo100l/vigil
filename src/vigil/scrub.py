"""Secret scrub: produce a clone whose ENTIRE history contains no detectable secret.

1. clone the source (never modified) into the work dir;
2. gitleaks scans the working tree and every commit (inside Docker, no network);
3. each secret is mapped to a deterministic placeholder VIGIL_REDACTED_<rule>_<hash>; git filter-repo
   rewrites every blob AND every commit message;
4. a fresh clone of the result is re-scanned; residue (e.g. a PEM block partly rewritten by an
   overlapping single-line rule) seeds another pass; stop at zero, on no progress, or after MAX_PASSES.
Authorship, dates and messages are kept, so blame/log stay useful. The clone's remote is removed.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import docker
from .config import Config
from .guard import assert_repo_allowed

PLACEHOLDER_PREFIX = "VIGIL_REDACTED_"
MAX_PASSES = 5
MIN_SECRET_LEN = 4


class ScrubError(RuntimeError):
    def __init__(self, message: str, exit_code: int = 1):
        super().__init__(message)
        self.exit_code = exit_code


@dataclass
class ScrubResult:
    source_root: str
    sanitized_root: str
    repo_name: str
    branch: str
    commits: int
    secrets_detected: int
    unique_secrets: int
    passes: int
    by_rule: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _git(*args: str, cwd: Path | None = None, check: bool = True) -> str:
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise ScrubError(f"git {' '.join(args[:3])} failed: {r.stderr.strip()[:300]}")
    return r.stdout.strip()


def placeholder(secret: str, rule: str) -> str:
    digest = hashlib.sha256(f"{rule}\0{secret}".encode()).hexdigest()[:10]
    tag = re.sub(r"[^A-Za-z0-9]", "_", rule or "secret")[:24] or "secret"
    return f"{PLACEHOLDER_PREFIX}{tag}_{digest}"


def build_expressions(leaks: list[dict]) -> tuple[list[str], int]:
    """git filter-repo --replace-text lines; returns (lines, number of real secrets)."""
    literals: dict[str, str] = {}
    regexes: dict[str, str] = {}
    real = 0
    for leak in leaks:
        secret = leak.get("Secret") or ""
        if len(secret) < MIN_SECRET_LEN or secret.startswith(PLACEHOLDER_PREFIX):
            continue
        real += 1
        rule = leak.get("RuleID") or "secret"
        if "\n" in secret or "\r" in secret:
            tokens = secret.split()
            if tokens:
                # Multi-line (PEM etc.): tolerate any whitespace / re-wrapping between tokens.
                regexes.setdefault(r"\s+".join(re.escape(t) for t in tokens), placeholder(secret, rule))
        else:
            literals.setdefault(secret, placeholder(secret, rule))
    lines = [f"regex:{p}==>{r}" for p, r in sorted(regexes.items(), key=lambda kv: -len(kv[0]))]
    # Longest literal first so a short secret cannot corrupt a longer overlapping one.
    lines += [f"{s}==>{r}" for s, r in sorted(literals.items(), key=lambda kv: -len(kv[0]))]
    return lines, real


def gitleaks_scan(repo: Path, image: str, mode: str) -> list[dict]:
    """Run gitleaks (`dir` or `git`) on a COPY of repo inside a network-less container."""
    with tempfile.TemporaryDirectory(prefix="vigil-gl-") as tmp:
        out = Path(tmp) / "out"
        res = docker.run(
            image,
            [mode, "/scan", "--exit-code", "0", "--no-banner", "--no-color",
             "--report-format", "json", "--report-path", "/out/report.json"],
            inputs={"/scan": repo}, output_dir="/out", host_out=out,
            env=docker.GIT_SAFE_ENV, timeout=3600,
        )
        log = res.stdout + res.stderr
        if res.timed_out or res.returncode != 0 or " ERR " in log or "\nERR" in log:
            raise ScrubError(f"gitleaks {mode} scan failed (rc={res.returncode}): {log.strip()[-600:]}")
        if mode == "git":
            _assert_history_seen(repo, log)
        report = out / "report.json"
        if not report.is_file():
            raise ScrubError(f"gitleaks {mode} scan produced no report")
        return json.loads(report.read_text() or "[]") or []


def _assert_history_seen(repo: Path, log: str) -> None:
    """Refuse a false-clean result from an empty/stale mount.

    gitleaks counts commits that contain *additions* (a delete-only commit is not counted), so its
    number legitimately differs from `rev-list --count`. The failure we must catch is the mount showing
    NOTHING: 0 commits and ~0 bytes while the repo actually has history. That, not an off-by-one, is the
    silent false-clean.
    """
    commits = re.search(r"(\d+) commits scanned", log)
    bytes_m = re.search(r"scanned ~?(\d+)\s*bytes", log)
    scanned_commits = int(commits.group(1)) if commits else -1
    scanned_bytes = int(bytes_m.group(1)) if bytes_m else -1
    expected = int(_git("-C", str(repo), "rev-list", "--all", "--count"))
    if expected > 0 and scanned_commits == 0 and scanned_bytes == 0:
        raise ScrubError(
            f"gitleaks scanned 0 commits / 0 bytes but the repo has {expected} commit(s) — "
            "the container saw no history (false-clean); check Docker file access / the image")


def scrub(source: Path, cfg: Config, dest: Path | None = None) -> ScrubResult:
    if not shutil.which("git"):
        raise ScrubError("git not found")
    if subprocess.run(["git", "filter-repo", "--version"], capture_output=True).returncode != 0:
        raise ScrubError("git-filter-repo not installed (brew install git-filter-repo / pip install git-filter-repo)")
    try:
        top = Path(_git("-C", str(source), "rev-parse", "--show-toplevel"))
    except ScrubError:
        raise ScrubError(f"{source} is not a git repository (full-history scrub needs git)", exit_code=2)
    assert_repo_allowed(top, cfg.blocked)  # GuardError propagates (exit 4 in the CLI)

    remote = _git("-C", str(top), "remote", "get-url", "origin", check=False)
    name = re.sub(r"\.git$", "", re.split(r"[/:]", remote)[-1]) if remote else top.name
    branch = _git("-C", str(top), "rev-parse", "--abbrev-ref", "HEAD", check=False) or "main"

    cfg.work_dir.mkdir(parents=True, exist_ok=True)
    dest = dest or Path(tempfile.mkdtemp(prefix=f"{name}-", dir=cfg.work_dir))
    if dest.exists():
        shutil.rmtree(dest)
    _git("clone", "--no-local", "--quiet", str(top), str(dest))
    _git("-C", str(dest), "remote", "remove", "origin", check=False)  # agents cannot push/fetch

    image = cfg.images["gitleaks"]
    initial = gitleaks_scan(dest, image, "dir") + gitleaks_scan(dest, image, "git")
    by_rule: dict[str, int] = {}
    for leak in initial:
        by_rule[leak.get("RuleID", "?")] = by_rule.get(leak.get("RuleID", "?"), 0) + 1
    expressions, detected = build_expressions(initial)
    unique = len(expressions)

    passes, previous = 0, None
    while expressions:
        passes += 1
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("\n".join(expressions) + "\n")
            expr_file = fh.name
        try:
            _git("-C", str(dest), "filter-repo", "--force", "--quiet",
                 "--replace-text", expr_file, "--replace-message", expr_file)
        finally:
            Path(expr_file).unlink(missing_ok=True)
        with tempfile.TemporaryDirectory(prefix="vigil-verify-", dir=cfg.work_dir) as vt:
            verify = Path(vt) / "repo"
            _git("clone", "--no-local", "--quiet", str(dest), str(verify))  # drops unreachable objects
            residue = gitleaks_scan(verify, image, "dir") + gitleaks_scan(verify, image, "git")
        expressions, remaining = build_expressions(residue)
        if remaining == 0:
            break
        if passes >= MAX_PASSES or (previous is not None and remaining >= previous):
            raise ScrubError(f"{remaining} real secret(s) remain after {passes} pass(es)", exit_code=3)
        previous = remaining

    result = ScrubResult(
        source_root=str(top), sanitized_root=str(dest), repo_name=name, branch=branch,
        commits=int(_git("-C", str(dest), "rev-list", "--all", "--count") or 0),
        secrets_detected=detected, unique_secrets=unique, passes=passes, by_rule=by_rule,
    )
    (dest / ".git" / "vigil-scrub.json").write_text(json.dumps(result.to_dict(), indent=2))
    return result
