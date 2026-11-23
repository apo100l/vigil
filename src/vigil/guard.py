"""Scope guards.

- Repo blocklist: refuse to touch repositories you must not process (e.g. code under NDA).
  Patterns (case-insensitive regex) are matched against git remote URLs, the repo path and the
  author/committer e-mails of recent commits.
- DAST allowlist: active requests may only go to hosts explicitly listed in the USER config.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit


class GuardError(RuntimeError):
    pass


def _git(repo: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""


def repo_subjects(repo: Path) -> list[tuple[str, str]]:
    subjects = [("path", str(repo.resolve()))]
    for line in _git(repo, "remote", "-v").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            subjects.append(("remote", parts[1]))
    for email in _git(repo, "log", "-200", "--format=%ae%n%ce").splitlines():
        if email.strip():
            subjects.append(("email", email.strip()))
    return subjects


def blocked_match(repo: Path, patterns: list[str]) -> tuple[str, str] | None:
    """Return (pattern, subject-kind) of the first match, or None."""
    if not patterns:
        return None
    subjects = repo_subjects(repo)
    for p in patterns:
        rx = re.compile(p, re.IGNORECASE)
        for kind, value in subjects:
            if rx.search(value):
                return p, kind
    return None


def assert_repo_allowed(repo: Path, patterns: list[str]) -> None:
    hit = blocked_match(repo, patterns)
    if hit:
        raise GuardError(f"{repo} matches blocklist pattern {hit[0]!r} (via {hit[1]}) — refusing to process it")


def host_of(target: str) -> str:
    parts = urlsplit(target if "://" in target else f"http://{target}")
    if not parts.hostname:
        raise GuardError(f"cannot parse host from {target!r}")
    return f"{parts.hostname}:{parts.port}" if parts.port else parts.hostname


def assert_target_allowed(target: str, allowed_hosts: list[str]) -> None:
    """Exact host (or host:port) match only — no wildcards, no suffix matching."""
    host = host_of(target)
    bare = host.split(":")[0]
    if not allowed_hosts:
        raise GuardError("DAST is disabled: no [dast].allowed_hosts in ~/.config/vigil/config.toml")
    if host not in allowed_hosts and bare not in allowed_hosts:
        raise GuardError(f"target host {host!r} is not in [dast].allowed_hosts {allowed_hosts}")
