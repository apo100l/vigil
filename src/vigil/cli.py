"""vigil command-line interface.

Commands:
  vigil scan [PATH]      scrub secrets, run the deterministic tool suite, write a findings bundle (+ SARIF)
  vigil dast TARGET      active checks against an allow-listed DEV host
  vigil report BUNDLE    render a Markdown report from a bundle (deterministic, no LLM)
  vigil check [PATH]     preconditions check (Docker, git-filter-repo, blocklist)
  vigil tools            list available tools and image status

The LLM review / triage / PoC pipeline lives in the Claude Code workflow (claude/workflows/) and consumes
the bundle this CLI produces; it is intentionally separate so the deterministic half runs anywhere, incl. CI.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, docker, sarif
from .config import ALL_TOOLS, Config, load, user_config_path
from .guard import GuardError, blocked_match
from .models import Finding, Severity
from .orchestrator import build_bundle, run_tools
from .report import render_markdown
from .scrub import ScrubError, scrub

FAIL_LEVELS = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
               "low": Severity.LOW, "never": None}


def _eprint(*a):
    print(*a, file=sys.stderr)


def cmd_check(args) -> int:
    repo = Path(args.path).resolve()
    cfg = load(repo=repo, explicit=Path(args.config) if args.config else None)
    problems = []
    for w in cfg.warnings:
        _eprint(f"  [warn] {w}")
    import shutil
    import subprocess
    if not shutil.which("git"):
        problems.append("git not found")
    if subprocess.run(["git", "filter-repo", "--version"], capture_output=True).returncode != 0:
        problems.append("git-filter-repo not installed (brew install git-filter-repo)")
    if not docker.available():
        problems.append("Docker is not available (install/launch Docker, Colima or OrbStack)")
    else:
        print(f"  [ok]  docker: {docker.available()}")
    if not cfg.blocked:
        _eprint("  [warn] no blocklist configured — add [guard].blocked to", user_config_path())
    else:
        hit = blocked_match(repo, cfg.blocked)
        if hit:
            problems.append(f"repo is BLOCKED by pattern {hit[0]!r} (via {hit[1]})")
        else:
            print(f"  [ok]  repo not blocked ({len(cfg.blocked)} pattern(s) checked)")
    for p in problems:
        print(f"  [FAIL] {p}")
    if problems:
        print("RESULT=blocked")
        return 2
    print("RESULT=ok")
    return 0


def cmd_tools(args) -> int:
    cfg = load()
    print(f"vigil {__version__}; default tools: {', '.join(cfg.tools)}\n")
    for name in ALL_TOOLS:
        img = cfg.images.get(name, "-")
        enabled = "on " if name in cfg.tools else "off"
        print(f"  [{enabled}] {name:10s} {img}")
    return 0


def cmd_scan(args) -> int:
    repo = Path(args.path).resolve()
    cfg = load(repo=repo, explicit=Path(args.config) if args.config else None)
    if args.tools:
        cfg.tools = [t for t in args.tools.split(",") if t in ALL_TOOLS]
    if args.offline:
        cfg.semgrep_offline = True
    for w in cfg.warnings:
        _eprint(f"  [warn] {w}")
    if not docker.available():
        _eprint("Docker is not available — run `vigil check` for details.")
        return 2
    try:
        _eprint(f"Scrubbing secrets across history of {repo} ...")
        sr = scrub(repo, cfg)
    except GuardError as e:
        _eprint(f"REFUSED: {e}")
        return 4
    except ScrubError as e:
        _eprint(f"Scrub failed: {e}")
        return e.exit_code
    _eprint(f"Sanitized clone: {sr.sanitized_root} ({sr.unique_secrets} secret(s) rewritten, {sr.commits} commits)")

    san = Path(sr.sanitized_root)
    out_dir = Path(args.out).resolve() if args.out else (Path(sr.source_root) / ".vigil-out")
    out_dir.mkdir(parents=True, exist_ok=True)
    _eprint(f"Running tools: {', '.join(cfg.tools)}")
    runs = run_tools(san, cfg, out_dir / "raw", cfg.tools, jobs=args.jobs)
    for r in runs:
        _eprint(f"  {r.status:7s} {r.tool:10s} {len(r.findings):4d} finding(s)  {r.note}")
    bundle = build_bundle(sr, cfg, runs)
    bundle_path = out_dir / "findings.json"
    bundle.write(bundle_path)
    sarif.write([Finding.from_dict(f) for f in bundle.findings], out_dir / "vigil.sarif")
    (out_dir / "report.md").write_text(render_markdown(json.loads(bundle_path.read_text())))
    print(f"Bundle:  {bundle_path}")
    print(f"SARIF:   {out_dir / 'vigil.sarif'}")
    print(f"Report:  {out_dir / 'report.md'}")
    print(f"Findings: {len(bundle.findings)} ({_sev_line(bundle.findings)})")

    fail_at = FAIL_LEVELS.get(args.fail_on or cfg.fail_on, Severity.HIGH)
    if fail_at is not None and any(Severity.parse(f["severity"]) >= fail_at for f in bundle.findings):
        _eprint(f"Failing: findings at or above {fail_at.label}.")
        return 1
    return 0


def cmd_dast(args) -> int:
    from .tools.dast import run_dast
    cfg = load(explicit=Path(args.config) if args.config else None)
    if not docker.available():
        _eprint("Docker is not available.")
        return 2
    out_dir = Path(args.out).resolve() if args.out else Path.cwd() / ".vigil-out" / "dast"
    try:
        runs = run_dast(args.target, cfg, out_dir / "raw", args.tools.split(",") if args.tools else None)
    except GuardError as e:
        _eprint(f"REFUSED: {e}")
        return 4
    findings = [f for r in runs for f in r.findings]
    from .models import dedupe
    findings = dedupe(findings)
    out_dir.mkdir(parents=True, exist_ok=True)
    sarif.write(findings, out_dir / "dast.sarif")
    (out_dir / "dast-findings.json").write_text(json.dumps([f.to_dict() for f in findings], indent=2))
    for r in runs:
        _eprint(f"  {r.status:7s} {r.tool:8s} {len(r.findings):4d} finding(s)  {r.note}")
    print(f"DAST findings: {len(findings)} ({_sev_line([f.to_dict() for f in findings])})")
    print(f"Output: {out_dir}")
    return 0


def cmd_report(args) -> int:
    bundle = json.loads(Path(args.bundle).read_text())
    md = render_markdown(bundle)
    if args.out:
        Path(args.out).write_text(md)
        print(f"Wrote {args.out}")
    else:
        print(md)
    return 0


def _sev_line(findings: list[dict]) -> str:
    counts: dict[str, int] = {}
    for f in findings:
        s = Severity.parse(f["severity"]).label
        counts[s] = counts.get(s, 0) + 1
    order = ["Critical", "High", "Medium", "Low", "Info"]
    return ", ".join(f"{counts[s]} {s}" for s in order if counts.get(s))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vigil", description="Local-first application security scanner.")
    p.add_argument("--version", action="version", version=f"vigil {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="scrub secrets + run the deterministic tool suite")
    sc.add_argument("path", nargs="?", default=".")
    sc.add_argument("--config"), sc.add_argument("--out"), sc.add_argument("--tools")
    sc.add_argument("--fail-on", choices=list(FAIL_LEVELS))
    sc.add_argument("--offline", action="store_true", help="semgrep: bundled rules only, no registry download")
    sc.add_argument("--jobs", type=int, default=4)
    sc.set_defaults(func=cmd_scan)

    ds = sub.add_parser("dast", help="active checks against an allow-listed target")
    ds.add_argument("target"), ds.add_argument("--config"), ds.add_argument("--out"), ds.add_argument("--tools")
    ds.set_defaults(func=cmd_dast)

    rp = sub.add_parser("report", help="render Markdown from a findings bundle")
    rp.add_argument("bundle"), rp.add_argument("--out")
    rp.set_defaults(func=cmd_report)

    ck = sub.add_parser("check", help="preconditions check")
    ck.add_argument("path", nargs="?", default="."), ck.add_argument("--config")
    ck.set_defaults(func=cmd_check)

    tl = sub.add_parser("tools", help="list tools")
    tl.set_defaults(func=cmd_tools)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
