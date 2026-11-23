"""vigil command-line interface.

Commands:
  vigil scan [PATH]      scrub secrets, run the deterministic tool suite, write a findings bundle (+ SARIF)
  vigil dast TARGET      active checks against an allow-listed DEV host (auth header, review-seeded URLs)
  vigil validate         replay the LLM review's PoCs against the app in an isolated Docker sandbox
  vigil report BUNDLE    render a Markdown report from a bundle (deterministic, no LLM)
  vigil check [PATH]     preconditions check (Docker, git-filter-repo, blocklist)
  vigil tools            list available tools and image status
  vigil intel update|status|lookup   exploit-intel feeds used to enrich dependency CVEs

The LLM review / triage / PoC pipeline lives in the Claude Code workflow (claude/workflows/) and consumes
the bundle this CLI produces; it is intentionally separate so the deterministic half runs anywhere, incl. CI.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, docker, intel, osvdb, sarif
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
    bundle = build_bundle(sr, cfg, runs, log=_eprint)
    for w in bundle.intel.get("warnings", []):
        _eprint(f"  [warn] intel: {w}")
    bundle_path = out_dir / "findings.json"
    bundle.write(bundle_path)
    sarif.write([Finding.from_dict(f) for f in bundle.findings], out_dir / "vigil.sarif")
    (out_dir / "report.md").write_text(render_markdown(json.loads(bundle_path.read_text())))
    print(f"Bundle:  {bundle_path}")
    print(f"SARIF:   {out_dir / 'vigil.sarif'}")
    print(f"Report:  {out_dir / 'report.md'}")
    print(f"Findings: {len(bundle.findings)} ({_sev_line(bundle.findings)})")
    lv = bundle.intel.get("by_level") or {}
    if any(lv.get(k) for k in ("kev", "weaponized", "poc")):
        print(f"Exploitable: {lv.get('kev', 0)} in CISA KEV, {lv.get('weaponized', 0)} weaponized (Metasploit), "
              f"{lv.get('poc', 0)} with public PoC")

    rc = 0
    fail_at = FAIL_LEVELS.get(args.fail_on or cfg.fail_on, Severity.HIGH)
    if fail_at is not None and any(Severity.parse(f["severity"]) >= fail_at for f in bundle.findings):
        _eprint(f"Failing: findings at or above {fail_at.label}.")
        rc = 1
    fx = args.fail_on_exploit or cfg.fail_on_exploit
    if fx != "never" and any(intel.meets(f, fx) for f in bundle.findings):
        _eprint(f"Failing: findings with exploit evidence at level {fx!r} or stronger.")
        rc = 1
    return rc


def cmd_intel(args) -> int:
    cfg = load(explicit=Path(args.config) if args.config else None)
    if args.action == "update":
        names = args.feeds.split(",") if args.feeds else None
        print(f"Downloading exploit-intel feeds into {intel.intel_dir(cfg.work_dir)} (full feeds; nothing about "
              "your projects is sent)")
        exploit_feeds = [n for n in (names or list(intel.FEEDS)) if n != "osv"]
        res = intel.update(cfg.work_dir, exploit_feeds) if exploit_feeds else {}
        for name, r in res.items():
            extra = f"{r['bytes'] / 1048576:.1f} MB" if r.get("bytes") else r.get("error", "")
            print(f"  {r['status']:7s} {name:5s} {extra}")
        ok = all(r["status"] == "ok" for r in res.values())
        if names is None or "osv" in names:
            print(f"Updating the offline OSV database ({len(cfg.osv_ecosystems)} ecosystems, fixed list — "
                  "not derived from any project)")
            ores = osvdb.update(cfg.work_dir, cfg.osv_ecosystems)
            for eco, r in ores.items():
                extra = f"{r['bytes'] / 1048576:.1f} MB" if r.get("bytes") else r.get("error", "")
                print(f"  {r['status']:9s} osv/{eco:15s} {extra}")
            ok = ok and all(r["status"] != "failed" for r in ores.values())
            if docker.available():
                osvdb.sync_volume(cfg.work_dir, cfg.images["osv"])
                print(f"  synced into docker volume {osvdb.VOLUME}")
            else:
                print("  [warn] Docker not available — OSV DB not synced into the volume yet")
                ok = False
        return 0 if ok else 1
    if args.action == "status":
        for name, s in intel.status(cfg.work_dir).items():
            if not s["present"]:
                print(f"  [missing] {name}")
            else:
                flag = "stale" if s["stale"] else "ok"
                print(f"  [{flag:7s}] {name:5s} fetched {s['fetched_at']} ({s['age_days']} days ago)")
        st = osvdb.status(cfg.work_dir)
        print(f"  [{'ok' if st else 'missing':7s}] osv   {len(st)} ecosystem(s), "
              f"{sum(m.get('bytes', 0) for m in st.values()) / 1048576:.0f} MB")
        print(f"  CIRCL online lookups: {'ON' if cfg.intel_circl else 'off'} ([intel].circl in user config)")
        print(f"  Online dependency resolution: {'ON' if cfg.online_resolution else 'off'} ([scan].online_resolution)")
        return 0
    # lookup
    db = intel.load(cfg.work_dir)
    if not db.loaded:
        _eprint("No feeds cached — run `vigil intel update` first.")
        return 2
    circl = intel.circl_sightings(args.ids) if (cfg.intel_circl and args.ids) else {}
    for cve in args.ids:
        rec = db.lookup(cve)
        if cve.upper() in circl:
            rec["circl"] = circl[cve.upper()]
        rec["level"] = intel.level_of(rec)
        print(json.dumps({cve.upper(): rec}, indent=2, ensure_ascii=False))
    return 0


def cmd_dast(args) -> int:
    from .tools.dast import run_dast
    cfg = load(explicit=Path(args.config) if args.config else None)
    if not docker.available():
        _eprint("Docker is not available.")
        return 2
    out_dir = Path(args.out).resolve() if args.out else Path.cwd() / ".vigil-out" / "dast"
    endpoints = []
    if args.endpoints:
        data = json.loads(Path(args.endpoints).read_text())
        endpoints = data.get("endpoints", []) if isinstance(data, dict) else data
    if args.active:
        _eprint(f"ACTIVE scan against {args.target}: ZAP will send attack payloads (allow-listed DEV host only).")
    try:
        runs = run_dast(args.target, cfg, out_dir / "raw", args.tools.split(",") if args.tools else None,
                        endpoints=endpoints, active=args.active, unsafe_seed=args.unsafe_seed)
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


def cmd_validate(args) -> int:
    from .sandbox import SandboxError, load_pocs, validate
    out_dir = Path(args.out).resolve() if args.out else Path.cwd() / ".vigil-out"
    bundle_path = Path(args.bundle) if args.bundle else out_dir / "findings.json"
    if not bundle_path.is_file():
        _eprint(f"No scan bundle at {bundle_path} — run `vigil scan` first (the sandbox builds the SANITIZED clone).")
        return 2
    repo = json.loads(bundle_path.read_text()).get("repo", {})
    root, source = Path(repo.get("sanitized_root", "")), Path(repo.get("source_root", ""))
    if not (root / ".git").is_dir():
        _eprint(f"Sanitized clone {root} is gone — re-run `vigil scan`.")
        return 2
    cfg = load(repo=source if source.is_dir() else None, explicit=Path(args.config) if args.config else None)
    for w in cfg.warnings:
        _eprint(f"  [warn] {w}")
    hit = blocked_match(source, cfg.blocked) if source.is_dir() else None
    if hit:
        _eprint(f"REFUSED: repository matches blocklist pattern {hit[0]!r}")
        return 4
    pocs_path = Path(args.pocs) if args.pocs else out_dir / "pocs.json"
    if not pocs_path.is_file():
        _eprint(f"No PoCs at {pocs_path} — run the vigil-review workflow first (it writes .vigil-out/pocs.json).")
        return 2
    if not docker.available():
        _eprint("Docker is not available.")
        return 2
    try:
        pocs = load_pocs(pocs_path)
        res = validate(root, pocs, cfg, out_dir / "sandbox", keep=args.keep, log=_eprint)
    except SandboxError as e:
        _eprint(f"Sandbox failed: {e}")
        return 3
    c = res.get("counts", {})
    print(f"Validation: {c.get('reproduced', 0)} reproduced, {c.get('not_reproduced', 0)} not reproduced, "
          f"{c.get('error', 0)} error, {c.get('skipped', 0)} skipped")
    print(f"Report:  {out_dir / 'sandbox' / 'validation.md'}")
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
    sc.add_argument("--fail-on-exploit", choices=["never", "kev", "weaponized", "poc"],
                    help="also fail when a finding has exploit evidence at this level or stronger")
    sc.set_defaults(func=cmd_scan)

    ds = sub.add_parser("dast", help="active checks against an allow-listed target")
    ds.add_argument("target"), ds.add_argument("--config"), ds.add_argument("--out"), ds.add_argument("--tools")
    ds.add_argument("--endpoints", help="endpoints.json from the vigil-review workflow: seed these URLs")
    ds.add_argument("--active", action="store_true", help="ZAP active scan (sends attack payloads; DEV only)")
    ds.add_argument("--unsafe-seed", action="store_true", help="also seed non-GET endpoints (may change DEV data)")

    va = sub.add_parser("validate", help="replay review PoCs against the app in an isolated Docker sandbox")
    va.add_argument("--pocs", help="default: .vigil-out/pocs.json")
    va.add_argument("--bundle", help="default: .vigil-out/findings.json")
    va.add_argument("--out"), va.add_argument("--config")
    va.add_argument("--keep", action="store_true", help="keep the built app image")
    va.set_defaults(func=cmd_validate)
    ds.set_defaults(func=cmd_dast)

    rp = sub.add_parser("report", help="render Markdown from a findings bundle")
    rp.add_argument("bundle"), rp.add_argument("--out")
    rp.set_defaults(func=cmd_report)

    ck = sub.add_parser("check", help="preconditions check")
    ck.add_argument("path", nargs="?", default="."), ck.add_argument("--config")
    ck.set_defaults(func=cmd_check)

    it = sub.add_parser("intel", help="exploit intelligence feeds (CISA KEV, EPSS, Exploit-DB, Metasploit, CIRCL)")
    it.add_argument("action", choices=["update", "status", "lookup"])
    it.add_argument("ids", nargs="*", help="lookup: CVE IDs")
    it.add_argument("--feeds", help=f"update: comma-separated subset of {','.join(intel.FEEDS)},osv")
    it.add_argument("--config")
    it.set_defaults(func=cmd_intel)

    tl = sub.add_parser("tools", help="list tools")
    tl.set_defaults(func=cmd_tools)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
