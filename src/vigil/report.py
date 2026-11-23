"""Deterministic Markdown report from a scan bundle (no LLM).

This is the raw tool report. The richer human report — triaged findings with real exploitation PoCs —
is produced by the Claude Code workflow, which reads the same bundle.
"""

from __future__ import annotations

from .intel import LEVEL_TITLE, exploit_rank
from .models import Severity

_SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
_CAT_TITLE = {
    "dataflow": "Taint dataflow (CodeQL)", "sast": "Static analysis (SAST)", "sca": "Vulnerable dependencies (SCA)",
    "secret": "Secrets", "iac": "Infrastructure as code", "container": "Containers", "ci": "CI/CD pipelines",
    "sbom": "SBOM", "dast": "Dynamic analysis (DAST)", "llm": "LLM/AI-specific",
}


def render_markdown(bundle: dict) -> str:
    repo = bundle.get("repo", {})
    findings = bundle.get("findings", [])
    out: list[str] = []
    out.append(f"# vigil report: {repo.get('name', 'repository')}")
    out.append("")
    out.append(f"- Branch: `{repo.get('branch', '?')}`")
    out.append(f"- Generated: {bundle.get('generated_at', '?')}")
    scrub = bundle.get("scrub", {})
    out.append(f"- Secret scrub: {scrub.get('unique_secrets', 0)} secret(s) rewritten across "
               f"{scrub.get('commits', 0)} commits ({scrub.get('passes', 0)} pass(es))")
    out.append("")

    counts = _counts(findings)
    out.append("## Summary")
    out.append("")
    out.append("| Severity | Count |")
    out.append("|---|---|")
    for s in _SEV_ORDER:
        if counts.get(s):
            out.append(f"| {s} | {counts[s]} |")
    out.append(f"| **Total** | **{len(findings)}** |")
    out.append("")

    out.extend(_exploit_section(bundle))

    out.append("### Tools")
    out.append("")
    out.append("| Tool | Status | Findings | Note |")
    out.append("|---|---|---|---|")
    for r in bundle.get("tool_runs", []):
        note = " ".join((r.get("note", "") or "").split())[:140].replace("|", "\\|")
        out.append(f"| {r['tool']} | {r['status']} | {r['findings']} | {note} |")
    out.append("")

    by_cat: dict[str, list[dict]] = {}
    for f in findings:
        by_cat.setdefault(f.get("category", "other"), []).append(f)
    for cat in [c for c in _CAT_TITLE if c in by_cat] + [c for c in by_cat if c not in _CAT_TITLE]:
        items = sorted(by_cat[cat], key=lambda f: (-Severity.parse(f["severity"]), exploit_rank(f), f.get("path", "")))
        out.append(f"## {_CAT_TITLE.get(cat, cat.title())} ({len(items)})")
        out.append("")
        for f in items:
            out.append(_finding_block(f))
        out.append("")

    if not findings:
        out.append("_No findings reported by the configured tools._")
    return "\n".join(out) + "\n"


def _finding_block(f: dict) -> str:
    loc = f.get("path", "")
    if f.get("line"):
        loc += f":{f['line']}"
    head = f"### [{f.get('severity')}] {f.get('title', f.get('rule_id', ''))}"
    srcs = (f.get("extra") or {}).get("sources")
    tool = f"`{f.get('tool')}`" + (f" ({', '.join(sorted({s['tool'] for s in srcs}))})" if srcs else "")
    lines = [head, "", f"- Tool: {tool} · Rule: `{f.get('rule_id', '')}`"]
    if loc:
        more = [p for p in (f.get("extra") or {}).get("locations", []) if p != f.get("path")]
        lines.append(f"- Location: `{loc}`" + (f" (+ {', '.join(f'`{p}`' for p in more[:5])})" if more else ""))
    if f.get("package"):
        fixed = f" → fixed in `{f['fixed_version']}`" if f.get("fixed_version") else " (no fix available)"
        lines.append(f"- Package: `{f['package']}@{f.get('version', '?')}`{fixed}")
    if f.get("vuln_id"):
        aliases = [a for a in f.get("aliases") or [] if a != f["vuln_id"]]
        lines.append(f"- Advisory: {f['vuln_id']}" + (f" ({', '.join(aliases[:4])})" if aliases else ""))
    lines.extend(_exploit_lines((f.get("extra") or {}).get("exploit")))
    if f.get("cwe"):
        lines.append(f"- CWE: {', '.join(f['cwe'])}")
    if f.get("message"):
        lines.append(f"- {f['message']}")
    if f.get("trace"):
        lines.append("- Dataflow:")
        for step in f["trace"][:12]:
            lines.append(f"  - `{step}`")
    if f.get("url"):
        lines.append(f"- Reference: {f['url']}")
    lines.append("")
    return "\n".join(lines)


_BADGE = {"kev": "🔥", "weaponized": "💣", "poc": "⚠️"}


def _exploit_section(bundle: dict) -> list[str]:
    s = bundle.get("intel") or {}
    if not s.get("enabled"):
        return []
    out = ["### Exploitability (dependency CVEs)", ""]
    if not s.get("feeds"):
        out += ["_Exploit-intel feeds are not cached — run `vigil intel update`._", ""]
        return out
    lv = s.get("by_level") or {}
    out += ["| Evidence | Findings |", "|---|---|"]
    for k in ("kev", "weaponized", "poc", "none"):
        out.append(f"| {_BADGE.get(k, '')} {LEVEL_TITLE[k]} | {lv.get(k, 0)} |")
    src = ", ".join(s.get("feeds", [])) + (", circl" if s.get("circl") else "")
    out += ["", f"_Sources: {src}; EPSS date {s.get('epss_date') or '?'}._"]
    for w in s.get("warnings") or []:
        out.append(f"_⚠ {w}_")
    out.append("")
    exploitable = [f for f in bundle.get("findings", []) if exploit_rank(f) < 3]
    if exploitable:
        out += ["#### Fix first", "", "| Evidence | Advisory | Package | Fixed in | EPSS |", "|---|---|---|---|---|"]
        rows: dict[tuple, dict] = {}  # osv/trivy/grype often report the same CVE for the same package
        for f in sorted(exploitable, key=lambda f: (exploit_rank(f), -Severity.parse(f["severity"]))):
            key = (tuple(f["extra"]["exploit"].get("cves", [])[:1]), f.get("package", "").lower(), f.get("version", ""))
            if key not in rows or len(f.get("fixed_version") or "") > len(rows[key].get("fixed_version") or ""):
                rows[key] = f
        for f in sorted(rows.values(), key=lambda f: (exploit_rank(f), -Severity.parse(f["severity"])))[:25]:
            ex = f["extra"]["exploit"]
            epss = ex.get("epss", {}).get("score")
            out.append(f"| {_BADGE[ex['level']]} {ex['level']} | {', '.join(ex.get('cves', [])[:2])} | "
                       f"`{f.get('package', '')}@{f.get('version', '')}` | {f.get('fixed_version') or '—'} | "
                       f"{f'{epss:.1%}' if epss is not None else '—'} |")
        out.append("")
    return out


def _exploit_lines(ex: dict | None) -> list[str]:
    if not ex or ex.get("level", "none") == "none" and not ex.get("epss"):
        return []
    lines = []
    if ex.get("level") in _BADGE:
        lines.append(f"- Exploit: {_BADGE[ex['level']]} **{LEVEL_TITLE[ex['level']]}**")
    if ex.get("kev"):
        k = ex["kev"]
        lines.append(f"  - CISA KEV since {k.get('date_added', '?')}" + (" — used in ransomware campaigns" if k.get("ransomware") else ""))
    for m in ex.get("msf", [])[:3]:
        lines.append(f"  - Metasploit: `{m['module']}`")
    for e in ex.get("edb", [])[:3]:
        lines.append(f"  - Exploit-DB {e['id']}: {e['title']} ({e['url']})" + (" ✓verified" if e.get("verified") else ""))
    if ex.get("circl"):
        c = ex["circl"]
        lines.append(f"  - CIRCL sightings: exploited {c.get('exploited')}, PoC {c.get('poc')}")
    if ex.get("epss"):
        e = ex["epss"]
        lines.append(f"- EPSS: {e['score']:.1%} (percentile {e['percentile']:.0%})")
    return lines


def _counts(findings: list[dict]) -> dict[str, int]:
    c: dict[str, int] = {}
    for f in findings:
        s = Severity.parse(f["severity"]).label
        c[s] = c.get(s, 0) + 1
    return c
