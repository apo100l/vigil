"""Deterministic Markdown report from a scan bundle (no LLM).

This is the raw tool report. The richer human report — triaged findings with real exploitation PoCs —
is produced by the Claude Code workflow, which reads the same bundle.
"""

from __future__ import annotations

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
        items = sorted(by_cat[cat], key=lambda f: (-Severity.parse(f["severity"]), f.get("path", "")))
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
    lines = [head, "", f"- Tool: `{f.get('tool')}` · Rule: `{f.get('rule_id', '')}`"]
    if loc:
        lines.append(f"- Location: `{loc}`")
    if f.get("package"):
        fixed = f" → fixed in `{f['fixed_version']}`" if f.get("fixed_version") else " (no fix available)"
        lines.append(f"- Package: `{f['package']}@{f.get('version', '?')}`{fixed}")
    if f.get("vuln_id"):
        lines.append(f"- Advisory: {f['vuln_id']}")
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


def _counts(findings: list[dict]) -> dict[str, int]:
    c: dict[str, int] = {}
    for f in findings:
        s = Severity.parse(f["severity"]).label
        c[s] = c.get(s, 0) + 1
    return c
