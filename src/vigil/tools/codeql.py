"""CodeQL interprocedural taint analysis (opt-in).

CodeQL gives real source->sink dataflow across functions — the paths the Claude Code reviewer then
verifies instead of tracing by hand. It is OFF by default: the CodeQL CLI/queries are free for
open-source and research, but scanning private code needs a GitHub Advanced Security (or equivalent)
license. Enable with `[tools] codeql = true` only when your license covers it.

Requires the `codeql` CLI on PATH (not shipped as a Docker image here — the official distribution is a
tarball). Install: https://github.com/github/codeql-action or the codeql-cli bundle.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from ..config import Config
from ..models import Finding, Severity
from .base import Tool, ToolRun, rel

# Map detected languages to CodeQL language identifiers.
LANG_MAP = {
    "python": "python", "javascript": "javascript", "typescript": "javascript",
    "java": "java", "kotlin": "java", "csharp": "csharp", "go": "go", "ruby": "ruby",
    "cpp": "cpp", "c": "cpp", "swift": "swift",
}
# Compiled languages need a build; for those CodeQL's autobuild is attempted and may fail without a toolchain.
COMPILED = {"java", "csharp", "cpp"}


class CodeQL(Tool):
    name, category, needs_network = "codeql", "dataflow", True

    def run(self, repo: Path, cfg: Config, out: Path) -> ToolRun:
        if not shutil.which("codeql"):
            return ToolRun(self.name, "skipped", note="codeql CLI not on PATH (see tools/codeql.py header)")
        langs = _detect_languages(repo, cfg)
        if not langs:
            return ToolRun(self.name, "skipped", note="no CodeQL-supported language detected")
        d = out / "codeql"
        d.mkdir(parents=True, exist_ok=True)
        findings: list[Finding] = []
        notes = []
        for lang in sorted(langs):
            try:
                findings += self._analyze(repo, lang, d, cfg)
                notes.append(lang)
            except Exception as e:  # one language failing must not sink the rest
                notes.append(f"{lang}:failed({str(e)[:60]})")
        return ToolRun(self.name, "ok" if notes else "failed", findings,
                       note="languages: " + ", ".join(notes), raw=[], network=True)

    def _analyze(self, repo: Path, lang: str, d: Path, cfg: Config) -> list[Finding]:
        db = d / f"db-{lang}"
        if db.exists():
            shutil.rmtree(db)
        create = ["codeql", "database", "create", str(db), "--language", lang, "--source-root", str(repo),
                  "--overwrite"]
        if lang not in COMPILED:
            create += ["--no-run-unnecessary-builds"]
        subprocess.run(create, check=True, capture_output=True, timeout=1800)
        sarif = d / f"{lang}.sarif"
        suite = f"codeql/{'javascript' if lang == 'javascript' else lang}-queries:codeql-suites/{lang}-security-extended.qls"
        subprocess.run(["codeql", "database", "analyze", str(db), suite, "--format", "sarifv2.1.0",
                        "--output", str(sarif), "--download"], check=True, capture_output=True, timeout=3600)
        return _parse_sarif(sarif, self.name, self.category)


def _detect_languages(repo: Path, cfg: Config) -> set[str]:
    ext_lang = {
        ".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "javascript", ".tsx": "javascript",
        ".java": "java", ".kt": "java", ".cs": "csharp", ".go": "go", ".rb": "ruby",
        ".c": "cpp", ".cc": "cpp", ".cpp": "cpp", ".swift": "swift",
    }
    found: set[str] = set()
    for p in repo.rglob("*"):
        if p.is_file() and not any(part in cfg.excludes for part in p.parts):
            lang = ext_lang.get(p.suffix.lower())
            if lang:
                found.add(lang)
    return found


def _parse_sarif(sarif: Path, tool: str, category: str) -> list[Finding]:
    if not sarif.is_file():
        return []
    data = json.loads(sarif.read_text() or "{}")
    findings = []
    for run in data.get("runs", []):
        rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for res in run.get("results", []):
            rule_id = res.get("ruleId", "")
            rule = rules.get(rule_id, {})
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            region = loc.get("region", {})
            props = rule.get("properties", {})
            sev = props.get("security-severity")
            severity = Severity.parse(__import__("vigil.tools.base", fromlist=["score_to_severity"]).score_to_severity(sev)) if sev else Severity.parse((res.get("level") or "warning"))
            findings.append(Finding(
                tool=tool, rule_id=rule_id,
                title=((res.get("message", {}) or {}).get("text") or rule_id)[:160],
                severity=severity, category=category,
                path=rel((loc.get("artifactLocation", {}) or {}).get("uri", ""), ""),
                line=region.get("startLine", 0) or 0, end_line=region.get("endLine", 0) or 0,
                message=(res.get("message", {}) or {}).get("text", ""),
                cwe=[t for t in props.get("tags", []) if t.startswith("external/cwe/")],
                trace=_codeflow(res),
            ))
    return findings


def _codeflow(res: dict) -> list[str]:
    """Flatten the first CodeQL dataflow path into 'path:line: message' steps."""
    steps = []
    for cf in res.get("codeFlows", []):
        for tf in cf.get("threadFlows", []):
            for loc in tf.get("locations", []):
                pl = (loc.get("location", {}) or {}).get("physicalLocation", {})
                uri = (pl.get("artifactLocation", {}) or {}).get("uri", "")
                line = (pl.get("region", {}) or {}).get("startLine", 0)
                msg = ((loc.get("location", {}) or {}).get("message", {}) or {}).get("text", "")
                steps.append(f"{uri}:{line}: {msg}".rstrip())
            return steps  # first threadFlow only
    return steps
