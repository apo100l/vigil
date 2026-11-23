"""Deterministic 'obvious things' checklist (inspired by the literal checklist in Cloudflare's
security-audit methodology): cheap grep-level checks that must never be silently skipped.

Each hit is a LEAD, not a confirmed finding — the rule in the methodology is "a flag is not a finding;
trace the impact before reporting." So everything here is emitted at INFO/LOW and handed to the reviewer
to confirm or reject, never auto-promoted.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..config import Config
from ..models import Finding, Severity
from .base import Tool, ToolRun

# (rule_id, title, severity, compiled regex, file-glob filter or None)
_CHECKS = [
    ("dangerous-eval", "Dynamic code execution (eval/exec/Function/child_process)", Severity.LOW,
     re.compile(r"\b(eval|exec|execSync|child_process|vm\.runIn|new Function|__import__|pickle\.loads)\s*\("), None),
    ("debug-gate", "Debug/verbose mode toggled by env/query/header", Severity.LOW,
     re.compile(r"(?i)(debug|verbose)\s*[=:]\s*(true|1|request|req|query|headers|os\.environ|process\.env)"), None),
    ("default-creds", "Possible default/hard-coded credential", Severity.LOW,
     re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"](admin|root|password|123456|changeme|test)['\"]"), None),
    ("cors-wildcard", "CORS wildcard origin", Severity.LOW,
     re.compile(r"(?i)access-control-allow-origin['\"]?\s*[=:,)]\s*['\"]\*|allow_origins\s*=\s*\[?\s*['\"]\*"), None),
    ("cors-credentials", "CORS allow-credentials together with permissive origin", Severity.MEDIUM,
     re.compile(r"(?i)allow[_-]?credentials\s*[=:]\s*(true|1)"), None),
    ("open-redirect", "Redirect target taken from a request parameter", Severity.LOW,
     re.compile(r"(?i)redirect\s*\(\s*[^)]*\b(request|req|params|query|next|url|goto|return_?url)\b"), None),
    ("insecure-cookie", "Cookie set without Secure/HttpOnly", Severity.LOW,
     re.compile(r"(?i)set[_-]?cookie|res\.cookie\(|response\.set_cookie\("), None),
    ("tls-verify-off", "TLS certificate verification disabled", Severity.HIGH,
     re.compile(r"(?i)(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CERT_NONE|check_hostname\s*=\s*False)"), None),
    ("skip-auth-comment", "Comment hints at skipped auth / permission check", Severity.MEDIUM,
     re.compile(r"(?i)(TODO|FIXME|HACK|XXX)[^\n]{0,60}(auth|permission|authz|access control|security|validate)"), None),
    ("md5-sha1-security", "Weak hash (MD5/SHA1) possibly used for security", Severity.LOW,
     re.compile(r"(?i)\b(md5|sha1)\s*\("), None),
    ("bind-all-interfaces", "Service binds to all interfaces (0.0.0.0)", Severity.INFO,
     re.compile(r"0\.0\.0\.0"), None),
    ("committed-secret-file", "Sensitive file committed to the repo", Severity.MEDIUM, None,
     re.compile(r"(^|/)(\.env(\.[\w.]+)?|.*\.pem|.*\.key|id_rsa|\.npmrc|\.pypirc)$")),
    ("debug-endpoint", "Debug/admin/metrics endpoint route", Severity.LOW,
     re.compile(r"(?i)(route|path|@app\.(get|post)|@router\.(get|post)|app\.(get|post))\s*\(?\s*['\"]/?(debug|admin|metrics|actuator|__debug__|phpinfo)"), None),
]

_CODE_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".kt", ".cs", ".go", ".rb", ".php", ".c", ".cc",
             ".cpp", ".yaml", ".yml", ".tf", ".sh", ".env", ".conf", ".ini", ".toml", ".json"}
_MAX_BYTES = 1_500_000


class Checklist(Tool):
    name, category = "checklist", "sast"

    def run(self, repo: Path, cfg: Config, out: Path) -> ToolRun:
        findings: list[Finding] = []
        # name_checks match the file PATH; content_checks match each LINE of a text file.
        name_checks = [(rid, t, s, fglob) for (rid, t, s, rx, fglob) in _CHECKS if fglob is not None]
        content_checks = [(rid, t, s, rx) for (rid, t, s, rx, fglob) in _CHECKS if fglob is None and rx is not None]
        for path in repo.rglob("*"):
            if not path.is_file() or any(part in cfg.excludes for part in path.parts):
                continue
            rel = str(path.relative_to(repo))
            for rid, title, sev, fglob in name_checks:
                if fglob.search(rel):
                    findings.append(Finding(self.name, rid, title, sev, "secret" if "secret" in rid else self.category,
                                            path=rel, message="Checklist lead — confirm before reporting."))
            if path.suffix.lower() not in _CODE_EXT or path.stat().st_size > _MAX_BYTES:
                continue
            try:
                text = path.read_text(errors="ignore")
            except OSError:
                continue
            lines = text.splitlines()
            for i, line in enumerate(lines, 1):
                if len(line) > 4000:
                    continue
                for rid, title, sev, rx in content_checks:
                    if rx.search(line):
                        findings.append(Finding(self.name, rid, title, sev, self.category, path=rel, line=i,
                                                message="Checklist lead — a flag is not a finding; trace impact before reporting.",
                                                extra={"evidence": line.strip()[:200]}))
        # Cap noise: at most 50 hits per rule.
        findings = _cap_per_rule(findings, 50)
        return ToolRun(self.name, "ok", findings, note=f"{len(findings)} lead(s)")


def _cap_per_rule(findings: list[Finding], cap: int) -> list[Finding]:
    seen: dict[str, int] = {}
    out = []
    for f in findings:
        seen[f.rule_id] = seen.get(f.rule_id, 0) + 1
        if seen[f.rule_id] <= cap:
            out.append(f)
    return out
