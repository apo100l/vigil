"""DAST: active checks against a running DEV/staging target.

STRICT SAFETY MODEL:
- never runs as part of a normal scan; only via `vigil dast <target>`;
- the target host MUST be listed in [dast].allowed_hosts in the USER config (a scanned repo cannot add
  hosts — see guard.py). This is what keeps the tool from ever touching production or a third party.
Tools: nuclei (templated checks) and OWASP ZAP via its Automation Framework: optional seed requests for the
endpoints the LLM review found, spider, passive scan, and (only with --active) an active scan.
Grey-box: an auth header ([dast.auth] in the USER config, value from an env var) is sent by both tools, so
authenticated pages are tested too. Seeds are GET/HEAD only unless --unsafe-seed (it can change DEV data).
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from .. import docker
from ..config import Config
from ..guard import GuardError, assert_target_allowed
from ..models import Finding, Severity
from .base import ToolRun


def auth_header(cfg: Config) -> tuple[str, str] | None:
    """(name, value) of the DAST auth header; the value only ever comes from an env var."""
    if not cfg.dast_auth_value_env:
        return None
    value = os.environ.get(cfg.dast_auth_value_env, "")
    if not value:
        raise GuardError(f"[dast.auth].value_env = {cfg.dast_auth_value_env!r} is not set in the environment")
    return cfg.dast_auth_header, value


def seed_urls(target: str, endpoints: list[dict], unsafe: bool = False) -> list[dict]:
    """Endpoints from the LLM review -> concrete same-host URLs. Only GET/HEAD unless `unsafe`."""
    base = target.rstrip("/")
    host = urlsplit(base if "://" in base else f"http://{base}").netloc
    out, seen = [], set()
    for e in endpoints:
        method = str(e.get("method", "GET")).upper()
        if method not in ("GET", "HEAD") and not unsafe:
            continue
        path = str(e.get("path", "")).strip()
        if not path.startswith("/") or path.startswith("//"):
            continue  # absolute / protocol-relative URLs (other hosts) are never seeded
        path = re.sub(r"\{[^}/]+\}|<[^>/]+>|:(?=[A-Za-z_])[A-Za-z_]\w*", "1", path)  # /users/{id} -> /users/1
        url = base + path
        if urlsplit(url).netloc != host or (method, url) in seen:
            continue
        seen.add((method, url))
        out.append({"method": method, "url": url})
    return out


def run_dast(target: str, cfg: Config, out: Path, tools: list[str] | None = None,
             endpoints: list[dict] | None = None, active: bool = False, unsafe_seed: bool = False) -> list[ToolRun]:
    assert_target_allowed(target, cfg.dast_allowed_hosts)  # GuardError propagates
    tools = tools or ["nuclei", "zap"]
    auth = auth_header(cfg)
    seeds = seed_urls(target, endpoints or [], unsafe_seed)
    runs = []
    if "nuclei" in tools:
        runs.append(_nuclei(target, cfg, out, auth, seeds))
    if "zap" in tools:
        runs.append(_zap(target, cfg, out, auth, seeds, active))
    return runs


def _nuclei(target: str, cfg: Config, out: Path, auth, seeds: list[dict]) -> ToolRun:
    d = out / "nuclei"
    urls = [target] + [s["url"] for s in seeds if s["method"] == "GET"]
    with tempfile.TemporaryDirectory(prefix="vigil-nuclei-") as tmp:
        lst = Path(tmp) / "urls.txt"
        lst.write_text("\n".join(dict.fromkeys(urls)) + "\n")
        args = ["-l", "/in/urls.txt", "-jsonl", "-o", "/out/nuclei.jsonl", "-severity", "low,medium,high,critical",
                "-rate-limit", "30", "-timeout", "10", "-disable-update-check"]
        if auth:
            args += ["-H", f"{auth[0]}: {auth[1]}"]
        res = docker.run(cfg.images["nuclei"], args, inputs={"/in/urls.txt": lst},
                         output_dir="/out", host_out=d, network=True,
                         volumes={"vigil-nuclei-templates": "/root/nuclei-templates"}, timeout=1800)
    report = d / "nuclei.jsonl"
    if not report.is_file():
        return ToolRun("nuclei", "failed", note=_redact((res.stderr or res.stdout)[-400:], auth), network=True)
    findings = []
    for line in report.read_text().splitlines():
        if not line.strip():
            continue
        j = json.loads(line)
        info = j.get("info", {})
        findings.append(Finding(
            tool="nuclei", rule_id=j.get("template-id", ""), title=(info.get("name") or j.get("template-id"))[:160],
            severity=Severity.parse(info.get("severity"), Severity.LOW), category="dast",
            path=j.get("matched-at", target), message=info.get("description", "")[:400],
            url=(info.get("reference") or [""])[0] if isinstance(info.get("reference"), list) else "",
            extra={"matched_at": j.get("matched-at", ""), "type": j.get("type", "")},
        ))
    note = f"{len(urls)} seed URL(s)" + (", authenticated" if auth else "")
    return ToolRun("nuclei", "ok", findings, note=note, raw=["nuclei/nuclei.jsonl"], network=True)


def zap_plan(target: str, seeds: list[dict], active: bool) -> dict:
    """ZAP Automation Framework plan (JSON is valid YAML). Auth comes from ZAP_AUTH_HEADER* env vars."""
    host = re.escape(urlsplit(target if "://" in target else f"http://{target}").netloc)
    jobs: list[dict] = []
    if seeds:
        jobs.append({"type": "requestor", "requests": [{"url": s["url"], "method": s["method"]} for s in seeds]})
    jobs += [
        {"type": "spider", "parameters": {"maxDuration": 2}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 5}},
    ]
    if active:
        jobs.append({"type": "activeScan", "parameters": {"maxScanDurationInMins": 20, "maxRuleDurationInMins": 3,
                                                          "delayInMs": 50}})
    jobs.append({"type": "report", "parameters": {"template": "traditional-json", "reportDir": "/zap/wrk",
                                                  "reportFile": "zap.json"}})
    return {"env": {"contexts": [{"name": "vigil", "urls": [target], "includePaths": [f"https?://{host}.*"]}],
                    "parameters": {"failOnError": False, "progressToStdout": True}},
            "jobs": jobs}


def _zap(target: str, cfg: Config, out: Path, auth, seeds: list[dict], active: bool) -> ToolRun:
    d = out / "zap"
    env = {}
    if auth:
        host = urlsplit(target if "://" in target else f"http://{target}").hostname or ""
        env = {"ZAP_AUTH_HEADER": auth[0], "ZAP_AUTH_HEADER_VALUE": auth[1], "ZAP_AUTH_HEADER_SITE": host}
    with tempfile.TemporaryDirectory(prefix="vigil-zap-") as tmp:
        plan = Path(tmp) / "plan.yaml"
        plan.write_text(json.dumps(zap_plan(target, seeds, active), indent=2))
        res = docker.run(cfg.images["zap"], ["zap.sh", "-cmd", "-autorun", "/zap/plan/plan.yaml"],
                         inputs={"/zap/plan/plan.yaml": plan}, output_dir="/zap/wrk", host_out=d, network=True,
                         workdir="/zap", env=env, timeout=3600 if active else 1800)
    report = d / "zap.json"
    if not report.is_file():
        return ToolRun("zap", "failed", note=_redact((res.stderr or res.stdout)[-400:], auth), network=True)
    findings = []
    for site in json.loads(report.read_text() or "{}").get("site", []):
        for alert in site.get("alerts", []):
            findings.append(Finding(
                tool="zap", rule_id=alert.get("pluginid", ""), title=(alert.get("name") or "")[:160],
                severity=_zap_sev(alert.get("riskcode")), category="dast",
                path=(alert.get("instances") or [{}])[0].get("uri", target),
                message=_strip_html(alert.get("desc", ""))[:400], url=alert.get("reference", ""),
                cwe=[f"CWE-{alert['cweid']}"] if alert.get("cweid") not in (None, "", "-1") else [],
            ))
    note = f"{'active' if active else 'passive'} scan, {len(seeds)} seed(s)" + (", authenticated" if auth else "")
    return ToolRun("zap", "ok", findings, note=note, raw=["zap/zap.json"], network=True)


def _redact(text: str, auth) -> str:
    return text.replace(auth[1], "***") if auth and auth[1] else text


def _zap_sev(riskcode) -> Severity:
    return {"3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW, "0": Severity.INFO}.get(str(riskcode), Severity.INFO)


def _strip_html(text: str) -> str:
    import re
    return re.sub(r"<[^>]+>", "", text or "").strip()
