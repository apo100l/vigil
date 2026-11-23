"""PoC runner — executed INSIDE the sandbox network (python:slim, stdlib only). Not imported by vigil itself.

Runs declarative HTTP PoCs against the sandboxed app and judges each one by its `expect` blocks. It never runs
code from a PoC: a PoC is data (method / path / headers / body / expectations / captures).

  python sandbox_runner.py <pocs.json> <results.json>
  env: TARGET=http://app:8080  HEALTH=/  READY_TIMEOUT=120  CANARY_PORT=8999  VARS=<json>

Requests may only go to the app (TARGET) or to this runner's own canary listener ({{CANARY}}); anything else
is refused, and the sandbox network has no route out anyway. {{CANARY}} lets a PoC prove blind effects
(SSRF, RCE, XXE, JNDI…): the app must call back http://canary:<port>/<token>, and `expect.canary: true` checks it.
"""

from __future__ import annotations

import http.server
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_POCS = 50
MAX_STEPS = 20
MAX_BODY = 256 * 1024
STEP_TIMEOUT = 15

HITS: dict[str, list[dict]] = {}


class _Canary(http.server.BaseHTTPRequestHandler):
    def _hit(self):
        token = self.path.strip("/").split("/")[0].split("?")[0]
        HITS.setdefault(token, []).append({"method": self.command, "path": self.path[:300],
                                           "from": self.client_address[0]})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"vigil-canary")

    do_GET = do_POST = do_PUT = do_HEAD = _hit

    def log_message(self, *a):  # quiet
        pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # observe 30x instead of following it
        return None


OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


def render(value, env: dict):
    if isinstance(value, str):
        return re.sub(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}", lambda m: str(env.get(m.group(1), m.group(0))), value)
    if isinstance(value, dict):
        return {k: render(v, env) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, env) for v in value]
    return value


def allowed(url: str, target: str, canary: str) -> bool:
    u = urllib.parse.urlsplit(url)
    hosts = {urllib.parse.urlsplit(target).netloc, urllib.parse.urlsplit(canary).netloc}
    return u.scheme in ("http", "https") and u.netloc in hosts


def send(step: dict, env: dict) -> dict:
    method = str(step.get("method", "GET")).upper()
    path = render(step.get("path", "/"), env)
    url = path if path.startswith(("http://", "https://")) else env["TARGET"].rstrip("/") + "/" + path.lstrip("/")
    if not allowed(url, env["TARGET"], env["CANARY_BASE"]):
        return {"url": url, "method": method, "error": f"refused: {url} is outside the sandbox (only the app and the canary are allowed)"}
    headers = {str(k): str(v) for k, v in render(step.get("headers") or {}, env).items()}
    body = render(step.get("body"), env)
    data = None
    if body is not None:
        data = (json.dumps(body) if isinstance(body, (dict, list)) else str(body)).encode()
        if isinstance(body, (dict, list)):
            headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    t0 = time.time()
    try:
        with OPENER.open(req, timeout=STEP_TIMEOUT) as r:
            status, hdrs, raw = r.status, dict(r.headers), r.read(MAX_BODY)
    except urllib.error.HTTPError as e:
        status, hdrs, raw = e.code, dict(e.headers or {}), e.read(MAX_BODY) if e.fp else b""
    except Exception as e:  # noqa: BLE001
        return {"url": url, "method": method, "error": f"{type(e).__name__}: {e}"[:300],
                "elapsed": round(time.time() - t0, 3)}
    return {"url": url, "method": method, "status": status, "headers": hdrs,
            "body": raw.decode("utf-8", "replace"), "elapsed": round(time.time() - t0, 3)}


def check(expect: dict, resp: dict, token: str) -> list[dict]:
    results = []
    body = resp.get("body", "")
    hdrs = {k.lower(): v for k, v in (resp.get("headers") or {}).items()}
    if "status" in expect:
        want = expect["status"] if isinstance(expect["status"], list) else [expect["status"]]
        results.append({"check": f"status in {want}", "ok": resp.get("status") in want, "got": resp.get("status")})
    for s in _list(expect.get("bodyContains")):
        results.append({"check": f"body contains {s!r}", "ok": s in body})
    for s in _list(expect.get("bodyNotContains")):
        results.append({"check": f"body does not contain {s!r}", "ok": s not in body})
    for rx in _list(expect.get("bodyRegex")):
        results.append({"check": f"body matches /{rx}/", "ok": re.search(rx, body) is not None})
    for h, s in (expect.get("headerContains") or {}).items():
        results.append({"check": f"header {h} contains {s!r}", "ok": s in hdrs.get(h.lower(), ""),
                        "got": hdrs.get(h.lower(), "")[:200]})
    if "minElapsed" in expect:  # time-based blind injection
        results.append({"check": f"elapsed >= {expect['minElapsed']}s", "ok": resp.get("elapsed", 0) >= float(expect["minElapsed"]),
                        "got": resp.get("elapsed")})
    if expect.get("canary"):
        deadline = time.time() + float(expect.get("canaryWait", 5))
        while time.time() < deadline and not HITS.get(token):
            time.sleep(0.2)
        results.append({"check": "app called back the canary", "ok": bool(HITS.get(token)), "got": HITS.get(token, [])[:3]})
    return results


def _list(v):
    return [] if v is None else (v if isinstance(v, list) else [v])


def wait_ready(target: str, health: str, timeout: float) -> str | None:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            with OPENER.open(urllib.request.Request(target.rstrip("/") + health), timeout=5) as r:
                return None if r.status < 500 else f"status {r.status}"
        except urllib.error.HTTPError as e:
            if e.code < 500:
                return None
            last = f"status {e.code}"
        except Exception as e:  # noqa: BLE001
            last = f"{type(e).__name__}: {e}"
        time.sleep(2)
    return f"app not ready after {timeout:.0f}s ({last})"


def run_poc(poc: dict, base_env: dict) -> dict:
    token = secrets.token_hex(8)
    env = {**base_env, "CANARY": f"{base_env['CANARY_BASE']}/{token}", "TOKEN": token}
    steps = (poc.get("steps") or [])[:MAX_STEPS]
    out = {"id": poc.get("id", "?"), "findingId": poc.get("findingId", ""), "title": poc.get("title", ""), "steps": []}
    if not steps:
        return {**out, "status": "skipped", "reason": "no executable steps"}
    n_checks, all_ok = 0, True
    for i, step in enumerate(steps, 1):
        resp = send(step, env)
        rec = {"n": i, "method": resp.get("method"), "url": resp.get("url"), "status": resp.get("status"),
               "elapsed": resp.get("elapsed"), "bodySnippet": (resp.get("body") or "")[:500]}
        if resp.get("error"):
            rec["error"] = resp["error"]
            out["steps"].append(rec)
            return {**out, "status": "error", "reason": f"step {i}: {resp['error']}"}
        for name, rx in (step.get("capture") or {}).items():
            m = re.search(rx, resp.get("body", "")) or re.search(rx, json.dumps(resp.get("headers", {})))
            if m:
                env[name] = m.group(1) if m.groups() else m.group(0)
            rec.setdefault("captured", {})[name] = bool(m)
        checks = check(step.get("expect") or {}, resp, token)
        rec["checks"] = checks
        n_checks += len(checks)
        all_ok = all_ok and all(c["ok"] for c in checks)
        out["steps"].append(rec)
    if n_checks == 0:
        return {**out, "status": "skipped", "reason": "PoC has no expectations to judge"}
    return {**out, "status": "reproduced" if all_ok else "not_reproduced"}


def main() -> int:
    pocs_path, results_path = sys.argv[1], sys.argv[2]
    pocs = json.load(open(pocs_path))
    pocs = (pocs.get("pocs") if isinstance(pocs, dict) else pocs)[:MAX_POCS]
    port = int(os.environ.get("CANARY_PORT", "8999"))
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), _Canary)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    env = {"TARGET": os.environ["TARGET"], "CANARY_BASE": f"http://canary:{port}",
           **{k: str(v) for k, v in json.loads(os.environ.get("VARS") or "{}").items()}}
    not_ready = wait_ready(env["TARGET"], os.environ.get("HEALTH", "/"), float(os.environ.get("READY_TIMEOUT", "120")))
    if not_ready:
        results = [{"id": p.get("id", "?"), "findingId": p.get("findingId", ""), "title": p.get("title", ""),
                    "status": "error", "reason": not_ready, "steps": []} for p in pocs]
    else:
        results = [run_poc(p, env) for p in pocs]
    json.dump({"ready": not_ready is None, "results": results}, open(results_path, "w"), indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
