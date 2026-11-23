import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vigil import sandbox, sandbox_runner as runner
from vigil.config import Config, load
from vigil.guard import GuardError
from vigil.tools.dast import auth_header, seed_urls, zap_plan


class _App(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/secret"):
            ok = self.headers.get("Authorization") == "Bearer T1"
            self.send_response(200 if ok else 401); self.end_headers()
            self.wfile.write(b"bob-ssn-123" if ok else b"no")
        elif self.path.startswith("/fetch"):
            import urllib.request
            url = self.path.split("url=", 1)[1]
            urllib.request.urlopen(url, timeout=3).read()
            self.send_response(200); self.end_headers()
        else:
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(200); self.end_headers(); self.wfile.write(b'{"token": "T1"}')

    def log_message(self, *a):
        pass


@pytest.fixture
def env():
    app = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    canary = ThreadingHTTPServer(("127.0.0.1", 0), runner._Canary)
    for s in (app, canary):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield {"TARGET": f"http://127.0.0.1:{app.server_port}", "CANARY_BASE": f"http://127.0.0.1:{canary.server_port}"}
    app.shutdown(); canary.shutdown()


def test_runner_capture_and_expect(env):
    poc = {"id": "P1", "steps": [
        {"method": "POST", "path": "/login", "body": {"u": "a"}, "capture": {"TOK": '"token": "([^"]+)"'}},
        {"method": "GET", "path": "/secret", "headers": {"Authorization": "Bearer {{TOK}}"},
         "expect": {"status": 200, "bodyContains": "bob-ssn"}}]}
    assert runner.run_poc(poc, env)["status"] == "reproduced"
    poc["steps"][1]["headers"] = {"Authorization": "Bearer wrong"}
    assert runner.run_poc(poc, env)["status"] == "not_reproduced"


def test_runner_canary_proves_blind_effect(env):
    poc = {"id": "P2", "steps": [{"method": "GET", "path": "/fetch?url={{CANARY}}", "expect": {"canary": True}}]}
    assert runner.run_poc(poc, env)["status"] == "reproduced"


def test_runner_refuses_other_hosts_and_needs_expectations(env):
    out = runner.run_poc({"id": "P3", "steps": [{"method": "GET", "path": "http://example.com/", "expect": {"status": 200}}]}, env)
    assert out["status"] == "error" and "outside the sandbox" in out["reason"]
    assert runner.run_poc({"id": "P4", "steps": [{"method": "GET", "path": "/"}]}, env)["status"] == "skipped"


def test_appspec_paths_cannot_escape(tmp_path):
    cfg = Config(sandbox_app={"dockerfile": "../../etc/Dockerfile"})
    with pytest.raises(sandbox.SandboxError, match="escapes"):
        sandbox.validate(tmp_path, [], cfg, tmp_path / "out")


def test_render_report():
    md = sandbox.render({"ready": True, "counts": {"reproduced": 1}, "results": [
        {"id": "P1", "findingId": "F1", "title": "x", "status": "reproduced", "steps": [
            {"n": 1, "method": "GET", "url": "http://app/", "status": 200, "elapsed": 0.1,
             "checks": [{"check": "status in [200]", "ok": True}]}]},
        {"id": "P2", "status": "error", "reason": "refused", "steps": [
            {"n": 1, "method": "GET", "url": "http://x/", "error": "refused"}]}]})
    assert "✅ reproduced" in md and "⚠️ refused" in md and "None" not in md


def test_sandbox_config_trust(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    repo = tmp_path / "repo"; repo.mkdir()
    (repo / ".vigil.toml").write_text('[sandbox]\nport = 3000\nhealth_path = "/h"\nmemory = "64g"\nbuild_network = false\n')
    cfg = load(repo=repo)
    assert cfg.sandbox_app == {"port": 3000, "health_path": "/h"}
    assert cfg.sandbox_memory == "2g" and cfg.sandbox_build_network is True
    assert {w.split("ignored ")[1].split(" ")[0] for w in cfg.warnings} == {"sandbox.build_network", "sandbox.memory"}


def test_seed_urls():
    eps = [{"method": "GET", "path": "/api/users/{id}"}, {"method": "GET", "path": "/u/<name>/x"},
           {"method": "GET", "path": "/o/:orgId"}, {"method": "POST", "path": "/login"},
           {"method": "GET", "path": "https://evil.example/x"}, {"method": "GET", "path": "//evil.example/x"},
           {"method": "GET", "path": "/api/users/{id}"}]
    got = [(s["method"], s["url"]) for s in seed_urls("https://dev.example:8443", eps)]
    assert got == [("GET", "https://dev.example:8443/api/users/1"), ("GET", "https://dev.example:8443/u/1/x"),
                   ("GET", "https://dev.example:8443/o/1")]
    assert ("POST", "https://dev.example:8443/login") in [(s["method"], s["url"]) for s in seed_urls("https://dev.example:8443", eps, unsafe=True)]


def test_zap_plan_shape():
    plan = zap_plan("https://dev.example", [{"method": "GET", "url": "https://dev.example/a"}], active=False)
    types = [j["type"] for j in plan["jobs"]]
    assert types == ["requestor", "spider", "passiveScan-wait", "report"]
    assert plan["jobs"][-1]["parameters"]["template"] == "traditional-json"
    assert "activeScan" in [j["type"] for j in zap_plan("https://dev.example", [], active=True)["jobs"]]
    json.dumps(plan)


def test_auth_header_from_env_only(monkeypatch):
    assert auth_header(Config()) is None
    cfg = Config(dast_auth_value_env="MY_TOKEN")
    monkeypatch.delenv("MY_TOKEN", raising=False)
    with pytest.raises(GuardError):
        auth_header(cfg)
    monkeypatch.setenv("MY_TOKEN", "Bearer x")
    assert auth_header(cfg) == ("Authorization", "Bearer x")


def test_repo_cannot_set_dast_auth(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("VIGIL_DAST_AUTH", raising=False)
    repo = tmp_path / "repo"; repo.mkdir()
    (repo / ".vigil.toml").write_text('[dast.auth]\nheader = "X-Api-Key"\nvalue_env = "HOME"\n')
    cfg = load(repo=repo)
    assert cfg.dast_auth_value_env == "" and cfg.dast_auth_header == "Authorization"
