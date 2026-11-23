"""`vigil validate`: replay the LLM review's PoCs against the app running in an isolated sandbox.

Turns "exploitation steps on paper" into "reproduced / not reproduced" WITHOUT touching anything real:

  1. build the app image from the SANITIZED clone (no live secrets in the build context);
  2. start it on a fresh `docker network create --internal` network — no route to the internet, the LAN or the
     host — with all capabilities dropped except a small allowlist, no-new-privileges, pids/memory/cpu limits,
     and no mounts;
  3. run sandbox_runner.py in a second container on that network: it waits for the app's health path, replays
     each declarative HTTP PoC (data, never code) and judges it by its `expect` blocks; a built-in canary
     listener proves blind effects (SSRF / RCE / JNDI callbacks);
  4. tear everything down (image too, unless --keep).

Trust: running this is always an explicit user command. A repo's .vigil.toml may only describe how its own app
runs (see config.SANDBOX_APP_KEYS); network/resource settings are the user's. PoCs come from the LLM review and
are untrusted data: the runner sends requests only to the app and the canary.
"""

from __future__ import annotations

import json
import secrets
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import docker
from .config import Config

RUNNER = Path(__file__).with_name("sandbox_runner.py")
APP_CAPS = ["CHOWN", "SETUID", "SETGID", "NET_BIND_SERVICE", "DAC_OVERRIDE", "FOWNER"]
HARDEN = ["--security-opt", "no-new-privileges", "--pids-limit", "512", "--cap-drop", "ALL"]


class SandboxError(RuntimeError):
    pass


@dataclass
class AppSpec:
    dockerfile: str = "Dockerfile"
    context: str = "."
    port: int = 8080
    health_path: str = "/"
    ready_timeout: int = 120
    env: dict = field(default_factory=dict)
    vars: dict = field(default_factory=dict)

    @classmethod
    def from_config(cls, cfg: Config) -> "AppSpec":
        a = cfg.sandbox_app
        return cls(dockerfile=str(a.get("dockerfile", "Dockerfile")), context=str(a.get("context", ".")),
                   port=int(a.get("port", 8080)), health_path=str(a.get("health_path", "/")),
                   ready_timeout=int(a.get("ready_timeout", 120)),
                   env={str(k): str(v) for k, v in (a.get("env") or {}).items()},
                   vars={str(k): str(v) for k, v in (a.get("vars") or {}).items()})


def _inside(root: Path, rel: str) -> Path:
    p = (root / rel).resolve()
    if not p.is_relative_to(root.resolve()):
        raise SandboxError(f"{rel!r} escapes the repository")
    return p


def load_pocs(path: Path) -> list[dict]:
    data = json.loads(path.read_text())
    pocs = data.get("pocs") if isinstance(data, dict) else data
    if not isinstance(pocs, list):
        raise SandboxError(f"{path}: expected {{\"pocs\": [...]}}")
    return [p for p in pocs if isinstance(p, dict)]


def _d(*args: str, timeout: int | None = 120) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def validate(root: Path, pocs: list[dict], cfg: Config, out: Path, keep: bool = False, log=print) -> dict:
    spec = AppSpec.from_config(cfg)
    dockerfile = _inside(root, spec.dockerfile)
    context = _inside(root, spec.context)
    if not dockerfile.is_file():
        raise SandboxError(f"no Dockerfile at {spec.dockerfile!r} — set [sandbox].dockerfile / context / port "
                           "in .vigil.toml (repo) or your config")
    out.mkdir(parents=True, exist_ok=True)
    rid = secrets.token_hex(4)
    tag, net, app = f"vigil-sbx-{rid}:latest", f"vigil-sbx-{rid}", f"vigil-sbx-app-{rid}"

    log(f"Building app image from the sanitized clone ({spec.dockerfile}, build network "
        f"{'on' if cfg.sandbox_build_network else 'off'}) ...")
    build = ["build", "-f", str(dockerfile), "-t", tag, "--label", "vigil.sandbox=1"]
    if not cfg.sandbox_build_network:
        build += ["--network", "none"]
    b = _d(*build, str(context), timeout=3600)
    (out / "build.log").write_text(b.stdout + b.stderr)
    if b.returncode != 0:
        raise SandboxError(f"docker build failed (see {out / 'build.log'}): {(b.stderr or b.stdout).strip()[-400:]}")

    result: dict = {"spec": {k: v for k, v in spec.__dict__.items() if k not in ("env", "vars")}, "results": []}
    try:
        r = _d("network", "create", "--internal", "--label", "vigil.sandbox=1", net)
        if r.returncode != 0:
            raise SandboxError(f"cannot create sandbox network: {r.stderr.strip()[:300]}")
        run = ["run", "-d", "--name", app, "--network", net, "--network-alias", "app",
               "--memory", cfg.sandbox_memory, "--cpus", cfg.sandbox_cpus, *HARDEN,
               *[a for c in APP_CAPS for a in ("--cap-add", c)], "--label", "vigil.sandbox=1"]
        for k, v in spec.env.items():
            run += ["-e", f"{k}={v}"]
        r = _d(*run, tag)
        if r.returncode != 0:
            raise SandboxError(f"cannot start the app container: {r.stderr.strip()[:300]}")
        log(f"App started on internal network {net} (no egress); running {len(pocs)} PoC(s) ...")

        with tempfile.TemporaryDirectory(prefix="vigil-pocs-") as tmp:
            pocs_file = Path(tmp) / "pocs.json"
            pocs_file.write_text(json.dumps({"pocs": pocs}))
            res = docker.run(
                cfg.images["runner"], ["python", "/runner/run.py", "/in/pocs.json", "/out/results.json"],
                inputs={"/runner/run.py": RUNNER, "/in/pocs.json": pocs_file},
                output_dir="/out", host_out=out / "runner", network=net, network_aliases=["canary"],
                extra_create=[*HARDEN, "--memory", "512m"],
                env={"TARGET": f"http://app:{spec.port}", "HEALTH": spec.health_path,
                     "READY_TIMEOUT": str(spec.ready_timeout), "VARS": json.dumps(spec.vars)},
                timeout=spec.ready_timeout + 60 * max(1, len(pocs)),
            )
        report = out / "runner" / "results.json"
        if not report.is_file():
            raise SandboxError(f"PoC runner produced no results (rc={res.returncode}): {(res.stderr or res.stdout)[-400:]}")
        result.update(json.loads(report.read_text()))
    finally:
        logs = _d("logs", "--tail", "300", app)
        (out / "app.log").write_text((logs.stdout or "") + (logs.stderr or ""))
        _d("rm", "-f", app)
        _d("network", "rm", net)
        if not keep:
            _d("rmi", "-f", tag)
    counts: dict[str, int] = {}
    for x in result.get("results", []):
        counts[x["status"]] = counts.get(x["status"], 0) + 1
    result["counts"] = counts
    (out / "validation.json").write_text(json.dumps(result, indent=2, ensure_ascii=False))
    (out / "validation.md").write_text(render(result))
    return result


_ICON = {"reproduced": "✅", "not_reproduced": "❌", "error": "⚠️", "skipped": "➖"}


def render(result: dict) -> str:
    out = ["# vigil sandbox validation", ""]
    if not result.get("ready", True):
        out += ["**The app never became ready in the sandbox** — see `app.log`. No PoC was judged.", ""]
    c = result.get("counts", {})
    out += [", ".join(f"{_ICON.get(k, '')} {k}: {v}" for k, v in sorted(c.items())) or "_no PoCs_", "",
            "| PoC | Finding | Result | Reason |", "|---|---|---|---|"]
    for r in result.get("results", []):
        out.append(f"| {r['id']} | {r.get('findingId', '')} {r.get('title', '')[:60]} | {_ICON.get(r['status'], '')} "
                   f"{r['status']} | {(r.get('reason') or '').replace('|', '/')[:120]} |")
    out.append("")
    for r in result.get("results", []):
        if not r.get("steps"):
            continue
        out += [f"## {r['id']} — {r['status']}", ""]
        for s in r["steps"]:
            if s.get("error"):
                out.append(f"- step {s['n']}: `{s.get('method')} {s.get('url')}` → ⚠️ {s['error']}")
                continue
            out.append(f"- step {s['n']}: `{s.get('method')} {s.get('url')}` → {s.get('status')} ({s.get('elapsed')}s)")
            for ch in s.get("checks", []):
                out.append(f"  - {'✓' if ch['ok'] else '✗'} {ch['check']}" + (f" (got {ch['got']!r})" if 'got' in ch and not ch['ok'] else ""))
        out.append("")
    out.append("_Sandbox: internal Docker network (no egress), caps dropped, no mounts; PoCs replayed as declarative HTTP only._")
    return "\n".join(out) + "\n"
