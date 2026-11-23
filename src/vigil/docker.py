"""Run tools in Docker WITHOUT bind mounts.

Bind mounts silently show an empty directory when the host path is not shared with the Docker VM
(Docker Desktop file sharing, Colima/OrbStack mounts) — every scanner then reports "nothing found".
Instead each run is: `docker create` -> `docker cp` inputs in -> `docker start -a` -> `docker cp` outputs
out -> `docker rm`. This works with any image (even shell-less ones) and any Docker backend.
Containers get `--network none` unless the tool needs a vulnerability database / ruleset download.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

# git inside containers sees files owned by another uid ("dubious ownership") — trust all dirs there.
GIT_SAFE_ENV = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"}


class DockerError(RuntimeError):
    pass


@dataclass
class RunResult:
    returncode: int
    stdout: str
    stderr: str
    out_dir: Path | None
    timed_out: bool = False


def available() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def _docker(*args: str, timeout: int | None = None, input_bytes: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, timeout=timeout, input=input_bytes)


def ensure_image(image: str) -> None:
    if _docker("image", "inspect", image).returncode == 0:
        return
    r = _docker("pull", "-q", image, timeout=1800)
    if r.returncode != 0:
        raise DockerError(f"cannot pull {image}: {r.stderr.decode(errors='replace').strip()[:300]}")


def run(
    image: str,
    args: list[str],
    *,
    inputs: dict[str, Path] | None = None,
    output_dir: str | None = None,
    host_out: Path | None = None,
    network: bool | str = False,
    network_aliases: list[str] | None = None,
    extra_create: list[str] | None = None,
    entrypoint: str | None = None,
    env: dict[str, str] | None = None,
    workdir: str | None = None,
    volumes: dict[str, str] | None = None,
    timeout: int = 900,
) -> RunResult:
    """Run `image args` with `inputs` ({container_path: host_path}) copied in.

    If `output_dir` (a container path) is given, it is created writable before start and copied back to
    `host_out` afterwards. `volumes` maps NAMED docker volumes (caches, never host paths) to container paths.
    `network`: False = no network, True = default bridge, a string = that (e.g. internal sandbox) network.
    """
    ensure_image(image)
    create = ["create"]
    if network is False:
        create += ["--network", "none"]
    elif isinstance(network, str):
        create += ["--network", network]
        for alias in network_aliases or []:
            create += ["--network-alias", alias]
    create += list(extra_create or [])
    for k, v in (env or {}).items():
        create += ["-e", f"{k}={v}"]
    if entrypoint is not None:
        create += ["--entrypoint", entrypoint]
    if workdir:
        create += ["-w", workdir]
    for vol, cpath in (volumes or {}).items():
        if "/" in vol:
            raise DockerError(f"only named volumes are allowed, got {vol!r}")
        create += ["-v", f"{vol}:{cpath}"]
    create += [image, *args]
    r = _docker(*create)
    if r.returncode != 0:
        raise DockerError(f"docker create failed: {r.stderr.decode(errors='replace').strip()[:300]}")
    cid = r.stdout.decode().strip()
    try:
        with tempfile.TemporaryDirectory(prefix="vigil-stage-") as stage:
            for cpath, hpath in (inputs or {}).items():
                _copy_in(cid, Path(hpath), cpath, Path(stage))
            if output_dir:
                empty = Path(stage) / "out-empty"
                empty.mkdir()
                os.chmod(empty, 0o777)  # tools that run as non-root must be able to write here
                _cp(str(empty) + "/.", f"{cid}:{output_dir}")
        timed_out = False
        try:
            st = _docker("start", "-a", cid, timeout=timeout)
            rc, out, err = st.returncode, st.stdout, st.stderr
        except subprocess.TimeoutExpired as e:
            _docker("kill", cid)
            timed_out, rc, out, err = True, 124, e.stdout or b"", e.stderr or b""
        if output_dir and host_out is not None:
            host_out.mkdir(parents=True, exist_ok=True)
            _cp(f"{cid}:{output_dir}/.", str(host_out), check=False)
        return RunResult(rc, out.decode(errors="replace"), err.decode(errors="replace"), host_out, timed_out)
    finally:
        _docker("rm", "-f", cid)


def _cp(src: str, dst: str, check: bool = True) -> None:
    r = _docker("cp", src, dst, timeout=1800)
    if check and r.returncode != 0:
        raise DockerError(f"docker cp {src} -> {dst} failed: {r.stderr.decode(errors='replace').strip()[:300]}")


def _copy_in(cid: str, host: Path, cpath: str, stage: Path) -> None:
    if host.is_dir():
        # "<dir>/." copies the contents; a missing destination dir is created.
        _cp(str(host) + "/.", f"{cid}:{cpath}")
    elif host.is_file():
        # A file's destination parent must exist: stage it inside a dir named like the parent.
        holder = stage / f"in-{abs(hash(cpath))}"
        holder.mkdir()
        shutil.copy2(host, holder / Path(cpath).name)
        _cp(str(holder) + "/.", f"{cid}:{str(Path(cpath).parent)}")
    else:
        raise DockerError(f"input not found: {host}")
