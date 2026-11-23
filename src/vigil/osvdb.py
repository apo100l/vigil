"""Local OSV database for osv-scanner's --offline mode.

By default osv-scanner sends every package name, version, ecosystem and file hash to api.osv.dev (and, for
Maven, to api.deps.dev). vigil instead downloads the public per-ecosystem dumps from the OSV bucket — a FIXED
list of ecosystems, not the project's, so the download reveals nothing about what is scanned — and runs
osv-scanner with --offline in a container with no network at all.

Layout expected by osv-scanner (OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY):
    {dir}/osv-scalibr/{ecosystem}/all.zip
The host copy lives in <work_dir>/osv-db and is synced into the named Docker volume `vigil-osv-db` (no bind
mounts), which scans mount read-only.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, docker

BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
VOLUME = "vigil-osv-db"
CONTAINER_DIR = "/osvdb"
# Language/package ecosystems. OS distributions (Debian, Ubuntu, Alpine…) are covered by trivy/grype.
DEFAULT_ECOSYSTEMS = ["npm", "PyPI", "Maven", "Go", "crates.io", "RubyGems", "Packagist", "NuGet", "Pub",
                      "Hex", "SwiftURL", "GitHub Actions", "Hackage", "CRAN"]
MAX_BYTES = 1024 * 1024 * 1024
USER_AGENT = f"vigil-intel/{__version__}"


def db_dir(work_dir: Path) -> Path:
    return work_dir / "osv-db"


def _meta(work_dir: Path) -> dict:
    try:
        return json.loads((db_dir(work_dir) / "meta.json").read_text())
    except (OSError, ValueError):
        return {}


def _download(url: str, dest: Path, etag: str | None) -> tuple[str, str | None]:
    """Conditional GET streamed to disk. Returns (status, etag): status is 'updated' or 'unchanged'."""
    headers = {"User-Agent": USER_AGENT}
    if etag and dest.is_file():
        headers["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=300) as r:  # noqa: S310 - fixed https bucket
            tmp = dest.with_suffix(".tmp")
            total = 0
            with tmp.open("wb") as fh:
                while chunk := r.read(1 << 20):
                    total += len(chunk)
                    if total > MAX_BYTES:
                        raise RuntimeError(f"{url}: larger than {MAX_BYTES} bytes")
                    fh.write(chunk)
            if not zipfile.is_zipfile(tmp):
                tmp.unlink(missing_ok=True)
                raise RuntimeError(f"{url}: not a zip archive")
            os.replace(tmp, dest)
            return "updated", r.headers.get("ETag")
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return "unchanged", etag
        raise


def update(work_dir: Path, ecosystems: list[str], download=_download) -> dict[str, dict]:
    base = db_dir(work_dir) / "osv-scalibr"
    meta = _meta(work_dir)
    results = {}
    for eco in ecosystems:
        d = base / eco
        d.mkdir(parents=True, exist_ok=True)
        url = f"{BUCKET}/{urllib.parse.quote(eco)}/all.zip"
        try:
            status, etag = download(url, d / "all.zip", (meta.get(eco) or {}).get("etag"))
            meta[eco] = {"etag": etag, "fetched_at": datetime.now(timezone.utc).isoformat(),
                         "bytes": (d / "all.zip").stat().st_size}
            results[eco] = {"status": status, "bytes": meta[eco]["bytes"]}
        except Exception as e:  # noqa: BLE001 - per-ecosystem, keep going
            results[eco] = {"status": "failed", "error": f"{type(e).__name__}: {e}"[:300]}
    (db_dir(work_dir) / "meta.json").write_text(json.dumps(meta, indent=2))
    return results


def sync_volume(work_dir: Path, image: str) -> None:
    """Copy the host DB into the named volume (docker cp into a created container that mounts it)."""
    src = db_dir(work_dir) / "osv-scalibr"
    if not src.is_dir():
        return
    res = docker.run(image, ["--version"], inputs={f"{CONTAINER_DIR}/osv-scalibr": src},
                     volumes={VOLUME: CONTAINER_DIR}, timeout=600)
    if res.returncode != 0:
        raise docker.DockerError(f"syncing OSV DB into volume failed: {(res.stderr or res.stdout)[-300:]}")


def status(work_dir: Path) -> dict[str, dict]:
    meta = _meta(work_dir)
    return {eco: m for eco, m in meta.items() if (db_dir(work_dir) / "osv-scalibr" / eco / "all.zip").is_file()}


def present(work_dir: Path) -> bool:
    return bool(status(work_dir))
