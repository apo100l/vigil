import io
import zipfile

import pytest

from vigil import docker, osvdb
from vigil.config import Config, load
from vigil.tools.deps import OsvScanner, Trivy


def _zip_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("GHSA-x.json", "{}")
    return buf.getvalue()


def test_update_fixed_list_and_conditional(tmp_path):
    calls = []

    def fake(url, dest, etag):
        calls.append((url, etag))
        if etag:
            return "unchanged", etag
        dest.write_bytes(_zip_bytes())
        return "updated", '"e1"'

    res = osvdb.update(tmp_path, ["npm", "GitHub Actions"], download=fake)
    assert {r["status"] for r in res.values()} == {"updated"}
    assert calls[1][0].endswith("/GitHub%20Actions/all.zip")
    assert (tmp_path / "osv-db" / "osv-scalibr" / "npm" / "all.zip").is_file() and osvdb.present(tmp_path)
    res = osvdb.update(tmp_path, ["npm"], download=fake)
    assert res["npm"]["status"] == "unchanged" and calls[-1][1] == '"e1"'


@pytest.fixture
def captured(monkeypatch):
    seen = {}

    def fake_run(image, args, **kw):
        seen.update(image=image, args=args, **kw)
        return docker.RunResult(1, "", "", kw.get("host_out"))

    monkeypatch.setattr(docker, "run", fake_run)
    return seen


def test_osv_offline_has_no_network(tmp_path, captured):
    cfg = Config(work_dir=tmp_path)
    assert OsvScanner().run(tmp_path, cfg, tmp_path / "o").status == "skipped"  # no DB -> no silent online
    (tmp_path / "osv-db" / "osv-scalibr" / "npm").mkdir(parents=True)
    (tmp_path / "osv-db" / "osv-scalibr" / "npm" / "all.zip").write_bytes(_zip_bytes())
    (tmp_path / "osv-db" / "meta.json").write_text('{"npm": {"bytes": 1}}')
    OsvScanner().run(tmp_path, cfg, tmp_path / "o")
    assert captured["network"] is False and captured["args"][0] == "--offline"
    assert captured["volumes"] == {osvdb.VOLUME: f"{osvdb.CONTAINER_DIR}:ro"}
    assert captured["env"]["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] == osvdb.CONTAINER_DIR


def test_osv_online_only_when_opted_in(tmp_path, captured):
    OsvScanner().run(tmp_path, Config(work_dir=tmp_path, online_resolution=True), tmp_path / "o")
    assert captured["network"] is True and "--offline" not in captured["args"]


def test_trivy_offline_scan_flag(tmp_path, captured):
    Trivy().run(tmp_path, Config(work_dir=tmp_path), tmp_path / "o")
    assert "--offline-scan" in captured["args"]
    Trivy().run(tmp_path, Config(work_dir=tmp_path, online_resolution=True), tmp_path / "o")
    assert "--offline-scan" not in captured["args"]


def test_repo_cannot_enable_online_resolution(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    repo = tmp_path / "repo"; repo.mkdir()
    (repo / ".vigil.toml").write_text('[scan]\nonline_resolution = true\nosv_ecosystems = ["Hex", "Julia"]\n')
    cfg = load(repo=repo)
    assert cfg.online_resolution is False and any("online_resolution" in w for w in cfg.warnings)
    assert "Julia" in cfg.osv_ecosystems and "npm" in cfg.osv_ecosystems
    (tmp_path / "xdg" / "vigil").mkdir(parents=True)
    (tmp_path / "xdg" / "vigil" / "config.toml").write_text("[scan]\nonline_resolution = true\n")
    assert load().online_resolution is True
