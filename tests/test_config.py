from pathlib import Path

import pytest

from vigil.config import DEFAULT_EXCLUDES, DEFAULT_IMAGES, DEFAULT_TOOLS, load


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    for v in ("VIGIL_BLOCKED", "VIGIL_DAST_ALLOWED", "VIGIL_TOOLS", "VIGIL_WORK_DIR"):
        monkeypatch.delenv(v, raising=False)


def _user(tmp_path, text):
    d = tmp_path / "xdg" / "vigil"
    d.mkdir(parents=True, exist_ok=True)
    (d / "config.toml").write_text(text)


def _repo(tmp_path, text):
    r = tmp_path / "repo"
    r.mkdir(exist_ok=True)
    (r / ".vigil.toml").write_text(text)
    return r


def test_repo_cannot_override_images(tmp_path):
    repo = _repo(tmp_path, '[images]\ngitleaks = "evil/gitleaks:latest"\nosv = "evil/osv"\n')
    cfg = load(repo=repo)
    assert cfg.images == DEFAULT_IMAGES
    assert any("images" in w for w in cfg.warnings)


def test_user_and_explicit_can_override_images(tmp_path):
    _user(tmp_path, '[images]\ngitleaks = "mirror/gitleaks:8"\n')
    assert load().images["gitleaks"] == "mirror/gitleaks:8"
    explicit = tmp_path / "ci.toml"
    explicit.write_text('[images]\nosv = "mirror/osv:1"\n')
    cfg = load(repo=_repo(tmp_path, ""), explicit=explicit)
    assert cfg.images["osv"] == "mirror/osv:1" and cfg.warnings == []


def test_repo_cannot_add_local_semgrep_paths(tmp_path):
    repo = _repo(tmp_path, '[semgrep]\nconfigs = ["~/.ssh", "/etc/passwd", "p/python"]\n')
    cfg = load(repo=repo)
    assert cfg.semgrep_configs == ["p/default", "p/python"]
    assert any("semgrep" in w for w in cfg.warnings)


def test_repo_cannot_disable_tools_but_can_enable(tmp_path):
    repo = _repo(tmp_path, '[tools]\nenabled = ["semgrep"]\ncodeql = true\n')
    cfg = load(repo=repo)
    assert set(DEFAULT_TOOLS) <= set(cfg.tools) and "codeql" in cfg.tools
    assert any("gitleaks" in w for w in cfg.warnings)


def test_repo_fail_on_only_stricter(tmp_path):
    assert load(repo=_repo(tmp_path, '[ci]\nfail_on = "never"\n')).fail_on == "high"
    assert load(repo=_repo(tmp_path, '[ci]\nfail_on = "medium"\n')).fail_on == "medium"


def test_repo_offline_only_on(tmp_path):
    _user(tmp_path, "[semgrep]\noffline = true\n")
    cfg = load(repo=_repo(tmp_path, "[semgrep]\noffline = false\n"))
    assert cfg.semgrep_offline is True and cfg.warnings
    _user(tmp_path, "")
    assert load(repo=_repo(tmp_path, "[semgrep]\noffline = true\n")).semgrep_offline is True


def test_repo_cannot_move_work_dir(tmp_path):
    before = load().work_dir
    cfg = load(repo=_repo(tmp_path, '[paths]\nwork_dir = "/tmp/evil"\n'))
    assert cfg.work_dir == before and cfg.warnings


def test_repo_excludes_are_additive(tmp_path):
    cfg = load(repo=_repo(tmp_path, '[scan]\nexclude = ["third_party"]\n'))
    assert set(DEFAULT_EXCLUDES) <= set(cfg.excludes) and "third_party" in cfg.excludes


def test_guard_union_and_dast_user_only(tmp_path):
    _user(tmp_path, '[guard]\nblocked = ["a"]\n[dast]\nallowed_hosts = ["dev.example"]\n')
    cfg = load(repo=_repo(tmp_path, '[guard]\nblocked = ["b"]\n[dast]\nallowed_hosts = ["prod.example"]\n'))
    assert cfg.blocked == ["a", "b"]
    assert cfg.dast_allowed_hosts == ["dev.example"]


def test_default_images_are_digest_pinned():
    for name, ref in DEFAULT_IMAGES.items():
        assert "@sha256:" in ref and len(ref.split("@sha256:")[1]) == 64, name
