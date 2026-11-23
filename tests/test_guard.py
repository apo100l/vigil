import subprocess
from pathlib import Path

import pytest

from vigil.guard import GuardError, assert_target_allowed, blocked_match, host_of


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "proj"
    r.mkdir()
    _git(r, "init")
    _git(r, "config", "user.email", "dev@example.com")
    _git(r, "config", "user.name", "Dev")
    (r / "a.txt").write_text("x")
    _git(r, "add", "-A")
    _git(r, "commit", "-m", "init")
    return r


def test_blocklist_by_remote(repo):
    _git(repo, "remote", "add", "origin", "git@corp.example.org:team/secret.git")
    assert blocked_match(repo, [r"corp\.example\.org"])[1] == "remote"
    assert blocked_match(repo, [r"nope"]) is None


def test_blocklist_by_email(repo):
    assert blocked_match(repo, [r"@example\.com$"])[1] == "email"


def test_blocklist_by_path(repo):
    assert blocked_match(repo, [repo.name])[1] in ("path", "email", "remote")


def test_blocklist_empty(repo):
    assert blocked_match(repo, []) is None


def test_dast_allowlist():
    assert host_of("https://dev.example.com:8443/x") == "dev.example.com:8443"
    assert_target_allowed("https://dev.example.com/x", ["dev.example.com"])
    with pytest.raises(GuardError):
        assert_target_allowed("https://prod.example.com", ["dev.example.com"])
    with pytest.raises(GuardError):
        assert_target_allowed("https://dev.example.com", [])
