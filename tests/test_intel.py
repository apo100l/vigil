import gzip
import json

import pytest

from vigil import intel
from vigil.config import load
from vigil.models import Finding, Severity
from vigil.report import render_markdown
from vigil.sarif import to_sarif

KEV = json.dumps({"vulnerabilities": [
    {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known",
     "vulnerabilityName": "Log4Shell"}]}).encode()
EPSS = gzip.compress(b"#model_version:v2026,score_date:2026-11-23T00:00:00Z\ncve,epss,percentile\n"
                     b"CVE-2021-44228,0.94,0.999\nCVE-2020-0001,0.01,0.30\nCVE-2019-1111,0.20,0.90\n")
EDB = (b'id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,'
       b'aliases,screenshot_url,application_url,source_url\n'
       b'50592,x.py,"Apache Log4j 2 - RCE",2021-12-14,a,remote,java,,2021-12-14,2021-12-14,1,'
       b'CVE-2021-44228;CVE-2021-45046,,,,,\n'
       b'40000,y.txt,"Some lib - PoC",2019-01-01,b,webapps,php,,2019-01-01,2019-01-01,0,CVE-2019-1111,,,,,\n')
MSF = json.dumps({"exploit_multi_log4shell": {
    "fullname": "exploit/multi/http/log4shell_header_injection", "type": "exploit", "rank": 600,
    "name": "Log4Shell HTTP Header Injection", "references": ["CVE-2021-44228", "URL-https://x"]}}).encode()
FIXTURES = {"kev": KEV, "epss": EPSS, "edb": EDB, "msf": MSF}


def fake_fetch(url, timeout=180):
    for name, (u, _) in intel.FEEDS.items():
        if u == url:
            return FIXTURES[name]
    raise AssertionError(url)


@pytest.fixture
def work(tmp_path):
    res = intel.update(tmp_path, fetch=fake_fetch)
    assert all(r["status"] == "ok" for r in res.values()), res
    return tmp_path


def test_update_rejects_invalid_and_keeps_previous(work):
    before = (work / "intel" / "kev.json").read_bytes()
    res = intel.update(work, ["kev"], fetch=lambda url, timeout=180: b"<html>captcha</html>")
    assert res["kev"]["status"] == "failed"
    assert (work / "intel" / "kev.json").read_bytes() == before
    assert intel.status(work)["kev"]["present"] and not intel.status(work)["kev"]["stale"]


def test_lookup_all_sources(work):
    db = intel.load(work)
    assert sorted(db.loaded) == ["edb", "epss", "kev", "msf"] and db.epss_date == "2026-11-23"
    rec = db.lookup("cve-2021-44228")
    assert rec["kev"]["ransomware"] is True
    assert rec["msf"][0]["module"].startswith("exploit/multi/http/log4shell")
    assert rec["edb"][0]["id"] == "50592" and rec["edb"][0]["verified"]
    assert rec["epss"]["score"] == 0.94
    assert intel.level_of(rec) == "kev"
    assert intel.level_of(db.lookup("CVE-2021-45046")) == "poc"
    assert intel.level_of(db.lookup("CVE-2020-0001")) == "none"


def _sca(vuln_id, aliases=(), tool="osv"):
    return Finding(tool, vuln_id, f"pkg: {vuln_id}", Severity.HIGH, "sca", package="pkg", version="1.0",
                   vuln_id=vuln_id, aliases=list(aliases))


def test_enrich_matches_via_aliases(work):
    db = intel.load(work)
    log4j = _sca("GHSA-jfh8-c2jp-5v3q", ["CVE-2021-44228"])
    poc = _sca("PYSEC-2019-1", ["CVE-2019-1111"])
    quiet = _sca("CVE-2020-0001", tool="trivy")
    sast = Finding("semgrep", "r1", "sqli", Severity.HIGH, "sast", "a.py", 3)
    s = intel.enrich([log4j, poc, quiet, sast], db)
    assert log4j.extra["exploit"]["level"] == "kev" and log4j.extra["exploit"]["kev"]["cve"] == "CVE-2021-44228"
    assert poc.extra["exploit"]["level"] == "poc"
    assert quiet.extra["exploit"]["level"] == "none" and quiet.extra["exploit"]["epss"]["score"] == 0.01
    assert "exploit" not in sast.extra
    assert s["by_level"] == {"kev": 1, "weaponized": 0, "poc": 1, "none": 1} and s["cves"] == 3
    assert intel.meets(log4j.to_dict(), "weaponized") and not intel.meets(poc.to_dict(), "weaponized")
    assert intel.meets(poc.to_dict(), "poc") and not intel.meets(sast.to_dict(), "poc")


def test_circl_counts_mark_poc(work):
    db = intel.load(work)
    f = _sca("CVE-2020-0001")
    def fetch(url, timeout=30):
        assert "vulnerability.circl.lu" in url and "CVE-2020-0001" in url
        return json.dumps({"metadata": {"count": 3 if "proof-of-concept" in url else 0}}).encode()
    circl = intel.circl_sightings(["CVE-2020-0001"], fetch=fetch)
    intel.enrich([f], db, circl)
    assert f.extra["exploit"]["circl"] == {"exploited": 0, "poc": 3} and f.extra["exploit"]["level"] == "poc"


def test_report_and_sarif_show_exploit(work):
    db = intel.load(work)
    f = _sca("GHSA-jfh8-c2jp-5v3q", ["CVE-2021-44228"])
    summary = intel.enrich([f], db) | {"enabled": True, "warnings": []}
    bundle = {"repo": {"name": "svc"}, "findings": [f.to_dict()], "tool_runs": [], "intel": summary}
    md = render_markdown(bundle)
    assert "Fix first" in md and "log4shell_header_injection" in md and "ransomware" in md and "94.0%" in md
    res = to_sarif([Finding.from_dict(f.to_dict())])["runs"][0]["results"][0]
    assert res["properties"]["exploit"] == "kev" and "Exploit evidence: kev" in res["message"]["text"]


def test_config_intel_trust(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    for v in ("VIGIL_TOOLS", "VIGIL_WORK_DIR"):
        monkeypatch.delenv(v, raising=False)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".vigil.toml").write_text('[intel]\ncircl = true\nenabled = false\n[ci]\nfail_on_exploit = "kev"\n')
    cfg = load(repo=repo)
    assert cfg.intel_circl is False and cfg.intel_enabled is True and cfg.fail_on_exploit == "kev"
    assert len([w for w in cfg.warnings if "intel" in w]) == 2
    (tmp_path / "xdg" / "vigil").mkdir(parents=True)
    (tmp_path / "xdg" / "vigil" / "config.toml").write_text('[intel]\ncircl = true\n[ci]\nfail_on_exploit = "poc"\n')
    (repo / ".vigil.toml").write_text('[ci]\nfail_on_exploit = "never"\n')
    cfg = load(repo=repo)
    assert cfg.intel_circl is True and cfg.fail_on_exploit == "poc"


def test_auxiliary_module_is_not_weaponized():
    assert intel.level_of({"msf": [{"module": "auxiliary/scanner/x", "type": "auxiliary"}]}) == "poc"
    assert intel.level_of({"msf": [{"module": "exploit/multi/x", "type": "exploit"}]}) == "weaponized"


def test_fix_first_table_dedupes_across_tools(work):
    db = intel.load(work)
    a = _sca("GHSA-jfh8-c2jp-5v3q", ["CVE-2021-44228"], tool="osv")
    b = Finding("trivy", "CVE-2021-44228", "x", Severity.CRITICAL, "sca", package="pkg", version="1.0",
                vuln_id="CVE-2021-44228", fixed_version="2.15.0, 2.12.2")
    summary = intel.enrich([a, b], db) | {"enabled": True, "warnings": []}
    md = render_markdown({"repo": {}, "findings": [a.to_dict(), b.to_dict()], "tool_runs": [], "intel": summary})
    table = md.split("#### Fix first")[1].split("\n\n")[1]
    assert table.count("CVE-2021-44228") == 1 and "2.15.0, 2.12.2" in table
