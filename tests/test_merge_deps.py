from vigil.models import DEPS_TOOL, Finding, Severity, dedupe, merge_dependency_findings, package_key, version_key


def F(tool, vid, pkg, ver, sev=Severity.HIGH, aliases=(), path="pom.xml", fixed=""):
    return Finding(tool, vid, f"{pkg}: {vid}", sev, "sca", path=path, package=pkg, version=ver,
                   vuln_id=vid, aliases=list(aliases), fixed_version=fixed)


def test_keys():
    assert package_key("org.apache.logging.log4j:log4j-core") == package_key("log4j-core")
    assert package_key("PyYAML") == package_key("pyyaml") and package_key("zope_interface") == package_key("zope.interface")
    assert package_key("Django") == package_key("django")
    assert version_key("5.3.0") == version_key("5.3") == version_key("v5.3")
    assert version_key("1.0-rc1") == "1.0-rc1" and version_key("2.0") == "2"


def test_merges_across_tools_ids_and_versions():
    fs = [
        F("osv", "GHSA-jfh8-c2jp-5v3q", "org.apache.logging.log4j:log4j-core", "2.14.1",
          Severity.CRITICAL, ["CVE-2021-44228"], fixed="2.15.0"),
        F("trivy", "CVE-2021-44228", "org.apache.logging.log4j:log4j-core", "2.14.1", Severity.HIGH,
          ["GHSA-jfh8-c2jp-5v3q"], fixed="2.15.0, 2.12.2"),
        F("grype", "GHSA-jfh8-c2jp-5v3q", "log4j-core", "2.14.1", Severity.CRITICAL, path=""),
        F("osv", "PYSEC-2021-1", "pyyaml", "5.3", aliases=["CVE-2020-14343"], path="requirements.txt"),
        F("osv", "GHSA-8q59-q68h-6hv4", "pyyaml", "5.3.0", aliases=["CVE-2020-14343"], path="requirements.txt"),
        F("trivy", "CVE-2020-14343", "PyYAML", "5.3", path="requirements.txt"),
        F("trivy", "CVE-2020-1747", "PyYAML", "5.3", path="requirements.txt"),  # different vuln: stays separate
        Finding("semgrep", "r1", "sqli", Severity.HIGH, "sast", "a.py", 3),
    ]
    out = merge_dependency_findings(fs)
    deps = [f for f in out if f.tool == DEPS_TOOL]
    assert len(out) == 4 and len(deps) == 3
    log4j = next(f for f in deps if f.vuln_id == "CVE-2021-44228")
    assert log4j.severity == Severity.CRITICAL and log4j.package == "org.apache.logging.log4j:log4j-core"
    assert log4j.fixed_version == "2.15.0, 2.12.2" and "GHSA-jfh8-c2jp-5v3q" in log4j.aliases
    assert [s["tool"] for s in log4j.extra["sources"]] == ["grype", "osv", "trivy"]
    assert log4j.path == "pom.xml" and log4j.extra["locations"] == ["pom.xml"]
    assert {f.vuln_id for f in deps} == {"CVE-2021-44228", "CVE-2020-14343", "CVE-2020-1747"}


def test_vendor_bulletins_do_not_link_distinct_cves():
    fs = [F("trivy", "CVE-2023-0001", "openssl", "3.0.2", aliases=["DSA-5000-1"]),
          F("trivy", "CVE-2023-0002", "openssl", "3.0.2", aliases=["DSA-5000-1"])]
    assert len(merge_dependency_findings(fs)) == 2


def test_fingerprint_stable_regardless_of_sources():
    a = merge_dependency_findings([F("osv", "GHSA-x", "lib", "1.0", aliases=["CVE-2020-1"])])[0]
    b = merge_dependency_findings([F("osv", "GHSA-x", "lib", "1.0", aliases=["CVE-2020-1"]),
                                   F("trivy", "CVE-2020-1", "LIB", "1", path="other/pom.xml")])[0]
    assert a.fingerprint == b.fingerprint and a.vuln_id == "CVE-2020-1"
    assert len(dedupe([a, b])) == 1


def test_no_cve_uses_first_id():
    out = merge_dependency_findings([F("osv", "GHSA-bbbb", "x", "1", aliases=["PYSEC-1"]),
                                     F("osv", "PYSEC-1", "x", "1")])
    assert len(out) == 1 and out[0].vuln_id == "GHSA-bbbb"
