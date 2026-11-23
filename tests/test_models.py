from vigil.models import Finding, Severity, dedupe


def test_severity_parse():
    assert Severity.parse("CRITICAL") == Severity.CRITICAL
    assert Severity.parse("error") == Severity.HIGH
    assert Severity.parse("warning") == Severity.MEDIUM
    assert Severity.parse("note") == Severity.LOW
    assert Severity.parse(None) == Severity.INFO
    assert Severity.parse("bogus", Severity.MEDIUM) == Severity.MEDIUM


def test_fingerprint_stable():
    a = Finding("semgrep", "r1", "t", Severity.HIGH, "sast", "a.py", 10)
    b = Finding("semgrep", "r1", "t2", Severity.LOW, "sast", "a.py", 10)
    assert a.fingerprint == b.fingerprint  # identity excludes title/severity


def test_dedupe_keeps_highest():
    a = Finding("semgrep", "r1", "t", Severity.LOW, "sast", "a.py", 10)
    b = Finding("semgrep", "r1", "t", Severity.CRITICAL, "sast", "a.py", 10)
    c = Finding("osv", "CVE-1", "t", Severity.HIGH, "sca", package="x", version="1")
    out = dedupe([a, b, c])
    assert len(out) == 2
    assert out[0].severity == Severity.CRITICAL


def test_roundtrip():
    f = Finding("trivy", "CVE-9", "t", Severity.HIGH, "sca", cwe=["CWE-79"])
    assert Finding.from_dict(f.to_dict()).fingerprint == f.fingerprint
