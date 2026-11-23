import math

import pytest

from vigil.cvss import CvssError, roundup, score


def test_known_vectors():
    # Reference scores from the FIRST CVSS v3.1 examples.
    cases = {
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": (9.8, "Critical"),
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": (7.5, "High"),
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N": (3.1, "Low"),
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": (10.0, "Critical"),
        "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N": (0.0, "None"),
        "CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N": (5.4, "Medium"),
    }
    for vector, (expected, sev) in cases.items():
        r = score(vector)
        assert math.isclose(r.base_score, expected, abs_tol=0.05), f"{vector}: {r.base_score} != {expected}"
        assert r.severity == sev


def test_version_prefix_optional():
    a = score("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert a.base_score == 9.8
    assert a.vector.startswith("CVSS:3.1/")


def test_roundup():
    assert roundup(4.0) == 4.0
    assert roundup(4.02) == 4.1
    assert roundup(0.0) == 0.0


@pytest.mark.parametrize("bad", ["", "nonsense", "AV:N/AC:L", "CVSS:2.0/AV:N", "AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"])
def test_invalid(bad):
    with pytest.raises(CvssError):
        score(bad)
