"""CVSS v3.1 base-score calculator (FIRST specification, section 7).

Scores are always computed here from the vector — never taken from an LLM or a tool as-is.
"""

from __future__ import annotations

from dataclasses import dataclass

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class CvssError(ValueError):
    pass


@dataclass(frozen=True)
class CvssScore:
    vector: str
    base_score: float
    severity: str  # None / Low / Medium / High / Critical


def roundup(value: float) -> float:
    """Spec Appendix A: smallest number, to 1 decimal, >= value — float-safe."""
    as_int = round(value * 100000)
    if as_int % 10000 == 0:
        return as_int / 100000.0
    return (as_int // 10000 + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    if not vector or not isinstance(vector, str):
        raise CvssError("empty vector")
    parts = vector.strip().split("/")
    if parts and parts[0].upper().startswith("CVSS:"):
        if parts[0].upper() not in ("CVSS:3.1", "CVSS:3.0"):
            raise CvssError(f"unsupported version {parts[0]}")
        parts = parts[1:]
    metrics: dict[str, str] = {}
    for p in parts:
        if ":" not in p:
            raise CvssError(f"bad metric {p!r}")
        k, v = p.split(":", 1)
        metrics[k.upper()] = v.upper()
    missing = [k for k in _REQUIRED if k not in metrics]
    if missing:
        raise CvssError(f"missing metrics: {','.join(missing)}")
    if metrics["S"] not in ("U", "C"):
        raise CvssError("S must be U or C")
    for k, table in _WEIGHTS.items():
        if metrics[k] not in table:
            raise CvssError(f"bad value {k}:{metrics[k]}")
    if metrics["PR"] not in _PR_UNCHANGED:
        raise CvssError(f"bad value PR:{metrics['PR']}")
    return metrics


def severity_of(score: float) -> str:
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def score(vector: str) -> CvssScore:
    m = parse_vector(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - _WEIGHTS["C"][m["C"]]) * (1 - _WEIGHTS["I"][m["I"]]) * (1 - _WEIGHTS["A"][m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * _WEIGHTS["AV"][m["AV"]] * _WEIGHTS["AC"][m["AC"]] * pr * _WEIGHTS["UI"][m["UI"]]
    if impact <= 0:
        base = 0.0
    elif changed:
        base = roundup(min(1.08 * (impact + exploitability), 10))
    else:
        base = roundup(min(impact + exploitability, 10))
    canonical = "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in _REQUIRED)
    return CvssScore(vector=canonical, base_score=base, severity=severity_of(base))
