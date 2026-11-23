"""Exploit intelligence: is there evidence that a vulnerability found in the project is actually exploitable?

Scanners (osv / trivy / grype) already answer "which known CVEs affect the dependencies". This module adds
"how dangerous is each one in practice", from free public sources:

  kev   CISA Known Exploited Vulnerabilities     exploited in the wild (incl. ransomware flag)
  msf   Rapid7 Metasploit module metadata         a weaponized, ready-to-run exploit module exists
  edb   Exploit-DB (OffSec) files_exploits.csv    a public exploit / PoC is published
  epss  FIRST EPSS scores                         probability of exploitation in the next 30 days
  circl CIRCL Vulnerability-Lookup sightings      exploited / PoC sightings (OPT-IN, online, see below)

Privacy model (local-first): `vigil intel update` downloads each feed IN FULL, so the request reveals nothing
about the project. Matching happens offline at scan time. CIRCL publishes no practical bulk dump (sightings
alone are ~1 GB), so it is queried per CVE — that discloses the project's CVE list to CIRCL, hence it is off by
default and can be enabled only in the USER config ([intel].circl = true), never by a scanned repo.

Feed contents are untrusted data: they are parsed, never executed, and size-capped.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import os
import re
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .models import Finding

USER_AGENT = f"vigil-intel/{__version__}"
MAX_FEED_BYTES = 200 * 1024 * 1024
STALE_DAYS = 7

FEEDS: dict[str, tuple[str, str]] = {
    "kev": ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "kev.json"),
    "epss": ("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", "epss.csv.gz"),
    "edb": ("https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv", "edb.csv"),
    "msf": ("https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json",
            "msf.json"),
}
CIRCL_API = "https://vulnerability.circl.lu/api/sighting/"

# Exploit maturity, strongest first. Used for sorting, report badges and --fail-on-exploit.
LEVELS = ["kev", "weaponized", "poc", "none"]
LEVEL_TITLE = {"kev": "Exploited in the wild (CISA KEV)", "weaponized": "Weaponized (Metasploit module)",
               "poc": "Public exploit / PoC", "none": "No known exploit"}

_CVE_RX = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


class IntelError(RuntimeError):
    pass


def intel_dir(work_dir: Path) -> Path:
    return work_dir / "intel"


# ---------------------------------------------------------------------------
# Download
# ---------------------------------------------------------------------------
def _fetch(url: str, timeout: int = 180) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https URLs above
        data = r.read(MAX_FEED_BYTES + 1)
    if len(data) > MAX_FEED_BYTES:
        raise IntelError(f"{url}: larger than {MAX_FEED_BYTES} bytes, refusing")
    return data


def _validate(name: str, data: bytes) -> None:
    """Make sure a download is the feed we expect before it replaces the cached copy."""
    try:
        if name == "kev":
            assert isinstance(json.loads(data).get("vulnerabilities"), list)
        elif name == "msf":
            assert isinstance(json.loads(data), dict)
        elif name == "edb":
            head = data[:2000].decode("utf-8", "replace").splitlines()[0]
            assert "codes" in head.split(",") and head.startswith("id,")
        elif name == "epss":
            text = gzip.decompress(data)[:500].decode("utf-8", "replace")
            assert "cve,epss,percentile" in text
    except Exception as e:  # noqa: BLE001
        raise IntelError(f"{name}: downloaded content is not a valid {name} feed ({type(e).__name__})") from e


def update(work_dir: Path, names: list[str] | None = None, fetch=_fetch) -> dict[str, dict]:
    """Download feeds into <work_dir>/intel. A failed/invalid download keeps the previous copy."""
    d = intel_dir(work_dir)
    d.mkdir(parents=True, exist_ok=True)
    meta = _read_meta(d)
    results: dict[str, dict] = {}
    for name in names or list(FEEDS):
        if name not in FEEDS:
            results[name] = {"status": "unknown feed"}
            continue
        url, fname = FEEDS[name]
        try:
            data = fetch(url)
            _validate(name, data)
            tmp = d / (fname + ".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, d / fname)
            meta[name] = {"url": url, "file": fname, "bytes": len(data),
                          "fetched_at": datetime.now(timezone.utc).isoformat()}
            results[name] = {"status": "ok", "bytes": len(data)}
        except Exception as e:  # noqa: BLE001 - report per feed, keep going
            results[name] = {"status": "failed", "error": f"{type(e).__name__}: {e}"[:300]}
    (d / "meta.json").write_text(json.dumps(meta, indent=2))
    return results


def _read_meta(d: Path) -> dict:
    try:
        return json.loads((d / "meta.json").read_text())
    except (OSError, ValueError):
        return {}


def status(work_dir: Path) -> dict[str, dict]:
    d = intel_dir(work_dir)
    meta = _read_meta(d)
    out = {}
    for name, (_, fname) in FEEDS.items():
        m = meta.get(name)
        if not m or not (d / fname).is_file():
            out[name] = {"present": False}
            continue
        age = _age_days(m.get("fetched_at", ""))
        out[name] = {"present": True, "fetched_at": m.get("fetched_at"), "bytes": m.get("bytes"),
                     "age_days": age, "stale": age is None or age > STALE_DAYS}
    return out


def _age_days(iso: str) -> float | None:
    try:
        return round((datetime.now(timezone.utc) - datetime.fromisoformat(iso)).total_seconds() / 86400, 1)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Offline database
# ---------------------------------------------------------------------------
@dataclass
class IntelDB:
    kev: dict[str, dict] = field(default_factory=dict)
    epss: dict[str, tuple[float, float]] = field(default_factory=dict)
    edb: dict[str, list[dict]] = field(default_factory=dict)
    msf: dict[str, list[dict]] = field(default_factory=dict)
    loaded: list[str] = field(default_factory=list)
    epss_date: str = ""

    def lookup(self, cve: str) -> dict:
        cve = cve.upper()
        rec: dict = {}
        if cve in self.kev:
            rec["kev"] = self.kev[cve]
        if cve in self.msf:
            rec["msf"] = self.msf[cve][:5]
        if cve in self.edb:
            rec["edb"] = self.edb[cve][:5]
        if cve in self.epss:
            score, pct = self.epss[cve]
            rec["epss"] = {"score": score, "percentile": pct}
        return rec


def load(work_dir: Path) -> IntelDB:
    """Parse whatever feeds are cached. Missing feeds are simply absent (see IntelDB.loaded)."""
    d = intel_dir(work_dir)
    db = IntelDB()
    if (d / "kev.json").is_file():
        for v in json.loads((d / "kev.json").read_text()).get("vulnerabilities", []):
            cve = str(v.get("cveID", "")).upper()
            if cve:
                db.kev[cve] = {"date_added": v.get("dateAdded", ""),
                               "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
                               "name": v.get("vulnerabilityName", "")}
        db.loaded.append("kev")
    if (d / "epss.csv.gz").is_file():
        with gzip.open(d / "epss.csv.gz", "rt", encoding="utf-8", errors="replace") as fh:
            first = fh.readline()
            m = re.search(r"score_date:([0-9-]+)", first)
            db.epss_date = m.group(1) if m else ""
            reader = csv.DictReader(fh if first.startswith("#") else io.StringIO(first + fh.read()))
            for row in reader:
                try:
                    db.epss[row["cve"].upper()] = (float(row["epss"]), float(row["percentile"]))
                except (KeyError, ValueError):
                    continue
        db.loaded.append("epss")
    if (d / "edb.csv").is_file():
        with (d / "edb.csv").open(encoding="utf-8", errors="replace", newline="") as fh:
            for row in csv.DictReader(fh):
                for cve in _CVE_RX.findall(row.get("codes") or ""):
                    db.edb.setdefault(cve.upper(), []).append({
                        "id": row.get("id", ""), "title": (row.get("description") or "")[:160],
                        "type": row.get("type", ""), "verified": row.get("verified") == "1",
                        "url": f"https://www.exploit-db.com/exploits/{row.get('id', '')}"})
        db.loaded.append("edb")
    if (d / "msf.json").is_file():
        for mod in json.loads((d / "msf.json").read_text()).values():
            if not isinstance(mod, dict):
                continue
            for ref in mod.get("references") or []:
                if isinstance(ref, str) and _CVE_RX.fullmatch(ref):
                    db.msf.setdefault(ref.upper(), []).append({
                        "module": mod.get("fullname", ""), "type": mod.get("type", ""),
                        "rank": mod.get("rank", 0), "name": (mod.get("name") or "")[:160]})
        for mods in db.msf.values():  # real exploit modules first, then by Metasploit rank
            mods.sort(key=lambda m: (m["type"] != "exploit", -int(m.get("rank") or 0)))
        db.loaded.append("msf")
    return db


# ---------------------------------------------------------------------------
# CIRCL (opt-in, online)
# ---------------------------------------------------------------------------
def circl_sightings(cves: list[str], fetch=_fetch, limit: int = 200) -> dict[str, dict]:
    """Per-CVE counts of 'exploited' and 'published-proof-of-concept' sightings. Sends CVE IDs to CIRCL."""
    out: dict[str, dict] = {}
    for cve in sorted(set(c.upper() for c in cves))[:limit]:
        counts = {}
        for kind in ("exploited", "published-proof-of-concept"):
            q = urllib.parse.urlencode({"vuln_id": cve, "type": kind, "per_page": 1})
            try:
                j = json.loads(fetch(f"{CIRCL_API}?{q}", timeout=30))
                counts[kind] = int((j.get("metadata") or {}).get("count") or 0)
            except Exception:  # noqa: BLE001 - best effort
                counts[kind] = -1
            time.sleep(0.1)  # be polite to a free public service
        out[cve] = {"exploited": counts["exploited"], "poc": counts["published-proof-of-concept"]}
    return out


# ---------------------------------------------------------------------------
# Enrichment
# ---------------------------------------------------------------------------
def finding_cves(f: Finding) -> list[str]:
    ids = [f.vuln_id, f.rule_id, *f.aliases]
    seen: list[str] = []
    for i in ids:
        for c in _CVE_RX.findall(i or ""):
            c = c.upper()
            if c not in seen:
                seen.append(c)
    return seen


def level_of(rec: dict) -> str:
    if rec.get("kev"):
        return "kev"
    if any(m.get("type") == "exploit" for m in rec.get("msf") or []):
        return "weaponized"  # an auxiliary/scanner module alone is evidence of a PoC, not a weapon
    if rec.get("msf") or rec.get("edb") or (rec.get("circl") or {}).get("poc", 0) > 0 or (rec.get("circl") or {}).get("exploited", 0) > 0:
        return "poc"
    return "none"


def enrich(findings: list[Finding], db: IntelDB, circl: dict[str, dict] | None = None) -> dict:
    """Attach `extra["exploit"]` to every finding that references a CVE. Returns a summary for the bundle."""
    summary = {"feeds": db.loaded, "epss_date": db.epss_date, "circl": circl is not None,
               "cves": 0, "by_level": {lv: 0 for lv in LEVELS}}
    seen_cves: set[str] = set()
    for f in findings:
        cves = finding_cves(f)
        if not cves:
            continue
        seen_cves.update(cves)
        merged: dict = {"cves": cves}
        best_epss = None
        for cve in cves:
            rec = db.lookup(cve)
            if circl and cve in circl:
                rec["circl"] = circl[cve]
            for k in ("kev", "msf", "edb", "circl"):
                if k in rec and k not in merged:
                    merged[k] = rec[k] if k != "kev" else {**rec[k], "cve": cve}
            if "epss" in rec and (best_epss is None or rec["epss"]["score"] > best_epss["score"]):
                best_epss = {**rec["epss"], "cve": cve}
        if best_epss:
            merged["epss"] = best_epss
        merged["level"] = level_of(merged)
        f.extra["exploit"] = merged
        summary["by_level"][merged["level"]] += 1
    summary["cves"] = len(seen_cves)
    return summary


def exploit_rank(f_dict: dict) -> int:
    """0 = strongest evidence (kev) … 3 = none / not applicable. For sorting."""
    lv = ((f_dict.get("extra") or {}).get("exploit") or {}).get("level", "none")
    return LEVELS.index(lv) if lv in LEVELS else len(LEVELS)


def meets(f_dict: dict, threshold: str) -> bool:
    """Does a finding's exploit level reach `threshold` (kev | weaponized | poc)?"""
    if threshold not in LEVELS[:-1]:
        return False
    return exploit_rank(f_dict) <= LEVELS.index(threshold)
