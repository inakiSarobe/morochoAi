"""cve.py — Inteligencia de CVE con fuentes gratuitas (OSV + EPSS + CISA KEV). Sin API key.

Diseño: TODO best-effort y con timeouts cortos. Cache en `data/intel_cache/`. Nunca lanza excepción hacia
el llamador (devuelve None / dict parcial). Pensado para correr detrás del firewall de morocho.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.request
import urllib.error
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[1]
CACHE_DIR = ROOT / "data" / "intel_cache"
UA = "morocho-intel/1.0 (authorized-pentest)"

_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_EPSS_URL = "https://api.first.org/data/v1/epss?cve="
_OSV_VULN = "https://api.osv.dev/v1/vulns/"
_OSV_BATCH = "https://api.osv.dev/v1/querybatch"
_NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="

_TTL_EPSS = 12 * 3600
_TTL_KEV = 24 * 3600
_TTL_OSV = 24 * 3600
_TTL_NVD = 7 * 24 * 3600

_kev_mem: dict[str, Any] = {"ts": 0, "set": None}


# ------------------------------------------------------------------ HTTP + cache (nunca lanza)
def _http(url: str, *, data: bytes | None = None, timeout: float = 12.0) -> Optional[bytes]:
    try:
        headers = {"User-Agent": UA, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()
    except Exception:
        return None


def _get_json(url: str, *, timeout: float = 12.0) -> Optional[dict]:
    b = _http(url, timeout=timeout)
    if not b:
        return None
    try:
        return json.loads(b.decode("utf-8", "replace"))
    except Exception:
        return None


def _cache_read(key: str, ttl: int) -> Optional[Any]:
    try:
        f = CACHE_DIR / (key + ".json")
        if not f.exists():
            return None
        d = json.loads(f.read_text(encoding="utf-8"))
        if time.time() - d.get("ts", 0) > ttl:
            return None
        return d.get("v")
    except Exception:
        return None


def _cache_write(key: str, value: Any) -> None:
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        (CACHE_DIR / (key + ".json")).write_text(
            json.dumps({"ts": time.time(), "v": value}), encoding="utf-8")
    except Exception:
        pass


def _safe_cve(cve: str) -> str:
    c = (cve or "").strip().upper()
    return c if c.startswith("CVE-") and all(ch.isalnum() or ch == "-" for ch in c) else ""


# ------------------------------------------------------------------ EPSS (prob. de explotación 0-1)
def epss(cve: str) -> Optional[float]:
    c = _safe_cve(cve)
    if not c:
        return None
    ck = "epss_" + c
    hit = _cache_read(ck, _TTL_EPSS)
    if hit is not None:
        return hit if hit >= 0 else None
    d = _get_json(_EPSS_URL + c, timeout=10)
    val = None
    try:
        rows = (d or {}).get("data") or []
        if rows:
            val = float(rows[0].get("epss"))
    except Exception:
        val = None
    _cache_write(ck, val if val is not None else -1)
    return val


# ------------------------------------------------------------------ CISA KEV (explotado activo)
def _kev_set() -> set[str]:
    if _kev_mem["set"] is not None and time.time() - _kev_mem["ts"] < _TTL_KEV:
        return _kev_mem["set"]
    cached = _cache_read("kev_set", _TTL_KEV)
    if cached is not None:
        s = set(cached)
        _kev_mem.update(ts=time.time(), set=s)
        return s
    d = _get_json(_KEV_URL, timeout=25)
    s: set[str] = set()
    try:
        for v in (d or {}).get("vulnerabilities", []):
            cid = (v.get("cveID") or "").upper()
            if cid:
                s.add(cid)
    except Exception:
        pass
    if s:
        _cache_write("kev_set", sorted(s))
        _kev_mem.update(ts=time.time(), set=s)
    return s


def in_kev(cve: str) -> bool:
    c = _safe_cve(cve)
    return bool(c) and c in _kev_set()


# ------------------------------------------------------------------ OSV (vulns por CVE / por paquete)
def _cvss_from_nvd(cve: str) -> Optional[float]:
    ck = "nvd_" + cve
    hit = _cache_read(ck, _TTL_NVD)
    if hit is not None:
        return hit if hit >= 0 else None
    d = _get_json(_NVD + cve, timeout=12)
    score = None
    try:
        vulns = (d or {}).get("vulnerabilities") or []
        metrics = vulns[0]["cve"]["metrics"] if vulns else {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                score = float(metrics[key][0]["cvssData"]["baseScore"])
                break
    except Exception:
        score = None
    _cache_write(ck, score if score is not None else -1)
    return score


def _osv_fetch(vid: str) -> Optional[dict]:
    """Trae CUALQUIER vuln de OSV por su id (CVE, GHSA, PYSEC, …) → {id, summary, aliases, refs}.
    Los aliases suelen traer la CVE cuando el id es GHSA/PYSEC. Cacheado; nunca lanza."""
    vid = (vid or "").strip()
    if not vid or not re.match(r"^[A-Za-z0-9._-]{4,64}$", vid):
        return None
    ck = "osvraw_" + re.sub(r"[^A-Za-z0-9_-]", "_", vid)
    hit = _cache_read(ck, _TTL_OSV)
    if hit is not None:
        return hit or None
    d = _get_json(_OSV_VULN + vid, timeout=12)
    out = None
    if d:
        out = {
            "id": d.get("id"),
            "summary": (d.get("summary") or (d.get("details") or "")[:240]).strip(),
            "aliases": d.get("aliases") or [],
            "refs": [r.get("url") for r in (d.get("references") or []) if r.get("url")][:5],
        }
    _cache_write(ck, out or {})
    return out


def osv_by_cve(cve: str) -> Optional[dict]:
    """Resumen de una CVE por OSV: {summary, aliases, refs}. None si no está."""
    c = _safe_cve(cve)
    return _osv_fetch(c) if c else None


def _cves_of(osv_ids: list[str], budget: list[int]) -> list[str]:
    """Resuelve una lista de ids de OSV a las CVEs que representan (via aliases si son GHSA/PYSEC)."""
    cves: set[str] = set()
    for vid in osv_ids:
        if _safe_cve(vid):
            cves.add(vid.upper())
        elif budget[0] > 0:
            budget[0] -= 1
            ov = _osv_fetch(vid) or {}
            for a in ov.get("aliases", []):
                if _safe_cve(a):
                    cves.add(a.upper())
    return sorted(cves)


def osv_batch(deps: list[dict]) -> dict[str, list[str]]:
    """Consulta MUCHOS paquetes de una (querybatch). `deps`: [{name, ecosystem, version}].
    Devuelve {'<name>@<version>': [ids de vuln, incl CVEs]}."""
    if not deps:
        return {}
    queries = []
    keys = []
    for d in deps:
        name = (d.get("name") or "").strip()
        eco = _osv_ecosystem(d.get("ecosystem") or "")
        if not name or not eco:
            keys.append(None)
            continue
        q: dict = {"package": {"name": name, "ecosystem": eco}}
        if d.get("version"):
            q["version"] = str(d["version"]).lstrip("^~=>< ").strip()
        queries.append(q)
        keys.append(f"{name}@{d.get('version') or '*'}")
    if not queries:
        return {}
    body = json.dumps({"queries": queries}).encode("utf-8")
    d = None
    b = _http(_OSV_BATCH, data=body, timeout=20)
    if b:
        try:
            d = json.loads(b.decode("utf-8", "replace"))
        except Exception:
            d = None
    out: dict[str, list[str]] = {}
    results = (d or {}).get("results") or []
    qi = 0
    for k in keys:
        if k is None:
            continue
        res = results[qi] if qi < len(results) else {}
        qi += 1
        ids = [v.get("id") for v in (res.get("vulns") or []) if v.get("id")]
        if ids:
            out[k] = ids
    return out


_OSV_ECO = {
    "pypi": "PyPI", "pip": "PyPI", "python": "PyPI",
    "npm": "npm", "node": "npm", "javascript": "npm",
    "go": "Go", "golang": "Go",
    "maven": "Maven", "java": "Maven",
    "rubygems": "RubyGems", "ruby": "RubyGems", "gem": "RubyGems",
    "composer": "Packagist", "packagist": "Packagist", "php": "Packagist",
    "cargo": "crates.io", "rust": "crates.io", "crates.io": "crates.io",
    "nuget": "NuGet",
}


def _osv_ecosystem(eco: str) -> str:
    return _OSV_ECO.get((eco or "").strip().lower(), "")


# ------------------------------------------------------------------ score compuesto + triage
def risk(cvss: Optional[float], epss_v: Optional[float], kev: bool) -> dict:
    """Score 0-100 combinando CVSS + EPSS + KEV. KEV (explotado activo) fuerza riesgo alto.
    Sin CVSS (caso común del enriquecimiento masivo), un CVE conocido ya es al menos MEDIO y el EPSS
    (probabilidad de explotación) lo empuja: 87% EPSS → alto, aunque no tengamos el CVSS numérico."""
    if cvss is not None:
        base = (cvss / 10.0) * 55.0 + (epss_v or 0.0) * 35.0
    elif epss_v is not None:
        base = 45.0 + epss_v * 45.0
    else:
        base = 40.0
    score = base
    why = []
    if cvss is not None:
        why.append(f"CVSS {cvss}")
    if epss_v is not None:
        why.append(f"EPSS {round(epss_v*100)}%")
    if kev:
        score = max(score, 90.0)
        why.append("CISA KEV (explotado activo)")
    score = int(round(min(100.0, score)))
    level = ("critical" if score >= 85 else "high" if score >= 65
             else "medium" if score >= 40 else "low")
    return {"score": score, "level": level, "why": " · ".join(why) or "sin datos"}


def lookup(cve: str, *, with_cvss: bool = True) -> Optional[dict]:
    """Triage de UNA CVE en una sola llamada (como triage_cve): junta EPSS + KEV + OSV (+ CVSS NVD)
    y calcula el riesgo compuesto. Devuelve None si la CVE es inválida."""
    c = _safe_cve(cve)
    if not c:
        return None
    ev = epss(c)
    kv = in_kev(c)
    osv = osv_by_cve(c) or {}
    cvss = _cvss_from_nvd(c) if with_cvss else None
    return {
        "cve": c,
        "epss": ev, "epss_pct": (round(ev * 100, 2) if ev is not None else None),
        "kev": kv,
        "cvss": cvss,
        "summary": osv.get("summary", ""),
        "refs": osv.get("refs", []),
        "risk": risk(cvss, ev, kv),
    }


def enrich_sbom(deps: list[dict], *, max_details: int = 60) -> list[dict]:
    """Dado el SBOM (lista de {name, version, ecosystem}), devuelve findings de dependencias con vulns
    REALES de OSV enriquecidas con EPSS/KEV/riesgo. Una llamada batch + resolución de aliases (GHSA/PYSEC
    → CVE) + EPSS/KEV solo de las vulnerables. `max_details` acota las llamadas de detalle (presupuesto)."""
    batch = osv_batch(deps)
    findings: list[dict] = []
    budget = [max_details]                                  # presupuesto mutable de llamadas de detalle
    for dep in deps:
        key = f"{dep.get('name')}@{dep.get('version') or '*'}"
        ids = batch.get(key)
        if not ids:
            continue
        cves = _cves_of(ids, budget)                        # resuelve GHSA/PYSEC → CVE
        top = None
        for cid in cves[:5]:
            ev = epss(cid)
            kv = in_kev(cid)
            r = risk(None, ev, kv)
            cand = {"cve": cid, "epss": ev, "kev": kv, "risk": r}
            if top is None or r["score"] > top["risk"]["score"]:
                top = cand
        sev = (top or {}).get("risk", {}).get("level", "medium") if top else "medium"
        findings.append({
            "kind": "dependency", "name": dep.get("name"), "version": dep.get("version"),
            "ecosystem": dep.get("ecosystem"), "issue": "known-vulnerability (OSV)",
            "severity": sev,
            "cves": cves[:8],
            "osv_ids": ids[:8],
            "top": top,
        })
    return findings
