"""depscan.py — Análisis de vulnerabilidad de DEPENDENCIAS a partir del SBOM (determinístico, sin ejecutar).

Detecta:
  - vulnerabilidades conocidas: DB propia (memory.store.find_vuln) + **feed OSV real** (api.osv.dev) enriquecido
    con **EPSS** (prob. de explotación) y **CISA KEV** (explotado activo) vía el paquete `intel/`.
  - typosquatting: nombre a distancia de edición 1 de un paquete popular (pero != a él).
  - supply-chain risk: version specifiers peligrosos (`*`, `latest`, `http://…tarball`, `git+…`, `file:`).
El enriquecimiento OSV/EPSS/KEV es **best-effort**: si no hay red falla en silencio (no rompe el pipeline) y
queda el análisis local. Apagable con env `RTAI_INTEL_OFFLINE=1`. Devuelve findings SIN valores sensibles.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# top paquetes (para typosquatting). Ampliable; no exhaustivo.
_POPULAR = {
    "pypi": {"requests", "flask", "django", "numpy", "pandas", "urllib3", "boto3", "pytest", "pyyaml",
             "cryptography", "sqlalchemy", "jinja2", "click", "setuptools", "pillow", "scipy", "aiohttp",
             "certifi", "werkzeug", "fastapi", "pydantic", "redis", "celery", "gunicorn", "lxml"},
    "npm": {"react", "lodash", "express", "axios", "chalk", "commander", "moment", "webpack", "vue",
            "typescript", "jest", "eslint", "next", "dotenv", "uuid", "debug", "async", "request",
            "bcrypt", "jsonwebtoken", "mongoose", "socket.io", "cors", "body-parser"},
}
_SUSPICIOUS_VER = ("*", "latest", "x", "")
_SUSPICIOUS_PREFIX = ("http://", "https://", "git+", "git://", "file:", "link:", "github:")


def _edit_distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (OSA): cuenta la TRANSPOSICIÓN de dos caracteres como distancia 1 (el typosquat
    clásico, ej: 'reqeusts' vs 'requests')."""
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return 3
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def _typosquat(ecosystem: str, name: str) -> str | None:
    pop = _POPULAR.get(ecosystem)
    if not pop or not name or len(name) < 4 or name.lower() in pop:
        return None
    nl = name.lower()
    for p in pop:
        if _edit_distance(nl, p) == 1:
            return p
    return None


def _known_vuln(name: str, version: str) -> list[dict]:
    try:
        from memory import store as mem_store
        rows = mem_store.find_vuln(name, version) or []
        return [{"title": r.get("title", ""), "cve": r.get("cve", ""), "ref": r.get("ref", "")} for r in rows]
    except Exception:
        return []


def _osv_detail(f: dict) -> str:
    top = f.get("top") or {}
    parts = [f"vulnerabilidad conocida (OSV): {top.get('cve') or (f.get('cves') or ['?'])[0]}"]
    ev = top.get("epss")
    if ev is not None:
        parts.append(f"EPSS {round(ev*100)}% (prob. de explotación)")
    if top.get("kev"):
        parts.append("CISA KEV: EXPLOTADO ACTIVAMENTE — parchá ya")
    n = len(f.get("cves") or [])
    if n > 1:
        parts.append(f"{n} CVE(s)")
    return " · ".join(parts) + ". Actualizá a una versión sin la vuln."


def scan(sbom: list[dict], max_findings: int = 2000, online: bool | None = None) -> list[dict]:
    """Findings de dependencias: {ecosystem, name, version, issue, severity, detail, ref, [cve, epss, kev]}."""
    out: list[dict] = []
    for d in sbom or []:
        eco = (d.get("ecosystem") or "").lower()
        name = d.get("name") or ""
        ver = str(d.get("version") or "").strip()
        # supply-chain: specifier peligroso
        if ver.lower() in _SUSPICIOUS_VER or ver.lower().startswith(_SUSPICIOUS_PREFIX):
            out.append({"ecosystem": eco, "name": name, "version": ver, "issue": "unpinned-or-remote-dependency",
                        "severity": "medium", "ref": d.get("file", ""),
                        "detail": "versión sin fijar o fuente remota (riesgo supply-chain). Fijá una versión exacta."})
        # typosquatting
        sq = _typosquat(eco, name)
        if sq:
            out.append({"ecosystem": eco, "name": name, "version": ver, "issue": "possible-typosquatting",
                        "severity": "high", "ref": d.get("file", ""),
                        "detail": f"nombre muy parecido a '{sq}' (posible typosquatting). Verificá el paquete."})
        # vuln conocida (DB propia)
        for v in _known_vuln(name, ver):
            out.append({"ecosystem": eco, "name": name, "version": ver, "issue": "known-vulnerability",
                        "severity": "high", "cve": v.get("cve", ""), "ref": v.get("ref", ""),
                        "detail": v.get("title", "vulnerabilidad conocida")})
        if len(out) >= max_findings:
            break

    # --- enriquecimiento con feed CVE REAL (OSV + EPSS + KEV) — best-effort, no rompe si no hay red ---
    if online is None:
        online = os.environ.get("RTAI_INTEL_OFFLINE") != "1"
    if online and len(out) < max_findings:
        try:
            from intel import cve as _intel
            for f in _intel.enrich_sbom(sbom or []):
                top = f.get("top") or {}
                out.append({
                    "ecosystem": f.get("ecosystem"), "name": f.get("name"), "version": f.get("version"),
                    "issue": "known-vulnerability (OSV)", "severity": f.get("severity", "high"),
                    "cve": top.get("cve") or (f.get("cves") or [""])[0],
                    "cves": f.get("cves", []), "epss": top.get("epss"), "kev": bool(top.get("kev")),
                    "risk_score": (top.get("risk") or {}).get("score"),
                    "ref": "OSV", "detail": _osv_detail(f),
                })
                if len(out) >= max_findings:
                    break
            # enriquecer los findings con CVE (p.ej. de la DB local) con EPSS/KEV
            for it in out:
                c = it.get("cve")
                if c and it.get("epss") is None:
                    it["epss"] = _intel.epss(c)
                    it["kev"] = _intel.in_kev(c)
        except Exception:
            pass
    return out[:max_findings]
