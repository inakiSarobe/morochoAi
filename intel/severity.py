"""severity.py — Clasificación OBJETIVA de severidad (NO la elige la IA).

La IA reporta los HECHOS (clase de vuln, CVE si la hay, pasos, evidencia). El NIVEL lo decide este
módulo con un criterio estándar y determinístico, en este orden de prioridad:

  1) CVE  → severidad por CVSS de NVD (bandas estándar CVSS v3.1), y CISA KEV / EPSS como refuerzo.
            Es "por CVE" tal como se pide: el número sale del estándar, no del criterio del modelo.
  2) Sin CVE → RÚBRICA determinística por CLASE de vulnerabilidad (baseline tipo CVSS/OWASP), capada
            por el IMPACTO DEMOSTRADO: una EXPOSICIÓN (servicio accesible / banner / falta de TLS) sin
            explotación NO es high/critical → es una recomendación/hardening (low/info).

Así dos hallazgos iguales dan la MISMA severidad siempre, sin depender del humor del modelo.
"""
from __future__ import annotations

from typing import Any, Optional

try:
    from intel import cve as _cve
except Exception:                       # import defensivo (best-effort / offline)
    _cve = None


# --- CVSS v3.1: bandas estándar -----------------------------------------------------------------
def cvss_band(score: Optional[float]) -> Optional[str]:
    """Nivel estándar CVSS v3.1 a partir del base score (None si no hay score)."""
    if score is None:
        return None
    s = float(score)
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s >= 0.1:
        return "low"
    return "info"


# --- rúbrica por clase (cuando NO hay CVE) ------------------------------------------------------
# (palabras clave que identifican la clase) -> severidad base SI hay explotación real.
# Orden: de más grave a menos (primera coincidencia gana).
_RUBRIC: list[tuple[tuple[str, ...], str]] = [
    (("rce", "remote code", "command inj", "os command", "comando remoto", "ejecucion remota",
      "deserial", "insecure deserial", "ssti", "template injection", "webshell", "arbitrary code",
      "code execution"), "critical"),
    (("sql inj", "sqli", "inyeccion sql", "nosql inj", "nosqli", "xxe", "xml external"), "high"),
    (("auth bypass", "authentication bypass", "bypass de auth", "broken authentication",
      "account takeover", "toma de cuenta", "privilege esc", "privilege escalation",
      "escalada de privil", "idor", "broken access", "bola", "bfla", "control de acceso",
      "mass assignment", "path traversal", "directory traversal", "lfi", "local file inclusion",
      "rfi", "arbitrary file", "lectura de archivo", "ssrf", "file upload", "carga de archivo",
      "stored xss", "persistent xss", "xss persistente", "xss almacenado"), "high"),
    (("reflected xss", "dom xss", "xss reflejado", "xss", "csrf", "open redirect",
      "redireccion abierta", "cors", "clickjack", "host header", "request smuggl", "smuggling",
      "cache poison", "envenenamiento de cache", "prototype pollution", "cleartext", "texto plano",
      "sensitive data exposure", "weak crypto", "criptografia debil", "session fixation",
      "insecure cookie", "cookie insegura"), "medium"),
    (("information disclosure", "divulgaci", "disclosure", "version disclosure", "verbose error",
      "error verboso", "directory listing", "listado de directorio", "missing security header",
      "header de seguridad", "rate limit", "sin rate", "banner", "fingerprint", "exposed service",
      "servicio expuesto", "exposicion", "expuest", "misconfig", "open port", "puerto abierto",
      "hardening", "eol", "outdated", "desactualiz", "self-signed", "autofirmado",
      "sin tls", "no tls", "sin https", "no https"), "low"),
]

# señales de EXPOSICIÓN pura (superficie/hardening) y de IMPACTO DEMOSTRADO (compromiso real).
_EXPOSURE_HINTS = (
    "misconfig", "exposure", "exposed", "expuest", "information disclosure", "divulgaci",
    "disclosure", "outdated", "desactualiz", "eol", "version", "banner", "fingerprint",
    "open port", "puerto abierto", "reachable", "accesible", "sin tls", "no tls", "sin https",
    "no https", "self-signed", "autofirmado", "hardening", "surface", "superficie",
    "directory listing", "listado de directorio", "missing security header",
)
_IMPACT_HINTS = (
    "bypass", "obtuv", "obten", "acces", "logue", "logged in", "ingres", "shell", "rce",
    "remote code", "ejecut", "execut", "arbitrary", "arbitrari", "dump", "exfil", "extra",
    "leak of", "escalad", "privileg", "hijack", "takeover", "took over", "crack", "cracked",
    "descifr", "unauth", "sin autenticaci", "read /etc", "/etc/passwd", "webshell", "pwned",
    "created admin", "admin creado", "cree un", "cree admin", "control del", "control total",
    "borr", "modif", "delete", "session token", "token de sesion", "leí", "lei ", "pude ver",
)


def _class_base(vuln_class: str, title: str) -> tuple[str, str]:
    """Severidad base por clase (cuando hay explotación) + la clave que casó."""
    text = f"{vuln_class} {title}".lower()
    for keys, sev in _RUBRIC:
        for k in keys:
            if k in text:
                return sev, k
    return "medium", "clase-desconocida"


def _demonstrated(title: str, reproduce: str, evidence: str) -> bool:
    body = f"{title} {reproduce} {evidence}".lower()
    return any(h in body for h in _IMPACT_HINTS)


def _is_exposure(vuln_class: str, title: str) -> bool:
    text = f"{vuln_class} {title}".lower()
    return any(h in text for h in _EXPOSURE_HINTS)


def classify(vuln_class: str, title: str, reproduce: str = "", evidence: str = "",
             cve: str = "", cvss: Optional[float] = None) -> dict[str, Any]:
    """Devuelve {severity, source, basis, cve?, cvss?, epss?, kev?}. severity ∈ info|low|medium|high|critical."""
    # ---- 1) camino CVE: severidad estándar por CVSS (+ KEV/EPSS) ----
    c = (cve or "").strip().upper()
    if c.startswith("CVE-"):
        info = {}
        if _cve is not None:
            try:
                info = _cve.lookup(c) or {}
            except Exception:
                info = {}
        score = cvss if cvss is not None else info.get("cvss")
        kev = bool(info.get("kev"))
        epss = info.get("epss")
        band = cvss_band(score)
        if band:
            sev = band
            if kev and sev in ("info", "low", "medium"):     # KEV = explotado activo en la realidad
                sev = "high"
            parts = [f"{c}", f"CVSS {score} → {band}"]
            if kev:
                parts.append("CISA KEV (explotado activamente)")
            if epss is not None:
                parts.append(f"EPSS {round(epss * 100)}%")
            return {"severity": sev, "source": "cve", "basis": " · ".join(parts),
                    "cve": c, "cvss": score, "kev": kev, "epss": epss}
        # CVE sin CVSS en NVD → usar el riesgo compuesto (EPSS/KEV)
        r = info.get("risk") or {}
        return {"severity": r.get("level", "medium"), "source": "cve",
                "basis": f"{c} · {r.get('why', 'sin CVSS en NVD')}", "cve": c,
                "cvss": None, "kev": kev, "epss": epss}

    # ---- 2) sin CVE: rúbrica por clase, capada por impacto demostrado ----
    base, key = _class_base(vuln_class, title)
    demonstrated = _demonstrated(title, reproduce, evidence)
    exposure = _is_exposure(vuln_class, title)
    if exposure and not demonstrated:
        return {"severity": "low", "source": "rubric",
                "basis": f"exposición/superficie ({key}) SIN explotación demostrada → "
                         f"recomendación de hardening (low)"}
    return {"severity": base, "source": "rubric",
            "basis": f"rúbrica de clase: {key}"
                     + (" (explotación demostrada)" if demonstrated else "") + f" → {base}"}
