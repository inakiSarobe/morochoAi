"""compliance.py — Mapeo de hallazgos a marcos de cumplimiento (determinístico, no lo decide la IA).

Cada hallazgo, según su CLASE de vulnerabilidad, se mapea a:
  - OWASP Top 10 (2021)      — categoría
  - CWE                      — id(s) de debilidad
  - PCI-DSS v4               — requisito (a nivel familia, honesto)
  - ISO/IEC 27001:2022       — control de Anexo A
  - Ley 25.326 (Argentina)   — relevante a "Art. 9 — Seguridad de los datos" si toca datos personales

Con esto el reporte le dice al cliente QUÉ norma incumple cada hallazgo (lo que dispara la compra en
pymes con auditoría), y se genera un ATTESTATION resumido — SIEMPRE marcado como testing AUTOMATIZADO,
que NO reemplaza un pentest certificado.
"""
from __future__ import annotations

import datetime
from typing import Any

# (keywords de la clase) -> referencias. Orden: de más específico a más genérico (primera coincidencia).
_MAP: list[tuple[tuple[str, ...], dict[str, Any]]] = [
    (("rce", "remote code", "command inj", "os command", "comando remoto", "ejecucion remota",
      "code injection", "webshell", "arbitrary code"),
     {"owasp": "A03:2021 Injection", "cwe": ["CWE-78", "CWE-94"], "pci": "Req 6.2.4",
      "iso": "A.8.28 Codificación segura", "ley": True}),
    (("deserial", "ssti", "template injection"),
     {"owasp": "A08:2021 Software & Data Integrity Failures", "cwe": ["CWE-502"], "pci": "Req 6.2.4",
      "iso": "A.8.28 Codificación segura", "ley": True}),
    (("sql inj", "sqli", "inyeccion sql", "nosql"),
     {"owasp": "A03:2021 Injection", "cwe": ["CWE-89"], "pci": "Req 6.2.4",
      "iso": "A.8.28 Codificación segura", "ley": True}),
    (("xxe", "xml external"),
     {"owasp": "A05:2021 Security Misconfiguration", "cwe": ["CWE-611"], "pci": "Req 6.2.4",
      "iso": "A.8.28 Codificación segura", "ley": True}),
    (("stored xss", "persistent xss", "xss almacenado", "reflected xss", "dom xss", "xss"),
     {"owasp": "A03:2021 Injection", "cwe": ["CWE-79"], "pci": "Req 6.2.4",
      "iso": "A.8.28 Codificación segura", "ley": True}),
    (("idor", "broken access", "bola", "bfla", "control de acceso", "mass assignment",
      "privilege esc", "escalada de privil", "forced browsing"),
     {"owasp": "A01:2021 Broken Access Control", "cwe": ["CWE-639", "CWE-284"], "pci": "Req 7",
      "iso": "A.5.15 Control de acceso", "ley": True}),
    (("path traversal", "directory traversal", "lfi", "local file inclusion", "rfi",
      "arbitrary file", "lectura de archivo"),
     {"owasp": "A01:2021 Broken Access Control", "cwe": ["CWE-22"], "pci": "Req 6.2.4",
      "iso": "A.8.28 Codificación segura", "ley": True}),
    (("auth bypass", "authentication bypass", "bypass de auth", "broken authentication",
      "account takeover", "toma de cuenta", "session fixation", "weak password", "brute force",
      "fuerza bruta", "sin rate", "credential stuffing"),
     {"owasp": "A07:2021 Identification & Authentication Failures", "cwe": ["CWE-287", "CWE-307"],
      "pci": "Req 8", "iso": "A.5.17 Información de autenticación", "ley": True}),
    (("ssrf", "server-side request forgery"),
     {"owasp": "A10:2021 Server-Side Request Forgery", "cwe": ["CWE-918"], "pci": "Req 6.2.4",
      "iso": "A.8.28 Codificación segura", "ley": False}),
    (("csrf", "cross-site request forgery"),
     {"owasp": "A01:2021 Broken Access Control", "cwe": ["CWE-352"], "pci": "Req 6.2.4",
      "iso": "A.8.28 Codificación segura", "ley": False}),
    (("cleartext", "texto plano", "sin tls", "no tls", "sin https", "no https", "cleartext transmission",
      "weak crypto", "criptografia debil", "weak cipher", "cifrado debil", "insecure cookie",
      "cookie insegura"),
     {"owasp": "A02:2021 Cryptographic Failures", "cwe": ["CWE-319", "CWE-327"], "pci": "Req 4",
      "iso": "A.8.24 Uso de criptografía", "ley": True}),
    (("hardcoded", "hardcode", "secret expos", "api key expos", "clave hardcode", "credencial hardcode"),
     {"owasp": "A05:2021 Security Misconfiguration", "cwe": ["CWE-798"], "pci": "Req 6.2.4",
      "iso": "A.8.24 Uso de criptografía", "ley": True}),
    (("information disclosure", "divulgaci", "disclosure", "sensitive data", "data exposure",
      "exposicion de datos", "pii", "datos personales", "datos internos"),
     {"owasp": "A01:2021 Broken Access Control", "cwe": ["CWE-200"], "pci": "Req 3",
      "iso": "A.8.12 Prevención de fuga de datos", "ley": True}),
    (("outdated", "desactualiz", "vulnerable component", "componente vulnerable", "known cve",
      "cve-", "eol", "end of life"),
     {"owasp": "A06:2021 Vulnerable & Outdated Components", "cwe": ["CWE-1104"], "pci": "Req 6.3.3",
      "iso": "A.8.8 Gestión de vulnerabilidades técnicas", "ley": False}),
    (("missing security header", "header de seguridad", "clickjack", "x-frame", "csp", "hsts"),
     {"owasp": "A05:2021 Security Misconfiguration", "cwe": ["CWE-693"], "pci": "Req 6.2.4",
      "iso": "A.8.9 Gestión de configuración", "ley": False}),
    (("open redirect", "redireccion abierta"),
     {"owasp": "A01:2021 Broken Access Control", "cwe": ["CWE-601"], "pci": "Req 6.2.4",
      "iso": "A.8.28 Codificación segura", "ley": False}),
    (("request smuggl", "smuggling"),
     {"owasp": "A05:2021 Security Misconfiguration", "cwe": ["CWE-444"], "pci": "Req 6.2.4",
      "iso": "A.8.28 Codificación segura", "ley": False}),
    (("prototype pollution",),
     {"owasp": "A03:2021 Injection", "cwe": ["CWE-1321"], "pci": "Req 6.2.4",
      "iso": "A.8.28 Codificación segura", "ley": False}),
    (("cache poison", "envenenamiento de cache"),
     {"owasp": "A05:2021 Security Misconfiguration", "cwe": ["CWE-525"], "pci": "Req 6.2.4",
      "iso": "A.8.9 Gestión de configuración", "ley": False}),
    (("logging", "monitoring", "monitoreo", "sin registro", "sin logs"),
     {"owasp": "A09:2021 Security Logging & Monitoring Failures", "cwe": ["CWE-778"], "pci": "Req 10",
      "iso": "A.8.15 Registro de eventos", "ley": False}),
    (("misconfig", "exposed", "expuest", "open port", "puerto abierto", "default cred",
      "verbose error", "directory listing", "listado de directorio", "banner", "fingerprint",
      "version disclosure", "self-signed", "autofirmado", "hardening"),
     {"owasp": "A05:2021 Security Misconfiguration", "cwe": ["CWE-16"], "pci": "Req 2",
      "iso": "A.8.9 Gestión de configuración", "ley": False}),
]

_DEFAULT = {"owasp": "A04:2021 Insecure Design", "cwe": ["CWE-710"], "pci": "Req 6.2.4",
            "iso": "A.8.28 Codificación segura", "ley": False}

# señales de que el hallazgo toca DATOS PERSONALES (fuerza relevancia Ley 25.326 Art. 9)
_PII_HINTS = ("dato personal", "datos personales", "pii", "email", "correo", "dni", "cuit", "cuil",
              "telefono", "teléfono", "tarjeta", "password", "contrase", "usuario", "cliente",
              "nombre y apellido", "domicilio", "historia clinica", "salud")

_LEY_NOTE = "Ley 25.326 Art. 9 — Seguridad de los datos"


def map_finding(vuln_class: str, title: str = "", reproduce: str = "", evidence: str = "") -> dict[str, Any]:
    """Mapea UN hallazgo a los marcos. `ley` se marca True si la clase lo implica o si el texto toca PII."""
    label = f"{vuln_class or ''} {title or ''}".lower()
    refs = _DEFAULT
    for keys, r in _MAP:
        if any(k in label for k in keys):
            refs = r
            break
    body = f"{label} {reproduce or ''} {evidence or ''}".lower()
    ley = bool(refs.get("ley")) or any(h in body for h in _PII_HINTS)
    return {"owasp": refs["owasp"], "cwe": list(refs["cwe"]), "pci": refs["pci"],
            "iso": refs["iso"], "ley": ley, "ley_note": _LEY_NOTE if ley else ""}


def summarize(findings: list[dict[str, Any]], level: str = "full") -> dict[str, Any]:
    """Mapea todos los hallazgos y agrega por marco. `level`='owasp' (Dev: solo OWASP/CWE) o 'full'."""
    from collections import Counter
    rows: list[dict[str, Any]] = []
    owasp_c: Counter = Counter()
    pci_c: Counter = Counter()
    iso_c: Counter = Counter()
    ley_n = 0
    for f in findings or []:
        m = map_finding(f.get("vuln_class", ""), f.get("title", ""),
                        f.get("reproduce", ""), f.get("evidence", ""))
        row = {"id": f.get("id"), "title": f.get("title"), "severity": f.get("severity"),
               "owasp": m["owasp"], "cwe": m["cwe"]}
        owasp_c[m["owasp"]] += 1
        if level == "full":
            row.update({"pci": m["pci"], "iso": m["iso"], "ley": m["ley"], "ley_note": m["ley_note"]})
            pci_c[m["pci"]] += 1
            iso_c[m["iso"]] += 1
            if m["ley"]:
                ley_n += 1
        rows.append(row)
    out = {"level": level, "total": len(rows), "mappings": rows,
           "by_owasp": dict(owasp_c.most_common())}
    if level == "full":
        out.update({"by_pci": dict(pci_c.most_common()), "by_iso": dict(iso_c.most_common()),
                    "ley_25326_findings": ley_n})
    return out


def attestation(engagement: str, findings: list[dict[str, Any]], level: str = "full") -> dict[str, Any]:
    """Resumen tipo 'attestation' para mostrar a un auditor/cliente. SIEMPRE marcado AUTOMATIZADO."""
    from collections import Counter
    sev = Counter((f.get("severity") or "info").lower() for f in (findings or []))
    s = summarize(findings, level)
    frameworks = ["OWASP Top 10 2021", "CWE"]
    if level == "full":
        frameworks += ["PCI-DSS v4", "ISO/IEC 27001:2022"]
        if s.get("ley_25326_findings"):
            frameworks.append("Ley 25.326 (Argentina)")
    return {
        "title": "Constancia de testing de seguridad automatizado",
        "engagement": engagement,
        "date": datetime.datetime.now().strftime("%Y-%m-%d"),
        "methodology": "Testing de seguridad AUTOMATIZADO (morocho) — análisis dinámico y/o estático.",
        "findings_total": len(findings or []),
        "by_severity": dict(sev),
        "frameworks": frameworks,
        "summary": s,
        "disclaimer": ("Este documento acredita que se ejecutó testing de seguridad AUTOMATIZADO sobre "
                       "el alcance indicado en la fecha señalada. NO constituye ni reemplaza un pentest "
                       "manual certificado (p. ej. CREST/OSCP) ni una auditoría formal de cumplimiento."),
    }
