"""dbaudit.py — Análisis de VULNERABILIDAD de datos en reposo (Fase 7, reenfocada).

Cuando la IA extrae datos del objetivo durante el pentest (dump por SQLi, un `.db` encontrado, una respuesta
de API, `sqlite3`/`psql` con credenciales halladas…), este módulo analiza esos datos y detecta debilidades:
  - PASSWORDS EN TEXTO PLANO (campo de password cuyo valor NO es un hash).
  - HASHING DÉBIL (MD5/SHA1/SHA-256 sin sal, md5crypt…).
  - PII / datos FINANCIEROS expuestos (emails/DNI/tarjetas/CBU devueltos sin cifrar).

Devuelve HALLAZGOS (severidad, clase, título, conteo, NOMBRES de campo) — **nunca valores crudos**. Corre
server-side dentro del firewall: ve los valores reales para juzgarlos, pero el modelo solo recibe el hallazgo
+ los datos ya sanitizados. Así la IA concluye "la tabla users guarda passwords en texto plano" sin ver una
sola contraseña real.
"""
from __future__ import annotations

import re
from typing import Any

from security import classify

_HEX = re.compile(r"^[a-fA-F0-9]+$")


def hash_kind(value: str) -> tuple[str, str] | None:
    """(algoritmo, fuerza 'strong'|'weak') si el valor parece un hash de password; None si NO es un hash."""
    if not isinstance(value, str):
        return None
    s = value.strip()
    if re.match(r"^\$2[aby]\$\d\d\$", s):
        return ("bcrypt", "strong")
    if s.startswith("$argon2"):
        return ("argon2", "strong")
    if s.startswith("$scrypt"):
        return ("scrypt", "strong")
    if s.startswith("$pbkdf2") or s.startswith("pbkdf2"):
        return ("pbkdf2", "strong")
    if s.startswith("$6$"):
        return ("sha512crypt", "strong")
    if s.startswith("$5$"):
        return ("sha256crypt", "strong")
    if s.startswith("$1$"):
        return ("md5crypt", "weak")
    if _HEX.match(s):
        n = len(s)
        if n == 32:
            return ("md5", "weak")
        if n == 40:
            return ("sha1", "weak")
        if n == 64:
            return ("sha256-unsalted", "weak")
        if n == 128:
            return ("sha512-unsalted", "weak")
    return None


def _looks_plaintext_password(value: str) -> bool:
    """Un valor de campo-password que NO es hash y parece una contraseña legible → texto plano."""
    if not isinstance(value, str):
        return False
    s = value.strip()
    if not s or len(s) > 128:
        return False
    return hash_kind(s) is None and not (_HEX.match(s) and len(s) >= 32)


def _acc_new() -> dict[str, Any]:
    return {"plaintext_pw": {}, "weak_hash": {}, "pii_fields": {}, "financial_fields": {}, "records": 0}


def _walk(obj: Any, acc: dict[str, Any]) -> None:
    if isinstance(obj, dict):
        acc["records"] += 1
        for k, v in obj.items():
            cat = classify.classify_field(str(k))
            fld = str(k)
            if cat in ("PASSWORD", "PASSWORD_HASH") and isinstance(v, (str, int)):
                sv = str(v)
                hk = hash_kind(sv)
                if hk is None:
                    if _looks_plaintext_password(sv):
                        acc["plaintext_pw"][fld] = acc["plaintext_pw"].get(fld, 0) + 1
                elif hk[1] == "weak":
                    acc["weak_hash"].setdefault(fld, {})
                    acc["weak_hash"][fld][hk[0]] = acc["weak_hash"][fld].get(hk[0], 0) + 1
            elif cat in ("EMAIL", "GOVERNMENT_ID", "PHONE", "HEALTH") and v not in (None, "", []):
                acc["pii_fields"][fld] = acc["pii_fields"].get(fld, 0) + 1
            elif cat == "FINANCIAL" and v not in (None, "", []):
                acc["financial_fields"][fld] = acc["financial_fields"].get(fld, 0) + 1
            elif isinstance(v, (dict, list)):
                _walk(v, acc)
    elif isinstance(obj, list):
        for x in obj:
            _walk(x, acc)


def _findings_from(acc: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for fld, n in acc["plaintext_pw"].items():
        out.append({"severity": "critical", "vuln_class": "cleartext-password-storage",
                    "title": f"Contraseñas en TEXTO PLANO en el campo '{fld}'",
                    "field": fld, "count": n,
                    "detail": "El campo de password contiene valores sin hashear (texto plano). "
                              "Remediación: hashear con bcrypt/argon2 + salt; nunca guardar en claro."})
    for fld, kinds in acc["weak_hash"].items():
        algos = ", ".join(sorted(kinds))
        n = sum(kinds.values())
        out.append({"severity": "high", "vuln_class": "weak-password-hash",
                    "title": f"Hashing DÉBIL de contraseñas en '{fld}' ({algos})",
                    "field": fld, "count": n, "algorithms": sorted(kinds),
                    "detail": "Hash rápido/sin sal (MD5/SHA1/SHA-256 crudo) → crackeable. "
                              "Remediación: migrar a bcrypt/argon2id con salt por registro."})
    if acc["financial_fields"]:
        flds = sorted(acc["financial_fields"])
        out.append({"severity": "critical", "vuln_class": "sensitive-financial-exposure",
                    "title": f"Datos financieros expuestos: {', '.join(flds)}",
                    "fields": flds, "count": sum(acc["financial_fields"].values()),
                    "detail": "Tarjetas/CBU/IBAN accesibles → riesgo PCI. Remediación: tokenizar/cifrar y "
                              "restringir el acceso."})
    if acc["pii_fields"]:
        flds = sorted(acc["pii_fields"])
        out.append({"severity": "medium", "vuln_class": "sensitive-data-exposure",
                    "title": f"PII accesible sin protección: {', '.join(flds)}",
                    "fields": flds, "count": sum(acc["pii_fields"].values()),
                    "detail": "Datos personales (email/DNI/teléfono/salud) obtenibles → exposición de datos. "
                              "Remediación: control de acceso, cifrado en reposo y minimización."})
    return out


def analyze(obj: Any, engagement: str = "") -> list[dict[str, Any]]:
    """Analiza una estructura de datos (dict/list ya parseada) y devuelve hallazgos sin valores crudos."""
    try:
        acc = _acc_new()
        _walk(obj, acc)
        return _findings_from(acc)
    except Exception:
        return []


# --- heurística para volcados en TEXTO (no-JSON): INSERT INTO / columnas password ---
_INSERT_PW = re.compile(r"(?i)\b(pass(word)?|passwd|pwd)\b\s*[:=]\s*['\"]?([^\s'\";,)]{3,})")


def analyze_text(text: str, engagement: str = "") -> list[dict[str, Any]]:
    """Pase liviano para volcados en texto (mysqldump/sqlite .dump/logs): detecta password=valor plano."""
    try:
        acc = _acc_new()
        for m in _INSERT_PW.finditer(text or ""):
            val = m.group(3)
            if hash_kind(val) is None and _looks_plaintext_password(val):
                acc["plaintext_pw"]["password"] = acc["plaintext_pw"].get("password", 0) + 1
            elif (hk := hash_kind(val)) and hk[1] == "weak":
                acc["weak_hash"].setdefault("password", {})
                acc["weak_hash"]["password"][hk[0]] = acc["weak_hash"]["password"].get(hk[0], 0) + 1
        return _findings_from(acc)
    except Exception:
        return []
