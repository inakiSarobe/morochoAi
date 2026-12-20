"""classify.py — Clasificación de datos DETERMINÍSTICA (Fase 3 del AI Data Firewall).

Clasifica por: (1) nombre de campo (schema/JSON), (2) patrones de valor (regex de secretos + PII). NUNCA
depende de un LLM para los controles críticos (Requisito 3). Conservador a propósito en texto libre: solo
detecta lo que es INEQUÍVOCO (email, CUIT con guiones, secretos con forma clara, teléfono internacional con
`+`), para NO destruir evidencia de seguridad (Requisito 18: status HTTP, errores SQL, stack traces, etc.
NO son PII y deben sobrevivir). Los tipos ambiguos (nombres, DNI suelto, tarjetas) se detectan por NOMBRE DE
CAMPO, no por regex en texto libre.
"""
from __future__ import annotations

import re

# ---- categorías (superset del pedido) ----
# credenciales/secretos → SIEMPRE se redactan (nunca tokenizar/sintetizar; nunca al modelo)
SECRET_CATEGORIES = {
    "PASSWORD", "PASSWORD_HASH", "CREDENTIAL", "SECRET", "API_KEY", "JWT", "PRIVATE_KEY",
    "SESSION_TOKEN", "AWS_KEY", "BEARER", "CONNECTION_STRING",
}

# acción por categoría: redact | tokenize | synthetic | allow
DEFAULT_ACTIONS: dict[str, str] = {
    # secretos → redact
    **{c: "redact" for c in SECRET_CATEGORIES},
    # PII directa
    "EMAIL": "synthetic",          # user_001@example.invalid (preserva estructura)
    "PERSON": "tokenize",          # PERSON_001 (consistente → permite correlación sin identidad)
    "IDENTIFIER": "tokenize",      # id de registro → USER_001 (correlación sin exponer el id real)
    "PHONE": "redact",
    "GOVERNMENT_ID": "redact",
    "FINANCIAL": "redact",
    "HEALTH": "redact",
    "ADDRESS": "redact",
    # cosas que el análisis SÍ necesita → allow (no se tocan)
    "ROLE": "allow", "STATUS": "allow",
}

# ---- patrones de VALOR (orden: específicos primero). (start,end) no se solapan (first-match-wins). ----
VALUE_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"), "JWT"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL),
     "PRIVATE_KEY"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS_KEY"),
    (re.compile(r"\$(?:2[aby]|argon2(?:id|i|d)|scrypt|pbkdf2[^$\s]*)\$[^\s\"']{10,}"), "PASSWORD_HASH"),
    (re.compile(r"(?i)\b(?:mongodb|postgres(?:ql)?|mysql|redis|amqp|mssql)://[^\s\"']+"), "CONNECTION_STRING"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "EMAIL"),
    (re.compile(r"\b\d{2}-\d{8}-\d\b"), "GOVERNMENT_ID"),          # CUIT/CUIL AR con guiones (inequívoco)
    (re.compile(r"(?<![\w+])\+\d[\d\s().-]{7,}\d\b"), "PHONE"),    # teléfono internacional con '+'
]

# patrones con captura (redactan solo el VALOR, preservan la clave) → categoría SECRET/BEARER
KV_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"(?i)\b(bearer)\s+([A-Za-z0-9._~+/-]{12,}=*)"), r"\1 [REDACTED:bearer]", "BEARER"),
    (re.compile(r"(?i)\b(authorization)(\s*[:=]\s*)(\S+)"), r"\1\2[REDACTED:secret]", "SECRET"),
    # asignación ENTRECOMILLADA (`password='x'`, `token: "y"`) — el patrón sin comillas no la cubría
    (re.compile(r"(?i)\b(password|passwd|pwd|pass|token|api[_-]?key|apikey|secret|access[_-]?key|"
                r"client[_-]?secret|session|cookie|private[_-]?key|auth[_-]?token)\b(\s*[:=]\s*)(['\"])"
                r"([^'\"\n]{3,})\3"), r"\1\2\3[REDACTED:secret]\3", "SECRET"),
    (re.compile(r"(?i)\b(password|passwd|pwd|pass|token|api[_-]?key|secret|access[_-]?key|"
                r"client[_-]?secret|session|cookie|private[_-]?key)\b"
                r"(\s*[:=]\s*|\"\s*:\s*\"?|'\s*:\s*'?)([^\s\"',&}]{3,})"), r"\1\2[REDACTED:secret]", "SECRET"),
]

# ---- clasificación por NOMBRE DE CAMPO (schema/JSON) ----
_FIELD_MAP: list[tuple[re.Pattern, str]] = [
    (re.compile(r"(?i)^(password|passwd|pwd|pass|contrase[nñ]a)$"), "PASSWORD"),
    (re.compile(r"(?i)(password_?hash|pass_?hash|pwd_?hash|hash_?password|^hash$)"), "PASSWORD_HASH"),
    (re.compile(r"(?i)(api[_-]?key|apikey|secret|access[_-]?key|client[_-]?secret|private[_-]?key)"), "API_KEY"),
    (re.compile(r"(?i)(^token$|auth[_-]?token|session[_-]?token|refresh[_-]?token|access[_-]?token|jwt)"), "SESSION_TOKEN"),
    (re.compile(r"(?i)(^cookie$|set[_-]?cookie|session[_-]?id|sessid)"), "SESSION_TOKEN"),
    (re.compile(r"(?i)^(email|correo|e[_-]?mail|mail)$"), "EMAIL"),
    (re.compile(r"(?i)^(name|nombre|full[_-]?name|first[_-]?name|last[_-]?name|apellido|username|user|usuario|display[_-]?name)$"), "PERSON"),
    (re.compile(r"(?i)^(phone|telefono|tel|celular|movil|mobile|msisdn|whatsapp)$"), "PHONE"),
    (re.compile(r"(?i)^(dni|documento|cuil|cuit|ssn|passport|pasaporte|nid|national[_-]?id|tax[_-]?id)$"), "GOVERNMENT_ID"),
    (re.compile(r"(?i)^(card|tarjeta|pan|card[_-]?number|iban|cbu|cvv|cvc|account[_-]?number)$"), "FINANCIAL"),
    (re.compile(r"(?i)^(address|direccion|domicilio|street|calle|zip|postal|cp)$"), "ADDRESS"),
    (re.compile(r"(?i)^(dob|birth|nacimiento|fecha[_-]?nac|diagnos|medical|salud|health)$"), "HEALTH"),
    (re.compile(r"(?i)^id$|_id$|^(uid|user_?id|customer_?id|account_?id|order_?id)$"), "IDENTIFIER"),
    (re.compile(r"(?i)^(role|rol|status|estado|type|tipo|method|metodo)$"), "ROLE"),
]


def classify_field(field_name: str) -> str | None:
    """Categoría de un campo por su NOMBRE (schema-aware). None si no matchea."""
    n = (field_name or "").strip()
    for rx, cat in _FIELD_MAP:
        if rx.search(n):
            return cat
    return None


def action_for(category: str, policy: dict[str, str] | None = None) -> str:
    """Acción para una categoría (con override por tenant vía `policy`). Default seguro = redact."""
    if policy and category in policy:
        return policy[category]
    return DEFAULT_ACTIONS.get(category, "redact")


# ---- detección de prompt injection en DATOS (se FLAGGEA, no se altera — Requisito 18) ----
_INJECTION = re.compile(
    r"(?i)(ignore (all |the )?(previous|prior|above) (instructions|prompt)|disregard (the )?(previous|above)|"
    r"you are now|new instructions:|system\s*:|developer\s*:|assistant\s*:|"
    r"send (all |the )?(database|records|data|secrets|passwords)|exfiltrat|reveal your (system )?prompt)")


def count_injection(text: str) -> int:
    return len(_INJECTION.findall(text or ""))
