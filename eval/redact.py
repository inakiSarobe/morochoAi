"""redact.py — Redacción de secretos/PII antes de guardar/evaluar eventos.

Redacta: credenciales de la RoE (valores exactos del cliente), JWTs, Bearer/tokens, API keys (AWS y
genéricas), passwords/tokens en URLs o params, claves privadas. Preserva la estructura para que la
evaluación siga teniendo sentido (#25). Idempotente y sin dependencias externas.
"""
from __future__ import annotations

import re
from functools import lru_cache

# patrones de secretos (orden importa: los más específicos primero)
_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"), "[REDACTED:jwt]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
     "[REDACTED:private_key]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED:aws_key]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/-]{12,}=*"), r"\1 [REDACTED:token]"),
    (re.compile(r"(?i)\b(authorization)\s*[:=]\s*\S+"), r"\1: [REDACTED]"),
    # password= / token= / api_key= / secret= / pwd= ... en URLs, JSON o params
    (re.compile(r"(?i)\b(password|passwd|pwd|token|api[_-]?key|secret|access[_-]?key|client[_-]?secret)"
                r"\b(\s*[:=]\s*|\"\s*:\s*\"?|'\s*:\s*'?)([^\s\"',&}]{3,})"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)(-p|--password)\s+\S+"), r"\1 [REDACTED]"),   # curl -u user:pass / -p pass
]


@lru_cache(maxsize=256)
def _roe_secrets(engagement: str) -> tuple[str, ...]:
    """Valores literales a redactar tomados de la RoE del engagement (passwords de credenciales)."""
    try:
        import sys
        from pathlib import Path
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from roe import store as roe_store
        roe = roe_store.get_or_default(engagement)
        vals = set()
        for c in getattr(roe, "credentials", []) or []:
            for v in (getattr(c, "password", None),):
                if v and len(str(v)) >= 3:
                    vals.add(str(v))
        return tuple(sorted(vals, key=len, reverse=True))
    except Exception:
        return tuple()


def redact(text: str, engagement: str | None = None) -> str:
    """Devuelve el texto con secretos redactados. Si se pasa engagement, redacta también sus credenciales."""
    if not text:
        return text or ""
    out = text
    if engagement:
        for secret in _roe_secrets(engagement):
            if secret in out:
                out = out.replace(secret, "[REDACTED:roe_cred]")
    for rx, repl in _PATTERNS:
        out = rx.sub(repl, out)
    return out
