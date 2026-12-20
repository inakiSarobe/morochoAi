"""util.py — helpers de tenant/conversación para el sistema de evaluación."""
from __future__ import annotations

import re

_SCOPED = re.compile(r"^u(\d+)-(.+)$")


def parse_scoped(engagement: str) -> tuple[int | None, str]:
    """Clave interna 'u{id}-{nombre}' → (tenant_id, nombre_visible). Si no matchea → (None, tal cual)."""
    m = _SCOPED.match(engagement or "")
    if m:
        return int(m.group(1)), m.group(2)
    return None, (engagement or "")


def tenant_prefix(tenant_id: int) -> str:
    return f"u{int(tenant_id)}-"
