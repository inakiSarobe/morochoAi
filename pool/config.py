"""config.py — Configuración CENTRALIZADA del Worker Pool (thresholds, límites, política).

Se lee del bloque `pool` de config.json (con defaults). Un solo lugar, no repartido por el código.

Los `*_threshold` de uso se usan SOLO para etiquetar el estado observado de una cuenta
(NORMAL/NEAR_LIMIT/…) cuando hay una fuente REAL de uso. No disparan handoff por sí mismos.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

_DEFAULTS: dict[str, Any] = {
    # integración con el motor de ataques
    "enabled": True,
    "require_account_for_attack": True,
    # etiquetado de estado (solo si hay fuente real de uso; si no, UNKNOWN)
    "usage_warning_threshold": 0.80,
    "usage_handoff_threshold": 0.90,
    "usage_critical_threshold": 0.95,
    # concurrencia / selección
    "max_concurrent_sessions_per_account": 1,
    "session_reservation_ttl_s": 900,
    "selector_avoid_recent": True,          # anti-loop: evitar cuentas ya usadas en la cadena si hay otras
    # handoff / resiliencia (disparado por FALLA/TIMEOUT/REINICIO, NO por límite de uso)
    "handoff_retry_limit": 3,
    "handoff_timeout_s": 120,
    "max_handoffs_per_task": 8,             # tope de la cadena → evita handoffs infinitos
    # snapshots
    "snapshot_max_summary_chars": 4000,
    # triggers de handoff PERMITIDOS (reliability). 'usage_limit' NO está y no se acepta.
    "allowed_handoff_reasons": ["SESSION_FAILED", "TIMEOUT", "RESTART", "MANUAL", "ACCOUNT_ERROR"],
}


def load() -> dict[str, Any]:
    cfg = dict(_DEFAULTS)
    try:
        raw = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
        cfg.update({k: v for k, v in (raw.get("pool") or {}).items() if not k.startswith("_")})
    except Exception:
        pass
    return cfg


def get(key: str, default: Any = None) -> Any:
    return load().get(key, default if default is not None else _DEFAULTS.get(key))
