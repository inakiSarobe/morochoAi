"""usage.py — Abstracción de "usage provider" para las cuentas.

REGLA DEL PROYECTO (y del pedido): no inventar métricas del proveedor. Claude Code / suscripciones NO
exponen una API de `usage_percentage / usage_limit / usage_reset_at` → para esas cuentas el estado de uso
es **UNKNOWN** y así se representa explícitamente.

La abstracción permite que, SI el proveedor expone uso real (p.ej. una API de facturación por tokens/costo),
se implemente un provider concreto que devuelva números reales. No hay un provider por defecto que simule
porcentajes.
"""
from __future__ import annotations

from typing import Any, Protocol


class UsageProvider(Protocol):
    def read(self, account: dict[str, Any]) -> dict[str, Any]:
        """Devuelve {'state': 'UNKNOWN'|'OK', 'usage_current':..., 'usage_limit':..., 'usage_percentage':...,
        'usage_reset_at':...}. Si no hay fuente real → state='UNKNOWN' (sin números inventados)."""
        ...


class UnknownUsageProvider:
    """Provider por defecto: NO hay fuente de uso (caso Claude/suscripción). Siempre UNKNOWN."""

    name = "unknown"

    def read(self, account: dict[str, Any]) -> dict[str, Any]:
        return {"state": "UNKNOWN", "usage_current": None, "usage_limit": None,
                "usage_percentage": None, "usage_reset_at": None,
                "note": "el proveedor de esta cuenta no expone una métrica de uso; estado = UNKNOWN"}


# registro de providers por nombre. Se agregan providers reales acá cuando exista una fuente.
_PROVIDERS: dict[str, UsageProvider] = {"unknown": UnknownUsageProvider()}


def register(name: str, provider: UsageProvider) -> None:
    _PROVIDERS[name] = provider


def for_account(account: dict[str, Any]) -> UsageProvider:
    """Elige el provider según metadatos de la cuenta. Hoy: siempre UNKNOWN salvo que se registre otro."""
    return _PROVIDERS.get((account or {}).get("usage_provider") or "unknown", _PROVIDERS["unknown"])


def classify(usage_percentage: float | None, cfg: dict[str, Any]) -> str:
    """Etiqueta el estado observado SEGÚN el uso real (solo si hay número). NO dispara rotación."""
    if usage_percentage is None:
        return "UNKNOWN"
    if usage_percentage >= cfg.get("usage_critical_threshold", 0.95):
        return "LIMIT_REACHED"
    if usage_percentage >= cfg.get("usage_handoff_threshold", 0.90):
        return "NEAR_LIMIT"
    if usage_percentage >= cfg.get("usage_warning_threshold", 0.80):
        return "NEAR_LIMIT"
    return "AVAILABLE"


def refresh(account: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """Lee el uso (real o UNKNOWN) y devuelve los campos para persistir en worker_accounts."""
    import time
    r = for_account(account).read(account)
    up = r.get("usage_percentage")
    out = {"usage_current": r.get("usage_current"), "usage_limit": r.get("usage_limit"),
           "usage_percentage": up, "usage_reset_at": r.get("usage_reset_at"),
           "last_usage_check": time.time()}
    out["usage_state"] = "UNKNOWN" if r.get("state") == "UNKNOWN" else classify(up, cfg)
    return out
