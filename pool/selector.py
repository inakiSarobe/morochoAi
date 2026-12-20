"""selector.py — AccountSelector: elige la mejor cuenta DISPONIBLE de un usuario para una sesión.

Encapsulado (no vive en el controlador HTTP). Política determinística y configurable. Estrictamente
multi-tenant: SOLO considera cuentas del `user_id` dado — jamás las de otro usuario.

Filtra:
  - is_active = 1
  - status no en {DISABLED, ERROR, LIMIT_REACHED}
  - concurrencia: sesiones activas en la cuenta < max_concurrent_sessions
  - anti-loop: excluye cuentas ya usadas en la cadena de handoff actual (si hay alternativas)
Ordena: priority DESC, last_used_at ASC (menos usada primero), id ASC.
"""
from __future__ import annotations

from typing import Any

from pool import store, config as pool_config

_UNAVAILABLE = {"DISABLED", "ERROR", "LIMIT_REACHED"}


def select(user_id: int, exclude_account_ids: list[int] | None = None,
           cfg: dict[str, Any] | None = None) -> tuple[dict[str, Any] | None, str]:
    """Devuelve (cuenta_publica | None, motivo). None => no hay cuenta disponible (→ WAITING)."""
    cfg = cfg or pool_config.load()
    exclude = set(exclude_account_ids or [])
    accounts = store.list_accounts(int(user_id))              # multi-tenant: solo del usuario
    if not accounts:
        return None, "el usuario no tiene cuentas configuradas"

    def usable(a: dict[str, Any]) -> bool:
        if not a.get("is_active"):
            return False
        if a.get("status") in _UNAVAILABLE:
            return False
        if store.active_session_count(a["id"]) >= max(1, a.get("max_concurrent_sessions") or 1):
            return False
        return True

    candidates = [a for a in accounts if usable(a)]
    if not candidates:
        return None, "no hay cuentas disponibles (todas ocupadas/deshabilitadas/en error)"

    # anti-loop: preferí las que NO se usaron en esta cadena; si solo quedan usadas, no rotamos en círculo
    fresh = [a for a in candidates if a["id"] not in exclude]
    pool = fresh if (fresh or cfg.get("selector_avoid_recent", True)) else candidates
    if not pool:
        return None, "solo quedan cuentas ya usadas en esta cadena (se evita loop)"

    def sort_key(a: dict[str, Any]):
        return (-(a.get("priority") or 0), a.get("last_used_at") or 0, a["id"])

    return sorted(pool, key=sort_key)[0], "ok"
