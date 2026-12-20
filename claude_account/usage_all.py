"""usage_all.py — CÓDIGO 2: % de uso de TODAS las cuentas de un usuario (todas sus "sesiones").

Cada "sesión" del usuario = una cuenta Claude (a1, a2, …). Devuelve, por cuenta, el % de la ventana de
sesión (5h) y de la semana, leídos del panel `/usage` (cacheados; `force=True` re-scrapea). El scrape es
SECUENCIAL (cada cuenta abre una TUI), así que con muchas cuentas puede tardar unos segundos.

Uso:
    from claude_account.usage_all import usage_all_for_user
    data = usage_all_for_user(user_id)          # cacheado
    data = usage_all_for_user(user_id, True)     # fuerza re-scrape
"""
from __future__ import annotations

from typing import Any

from claude_account import list_account_ids, for_account, primary_account_id


def usage_all_for_user(user_id: int, force: bool = False, max_wait: float = 20.0) -> dict[str, Any]:
    """Uso de cada cuenta del usuario. Devuelve {user_id, primary, count, connected, worst, accounts:[...]}.
    Cada item de `accounts` es lo que devuelve `ClaudeCodeAccount.usage()` + `primary:bool`."""
    uid = int(user_id)
    prim = primary_account_id(uid)
    accounts: list[dict[str, Any]] = []
    for aid in list_account_ids(uid):
        acc = for_account(uid, aid)
        try:
            u = acc.usage(force=force, max_wait=max_wait)
        except Exception as e:                      # una cuenta rota no tumba al resto
            u = {"ok": False, "reason": "error", "error": str(e)[:200], "user_id": uid,
                 "account_id": aid, "label": acc.get_label(), "authenticated": acc.is_authenticated()}
        u["primary"] = (aid == prim)
        accounts.append(u)

    connected = [u for u in accounts if u.get("authenticated")]
    # "peor" cuenta por % de sesión (útil para decidir a cuál mandar una tarea nueva)
    def _sess(u):
        s = (u.get("session") or {}).get("pct")
        return s if isinstance(s, (int, float)) else -1
    worst = max((u for u in connected if _sess(u) >= 0), key=_sess, default=None)
    return {
        "user_id": uid,
        "primary": prim,
        "count": len(accounts),
        "connected": len(connected),
        "worst_session_account_id": (worst or {}).get("account_id"),
        "accounts": accounts,
    }


def usage_all_users(user_ids: list[int], force: bool = False) -> dict[str, Any]:
    """Lo mismo pero para varios usuarios (el llamador pasa los ids, p.ej. auth_store.list_users())."""
    return {"users": [usage_all_for_user(int(u), force=force) for u in (user_ids or [])]}
