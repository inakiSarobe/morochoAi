"""session_resume — captura el contexto cuando una sesión se "llena" y lo RE-ENVÍA a una cuenta disponible.

Qué resuelve:
  - Una sesión se "llena" por: (a) LÍMITE DE USO del proveedor, o (b) VENTANA DE CONTEXTO llena, o (c) la
    sesión terminó/cayó. En vez de perder el trabajo, se captura un "resume item" con el contexto
    estructurado + el mensaje/orden, y se reanuda cuando la cuenta vuelve a estar disponible.
    - "Disponible de nuevo" = para LÍMITE DE USO, una cuenta autenticada con menos de 75% de uso de sesión;
        para contexto lleno / sesión terminada, es inmediato.

Línea dura (no negociable):
    - La rotación solo usa otra cuenta autenticada con menos de 75% de uso de sesión. Si ninguna cumple,
        espera sin enviar nada; no se intenta exceder el límite del proveedor.

Diseño:
  - Estado en la DB (tabla `resume_queue`, misma redteamai.db, journal DELETE) → sobrevive reinicios; el
    contexto no depende de la ventana del modelo.
    - El "envío" real al reanudar se hace con un `sender` INYECTADO (no acopla con el motor). En app.py se le
        pasa un sender que relanza `claude -p` con el contexto reconstruido y la cuenta elegida.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "data" / "redteamai.db"          # MISMA DB que el resto (fuente única)

# razones por las que una sesión se "llena"
USAGE_LIMIT = "USAGE_LIMIT"       # tope de uso del proveedor → buscar otra cuenta con margen
CONTEXT_FULL = "CONTEXT_FULL"     # ventana de contexto llena → reanudar ya (contexto reconstruido)
SESSION_ENDED = "SESSION_ENDED"   # el proceso terminó/cayó → reanudar ya
MANUAL = "MANUAL"                 # el admin lo pidió

# estados del item en la cola
WAITING = "WAITING"; RESUMING = "RESUMING"; RESUMED = "RESUMED"; FAILED = "FAILED"; CANCELLED = "CANCELLED"

MAX_ATTEMPTS = 5
MAX_RESUME_USAGE_PCT = 75

SCHEMA = """
CREATE TABLE IF NOT EXISTS resume_queue (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id      TEXT NOT NULL,               -- engagement interno u{id}-...
  user_id      INTEGER NOT NULL,
    account_id   INTEGER,                     -- última cuenta usada para reanudar
  reason       TEXT NOT NULL,
  message      TEXT NOT NULL,               -- orden original / mensaje a continuar
  context_json TEXT NOT NULL DEFAULT '{}',  -- estado estructurado capturado
  status       TEXT NOT NULL DEFAULT 'WAITING',
  created_at   REAL NOT NULL,
  available_at REAL,                        -- epoch: no reintentar antes de esto (NULL = chequear ya)
  attempts     INTEGER NOT NULL DEFAULT 0,
  last_error   TEXT,
  resume_job_id TEXT,
  resumed_at   REAL
);
CREATE INDEX IF NOT EXISTS ix_resume_status ON resume_queue(status);
CREATE INDEX IF NOT EXISTS ix_resume_user   ON resume_queue(user_id);
CREATE INDEX IF NOT EXISTS ix_resume_task   ON resume_queue(task_id);
"""

_INITED = False


def _conn() -> sqlite3.Connection:
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA busy_timeout=30000")
        c.execute("PRAGMA journal_mode=DELETE")     # confiable en volúmenes Docker (NO WAL)
        c.execute("PRAGMA synchronous=FULL")
    except Exception:
        pass
    return c


def init(force: bool = False) -> None:
    global _INITED
    if _INITED and not force:
        return
    with _conn() as c:
        c.executescript(SCHEMA)
    _INITED = True


def _row(r: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(r) if r is not None else None


# ---------------- captura ----------------
def capture(task_id: str, user_id: int, account_id: int | None, message: str,
            context: dict[str, Any] | None = None, reason: str = USAGE_LIMIT,
            available_at: float | None = None) -> int:
    """Guarda un item para reanudar. Devuelve su id. `context` = estado estructurado (findings, fase, etc.).
    `available_at` = epoch antes del cual ni se intenta (opcional; si None se decide por disponibilidad)."""
    init()
    now = time.time()
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO resume_queue(task_id, user_id, account_id, reason, message, context_json,"
            " status, created_at, available_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (task_id, int(user_id), (int(account_id) if account_id is not None else None),
             reason, message or "", json.dumps(context or {}, ensure_ascii=False),
             WAITING, now, available_at))
        return int(cur.lastrowid)


def get(item_id: int) -> dict[str, Any] | None:
    init()
    with _conn() as c:
        return _row(c.execute("SELECT * FROM resume_queue WHERE id=?", (int(item_id),)).fetchone())


def list_for_user(user_id: int, status: str | None = None) -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        if status:
            rows = c.execute("SELECT * FROM resume_queue WHERE user_id=? AND status=? ORDER BY id DESC",
                             (int(user_id), status)).fetchall()
        else:
            rows = c.execute("SELECT * FROM resume_queue WHERE user_id=? ORDER BY id DESC",
                             (int(user_id),)).fetchall()
        return [dict(r) for r in rows]


def _due_rows(now: float) -> list[dict[str, Any]]:
    """Items WAITING cuyo available_at ya pasó (o es NULL)."""
    with _conn() as c:
        rows = c.execute(
            "SELECT * FROM resume_queue WHERE status=? AND (available_at IS NULL OR available_at<=?)"
            " ORDER BY id", (WAITING, now)).fetchall()
        return [dict(r) for r in rows]


def _set(item_id: int, **fields) -> None:
    if not fields:
        return
    cols = ", ".join(f"{k}=?" for k in fields)
    with _conn() as c:
        c.execute(f"UPDATE resume_queue SET {cols} WHERE id=?", (*fields.values(), int(item_id)))


def cancel(item_id: int) -> bool:
    init()
    it = get(item_id)
    if not it or it["status"] in (RESUMED, CANCELLED):
        return False
    _set(item_id, status=CANCELLED)
    return True


# ---------------- construir el mensaje de reanudación ----------------
RESUME_PROMPT = """Estás RETOMANDO una tarea que quedó pausada porque la sesión se llenó ({reason}).

Orden / objetivo original:
{message}

Estado estructurado de la tarea (JSON) — reconstruilo desde acá, NO reinicies lo ya hecho:
{state_json}

Última acción conocida: {last_action}
Próxima acción recomendada: {next_action}

Continuá desde el estado actual. No asumas información que no esté en el estado provisto.
"""


def build_resume_message(item: dict[str, Any], max_state_chars: int = 6000) -> str:
    """Arma el mensaje a re-enviar a la sesión al reanudar (contexto reconstruido + orden original)."""
    try:
        ctx = json.loads(item.get("context_json") or "{}")
    except Exception:
        ctx = {}
    return RESUME_PROMPT.format(
        reason=item.get("reason", MANUAL),
        message=(item.get("message") or "").strip() or "(continuar la tarea)",
        state_json=json.dumps(ctx, ensure_ascii=False)[:max_state_chars],
        last_action=ctx.get("last_action") or "—",
        next_action=ctx.get("next_action") or "—")


# ---------------- selección de cuenta para reanudar ----------------
def select_available_account(user_id: int, excluded_account_id: int | None = None) -> int | None:
    """Devuelve la cuenta autenticada con menor uso y menos de 75% de sesión.

    Un uso desconocido no se considera disponible: no podemos afirmar que tenga el margen requerido.
    """
    try:
        from claude_account import for_account, list_account_ids
        candidates = []
        for aid in list_account_ids(int(user_id)):
            if excluded_account_id is not None and int(aid) == int(excluded_account_id):
                continue
            usage = for_account(int(user_id), int(aid)).usage(force=False)
            if not usage.get("authenticated"):
                continue
            pct = (usage.get("session") or {}).get("pct")
            if isinstance(pct, (int, float)) and pct < MAX_RESUME_USAGE_PCT:
                candidates.append((pct, int(aid)))
        return min(candidates, key=lambda candidate: (candidate[0], candidate[1]))[1] if candidates else None
    except Exception:
        return None


def account_available(user_id: int, account_id: int | None, reason: str) -> bool:
    """¿Hay una cuenta que cumple el margen requerido para reanudar?"""
    if reason != USAGE_LIMIT:
        return True
    return select_available_account(user_id, excluded_account_id=account_id) is not None


# ---------------- reanudar (enviar el mensaje) ----------------
# sender: Callable[[item_dict, message_str], dict]  → debe devolver {"ok": bool, "job_id"?: str, "error"?: str}
Sender = Callable[[dict[str, Any], str], dict[str, Any]]


def resume(item_id: int, sender: Sender, selected_account_id: int | None = None) -> dict[str, Any]:
    """Reanuda UN item: arma el mensaje y lo envía con `sender`. Marca RESUMED/FAILED/ WAITING (retry)."""
    init()
    it = get(item_id)
    if not it:
        return {"status": "error", "error": "item no existe"}
    if it["status"] not in (WAITING, FAILED):
        return {"status": it["status"], "id": item_id, "idempotent": True}
    _set(item_id, status=RESUMING, attempts=(it.get("attempts") or 0) + 1)
    send_item = dict(it)
    if selected_account_id is not None:
        send_item["account_id"] = int(selected_account_id)
    msg = build_resume_message(send_item)
    try:
        res = sender(send_item, msg) or {}
    except Exception as e:                       # noqa: BLE001
        res = {"ok": False, "error": str(e)[:300]}
    if res.get("ok"):
        fields = {"status": RESUMED, "resume_job_id": res.get("job_id"), "resumed_at": time.time(),
                  "last_error": None}
        if selected_account_id is not None:
            fields["account_id"] = int(selected_account_id)
        _set(item_id, **fields)
        return {"status": RESUMED, "id": item_id, "job_id": res.get("job_id")}
    attempts = (it.get("attempts") or 0) + 1
    final = FAILED if attempts >= MAX_ATTEMPTS else WAITING   # reintenta en el próximo tick hasta el tope
    _set(item_id, status=final, last_error=(res.get("error") or "sender falló")[:300])
    return {"status": final, "id": item_id, "error": res.get("error")}


def resume_due(sender: Sender, now: float | None = None,
               availability: Callable[[int, int | None, str], bool] | None = None,
               account_selector: Callable[[int, int | None], int | None] | None = None) -> dict[str, Any]:
    """Reanuda lo pendiente usando otra cuenta con margen, o deja WAITING si no existe."""
    init()
    now = now if now is not None else time.time()
    avail = availability or account_available
    results, skipped = [], []
    for it in _due_rows(now):
        selected = None
        if it["reason"] == USAGE_LIMIT and availability is None:
            selected = (account_selector or select_available_account)(it["user_id"], it.get("account_id"))
            if selected is None:
                skipped.append({"id": it["id"], "reason": "ninguna cuenta tiene menos de 75% de uso"})
                continue
        elif not avail(it["user_id"], it.get("account_id"), it["reason"]):
            skipped.append({"id": it["id"], "reason": "cuenta aún no disponible"})
            continue
        results.append(resume(it["id"], sender, selected_account_id=selected))
    return {"resumed": [r for r in results if r.get("status") == RESUMED],
            "results": results, "skipped": skipped}
