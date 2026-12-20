"""store.py — Persistencia del Worker Pool (misma redteamai.db, SQLite).

Tablas:
  worker_accounts    → cuentas/workers que el admin asigna a un usuario (credencial CIFRADA).
  pool_sessions      → una ejecución ligada a una TAREA y a una CUENTA (worker intercambiable).
  context_snapshots  → foto VERSIONADA del estado de la tarea (para el resume/handoff).
  handoffs           → transición entre sesiones (idempotente por source_session, anti-loop).
  pool_audit         → log de auditoría (nunca secretos).

Aislamiento multi-tenant por `user_id`. La credencial (`credential_ref`) NUNCA sale en las vistas
públicas (se expone `has_credential` + huella corta). `journal_mode=DELETE`+`synchronous=FULL`
(WAL es NO confiable en el volumen overlay de Docker — regla del proyecto).
"""
from __future__ import annotations

import json
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "data" / "redteamai.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS worker_accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  provider TEXT NOT NULL DEFAULT 'generic',
  label TEXT,
  account_identifier TEXT,            -- NO secreto (email/alias/últimos-4)
  credential_ref TEXT,               -- CIFRADO (Fernet). Nunca en claro, nunca a la API.
  status TEXT DEFAULT 'AVAILABLE',   -- AVAILABLE|ACTIVE|BUSY|NEAR_LIMIT|LIMIT_REACHED|ERROR|DISABLED|UNKNOWN
  priority INTEGER DEFAULT 10,
  is_active INTEGER DEFAULT 1,
  max_concurrent_sessions INTEGER DEFAULT 1,
  usage_state TEXT DEFAULT 'UNKNOWN',   -- solo real si hay fuente; si no, UNKNOWN (no se inventa)
  usage_current REAL, usage_limit REAL, usage_percentage REAL, usage_reset_at REAL,
  last_usage_check REAL, last_used_at REAL, last_error TEXT,
  created_at REAL, updated_at REAL
);
CREATE INDEX IF NOT EXISTS ix_wa_user ON worker_accounts(user_id);
CREATE INDEX IF NOT EXISTS ix_wa_status ON worker_accounts(status);

CREATE TABLE IF NOT EXISTS pool_sessions (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  account_id INTEGER,
  status TEXT DEFAULT 'ACTIVE',   -- ACTIVE|HANDOFF_PENDING|HANDED_OFF|COMPLETED|FAILED|CANCELLED|WAITING
  started_at REAL, last_activity_at REAL, ended_at REAL,
  handoff_count INTEGER DEFAULT 0,
  context_version INTEGER DEFAULT 0,
  reserved_until REAL,
  meta TEXT
);
CREATE INDEX IF NOT EXISTS ix_ps_task ON pool_sessions(task_id);
CREATE INDEX IF NOT EXISTS ix_ps_account ON pool_sessions(account_id);
CREATE INDEX IF NOT EXISTS ix_ps_status ON pool_sessions(status);

CREATE TABLE IF NOT EXISTS context_snapshots (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  state_json TEXT,
  summary TEXT,
  created_by_session TEXT,
  created_at REAL,
  UNIQUE(task_id, version)
);
CREATE INDEX IF NOT EXISTS ix_cs_task ON context_snapshots(task_id);

CREATE TABLE IF NOT EXISTS handoffs (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  source_session_id TEXT UNIQUE,   -- idempotencia: una sesión hace a lo sumo UN handoff
  target_session_id TEXT,
  reason TEXT,
  status TEXT DEFAULT 'PENDING',   -- PENDING|IN_PROGRESS|COMPLETED|FAILED|WAITING|REFUSED
  attempts INTEGER DEFAULT 0,
  accounts_used TEXT,              -- json: cuentas ya usadas en la cadena (anti-loop)
  snapshot_version INTEGER,
  error TEXT,
  created_at REAL, completed_at REAL
);
CREATE INDEX IF NOT EXISTS ix_ho_task ON handoffs(task_id);

CREATE TABLE IF NOT EXISTS pool_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  event_type TEXT NOT NULL,
  user_id INTEGER, account_id INTEGER, session_id TEXT, task_id TEXT,
  metadata TEXT
);
CREATE INDEX IF NOT EXISTS ix_pa_ts ON pool_audit(ts);
CREATE INDEX IF NOT EXISTS ix_pa_type ON pool_audit(event_type);
"""

_INITED = False

# columnas seguras para exponer (SIN credential_ref)
_PUBLIC_COLS = ("id", "user_id", "provider", "label", "account_identifier", "status", "priority",
                "is_active", "max_concurrent_sessions", "usage_state", "usage_current", "usage_limit",
                "usage_percentage", "usage_reset_at", "last_usage_check", "last_used_at", "last_error",
                "created_at", "updated_at")


def _conn() -> sqlite3.Connection:
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA busy_timeout=30000")
        c.execute("PRAGMA journal_mode=DELETE")   # NUNCA WAL en volumen Docker
        c.execute("PRAGMA synchronous=FULL")
        c.execute("PRAGMA foreign_keys=ON")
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


def _now() -> float:
    return time.time()


def _public(row: sqlite3.Row) -> dict[str, Any]:
    d = {k: row[k] for k in _PUBLIC_COLS if k in row.keys()}
    d["has_credential"] = bool(row["credential_ref"]) if "credential_ref" in row.keys() else False
    return d


# ---------------- worker_accounts ----------------
def create_account(user_id: int, provider: str, label: str, account_identifier: str,
                   credential_ref: str, priority: int = 10, max_concurrent: int = 1,
                   is_active: int = 1) -> int:
    init()
    now = _now()
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO worker_accounts(user_id,provider,label,account_identifier,credential_ref,"
            "status,priority,is_active,max_concurrent_sessions,usage_state,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (int(user_id), provider or "generic", label, account_identifier, credential_ref or "",
             "AVAILABLE" if is_active else "DISABLED", int(priority), int(is_active),
             max(1, int(max_concurrent)), "UNKNOWN", now, now))
        return int(cur.lastrowid)


def update_account(account_id: int, user_id: int | None = None, **fields) -> bool:
    """Actualiza campos permitidos. Si user_id se pasa, VALIDA pertenencia (multi-tenant)."""
    init()
    allowed = {"label", "account_identifier", "credential_ref", "status", "priority", "is_active",
               "max_concurrent_sessions", "provider", "usage_state", "usage_current", "usage_limit",
               "usage_percentage", "usage_reset_at", "last_usage_check", "last_used_at", "last_error"}
    sets, args = [], []
    for k, v in fields.items():
        if k in allowed:
            sets.append(f"{k}=?"); args.append(v)
    if not sets:
        return False
    sets.append("updated_at=?"); args.append(_now())
    cond = "id=?"; args.append(int(account_id))
    if user_id is not None:
        cond += " AND user_id=?"; args.append(int(user_id))
    with _conn() as c:
        return c.execute(f"UPDATE worker_accounts SET {', '.join(sets)} WHERE {cond}", args).rowcount > 0


def delete_account(account_id: int, user_id: int | None = None) -> bool:
    init()
    cond, args = "id=?", [int(account_id)]
    if user_id is not None:
        cond += " AND user_id=?"; args.append(int(user_id))
    with _conn() as c:
        return c.execute(f"DELETE FROM worker_accounts WHERE {cond}", args).rowcount > 0


def get_account(account_id: int, user_id: int | None = None, with_credential: bool = False):
    init()
    cond, args = "id=?", [int(account_id)]
    if user_id is not None:
        cond += " AND user_id=?"; args.append(int(user_id))
    with _conn() as c:
        r = c.execute(f"SELECT * FROM worker_accounts WHERE {cond}", args).fetchone()
        if not r:
            return None
        return dict(r) if with_credential else _public(r)


def list_accounts(user_id: int | None = None) -> list[dict[str, Any]]:
    """user_id=int → solo las de ese usuario; None → todas (vista admin). SIN credenciales."""
    init()
    with _conn() as c:
        if user_id is None:
            rows = c.execute("SELECT * FROM worker_accounts ORDER BY user_id, priority DESC, id").fetchall()
        else:
            rows = c.execute("SELECT * FROM worker_accounts WHERE user_id=? ORDER BY priority DESC, id",
                             (int(user_id),)).fetchall()
        return [_public(r) for r in rows]


def account_stats() -> dict[str, Any]:
    init()
    with _conn() as c:
        def n(q, a=()):
            return int(c.execute(q, a).fetchone()["x"])
        by_status = {r["status"]: r["n"] for r in c.execute(
            "SELECT status, COUNT(*) n FROM worker_accounts GROUP BY status").fetchall()}
        return {
            "total_accounts": n("SELECT COUNT(*) x FROM worker_accounts"),
            "active": n("SELECT COUNT(*) x FROM worker_accounts WHERE is_active=1"),
            "available": n("SELECT COUNT(*) x FROM worker_accounts WHERE is_active=1 AND status='AVAILABLE'"),
            "near_limit": by_status.get("NEAR_LIMIT", 0),
            "limit_reached": by_status.get("LIMIT_REACHED", 0),
            "error": by_status.get("ERROR", 0),
            "disabled": n("SELECT COUNT(*) x FROM worker_accounts WHERE is_active=0"),
            "by_status": by_status,
        }


# ---------------- pool_sessions ----------------
def create_session(task_id: str, user_id: int, account_id: int | None, status: str = "ACTIVE",
                   context_version: int = 0, reserved_ttl_s: int = 0, meta: Any = None) -> str:
    init()
    sid = uuid.uuid4().hex[:16]
    now = _now()
    with _conn() as c:
        c.execute(
            "INSERT INTO pool_sessions(id,task_id,user_id,account_id,status,started_at,last_activity_at,"
            "handoff_count,context_version,reserved_until,meta) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (sid, task_id, int(user_id), account_id, status, now, now, 0, int(context_version),
             (now + reserved_ttl_s) if reserved_ttl_s else None,
             json.dumps(meta or {}, ensure_ascii=False)))
    return sid


def update_session(session_id: str, **fields) -> bool:
    init()
    allowed = {"account_id", "status", "last_activity_at", "ended_at", "handoff_count",
               "context_version", "reserved_until", "meta"}
    sets, args = [], []
    for k, v in fields.items():
        if k in allowed:
            sets.append(f"{k}=?"); args.append(json.dumps(v, ensure_ascii=False)
                                                if k == "meta" and not isinstance(v, str) else v)
    if not sets:
        return False
    args.append(session_id)
    with _conn() as c:
        return c.execute(f"UPDATE pool_sessions SET {', '.join(sets)} WHERE id=?", args).rowcount > 0


def update_session_meta(session_id: str, **fields) -> bool:
    """Mergea metadata JSON de una sesión sin perder lo anterior."""
    init()
    with _conn() as c:
        r = c.execute("SELECT meta FROM pool_sessions WHERE id=?", (session_id,)).fetchone()
        if not r:
            return False
        try:
            meta = json.loads(r["meta"] or "{}")
        except Exception:
            meta = {}
        meta.update({k: v for k, v in fields.items() if v is not None})
        return c.execute("UPDATE pool_sessions SET meta=? WHERE id=?",
                         (json.dumps(meta, ensure_ascii=False), session_id)).rowcount > 0


def get_session(session_id: str, user_id: int | None = None) -> dict[str, Any] | None:
    init()
    cond, args = "id=?", [session_id]
    if user_id is not None:
        cond += " AND user_id=?"; args.append(int(user_id))
    with _conn() as c:
        r = c.execute(f"SELECT * FROM pool_sessions WHERE {cond}", args).fetchone()
        return dict(r) if r else None


def sessions_for_task(task_id: str) -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM pool_sessions WHERE task_id=? ORDER BY started_at", (task_id,)).fetchall()]


def active_session_count(account_id: int) -> int:
    """Sesiones ocupando la cuenta ahora (para concurrencia). Cuenta ACTIVE/HANDOFF_PENDING con reserva
    vigente o sin reserva."""
    init()
    now = _now()
    with _conn() as c:
        return int(c.execute(
            "SELECT COUNT(*) x FROM pool_sessions WHERE account_id=? AND status IN "
            "('ACTIVE','HANDOFF_PENDING') AND (reserved_until IS NULL OR reserved_until>=?)",
            (int(account_id), now)).fetchone()["x"])


def list_sessions(user_id: int | None = None, status: str | None = None,
                  limit: int = 200) -> list[dict[str, Any]]:
    init()
    conds, args = [], []
    if user_id is not None:
        conds.append("user_id=?"); args.append(int(user_id))
    if status:
        conds.append("status=?"); args.append(status)
    where = (" WHERE " + " AND ".join(conds)) if conds else ""
    args.append(limit)
    with _conn() as c:
        return [dict(r) for r in c.execute(
            f"SELECT * FROM pool_sessions{where} ORDER BY started_at DESC LIMIT ?", args).fetchall()]


# ---------------- context_snapshots ----------------
def add_snapshot(task_id: str, state: Any, summary: str, created_by_session: str | None) -> dict[str, Any]:
    """Crea el próximo snapshot versionado de la tarea. Versión atómica (transacción) → dos handoffs
    simultáneos no se pisan (el UNIQUE(task_id,version) además lo garantiza)."""
    init()
    sid = uuid.uuid4().hex[:16]
    st = state if isinstance(state, str) else json.dumps(state, ensure_ascii=False)
    with _conn() as c:
        c.execute("BEGIN IMMEDIATE")
        try:
            row = c.execute("SELECT COALESCE(MAX(version),0) v FROM context_snapshots WHERE task_id=?",
                            (task_id,)).fetchone()
            ver = int(row["v"]) + 1
            c.execute("INSERT INTO context_snapshots(id,task_id,version,state_json,summary,"
                      "created_by_session,created_at) VALUES(?,?,?,?,?,?,?)",
                      (sid, task_id, ver, st, summary, created_by_session, _now()))
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
    return {"id": sid, "task_id": task_id, "version": ver}


def latest_snapshot(task_id: str) -> dict[str, Any] | None:
    init()
    with _conn() as c:
        r = c.execute("SELECT * FROM context_snapshots WHERE task_id=? ORDER BY version DESC LIMIT 1",
                      (task_id,)).fetchone()
        return dict(r) if r else None


def snapshots_for_task(task_id: str) -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT id,task_id,version,summary,created_by_session,created_at FROM context_snapshots "
            "WHERE task_id=? ORDER BY version DESC", (task_id,)).fetchall()]


# ---------------- handoffs ----------------
def create_or_get_handoff(task_id: str, source_session_id: str, reason: str,
                          accounts_used: list) -> tuple[dict[str, Any], bool]:
    """Idempotente: si ya existe un handoff para esa source_session, lo devuelve (created=False)."""
    init()
    with _conn() as c:
        existing = c.execute("SELECT * FROM handoffs WHERE source_session_id=?",
                             (source_session_id,)).fetchone()
        if existing:
            return dict(existing), False
        hid = uuid.uuid4().hex[:16]
        c.execute("INSERT INTO handoffs(id,task_id,source_session_id,reason,status,attempts,"
                  "accounts_used,created_at) VALUES(?,?,?,?,?,?,?,?)",
                  (hid, task_id, source_session_id, reason, "PENDING", 0,
                   json.dumps(accounts_used or [], ensure_ascii=False), _now()))
        r = c.execute("SELECT * FROM handoffs WHERE id=?", (hid,)).fetchone()
        return dict(r), True


def update_handoff(handoff_id: str, **fields) -> bool:
    init()
    allowed = {"target_session_id", "status", "attempts", "accounts_used", "snapshot_version",
               "error", "completed_at"}
    sets, args = [], []
    for k, v in fields.items():
        if k in allowed:
            sets.append(f"{k}=?"); args.append(json.dumps(v, ensure_ascii=False)
                                                if k == "accounts_used" and not isinstance(v, str) else v)
    if not sets:
        return False
    args.append(handoff_id)
    with _conn() as c:
        return c.execute(f"UPDATE handoffs SET {', '.join(sets)} WHERE id=?", args).rowcount > 0


def handoffs_for_task(task_id: str) -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM handoffs WHERE task_id=? ORDER BY created_at", (task_id,)).fetchall()]


def list_handoffs(limit: int = 200, since_ts: float | None = None) -> list[dict[str, Any]]:
    init()
    conds, args = [], []
    if since_ts:
        conds.append("created_at>=?"); args.append(since_ts)
    where = (" WHERE " + " AND ".join(conds)) if conds else ""
    args.append(limit)
    with _conn() as c:
        return [dict(r) for r in c.execute(
            f"SELECT * FROM handoffs{where} ORDER BY created_at DESC LIMIT ?", args).fetchall()]


# ---------------- pool_audit ----------------
def audit(event_type: str, user_id: int | None = None, account_id: int | None = None,
          session_id: str | None = None, task_id: str | None = None, metadata: Any = None) -> None:
    """Log de auditoría. NUNCA guardar secretos en metadata."""
    init()
    with _conn() as c:
        c.execute("INSERT INTO pool_audit(ts,event_type,user_id,account_id,session_id,task_id,metadata) "
                  "VALUES(?,?,?,?,?,?,?)",
                  (_now(), event_type, user_id, account_id, session_id, task_id,
                   json.dumps(metadata or {}, ensure_ascii=False)))


def list_audit(limit: int = 200, account_id: int | None = None, task_id: str | None = None,
               since_ts: float | None = None) -> list[dict[str, Any]]:
    init()
    conds, args = [], []
    if account_id is not None:
        conds.append("account_id=?"); args.append(int(account_id))
    if task_id:
        conds.append("task_id=?"); args.append(task_id)
    if since_ts:
        conds.append("ts>=?"); args.append(since_ts)
    where = (" WHERE " + " AND ".join(conds)) if conds else ""
    args.append(limit)
    with _conn() as c:
        return [dict(r) for r in c.execute(
            f"SELECT * FROM pool_audit{where} ORDER BY ts DESC LIMIT ?", args).fetchall()]


# ---------------- dashboard ----------------
def dashboard(users_total: int) -> dict[str, Any]:
    init()
    now = _now()
    day = now - 86400
    week = now - 7 * 86400
    with _conn() as c:
        def n(q, a=()):
            return int(c.execute(q, a).fetchone()["x"])
        acc = account_stats()
        return {
            "total_users": users_total,
            **acc,
            "active_sessions": n("SELECT COUNT(*) x FROM pool_sessions WHERE status IN "
                                 "('ACTIVE','HANDOFF_PENDING')"),
            "waiting_sessions": n("SELECT COUNT(*) x FROM pool_sessions WHERE status='WAITING'"),
            "active_tasks": n("SELECT COUNT(DISTINCT task_id) x FROM pool_sessions WHERE status IN "
                              "('ACTIVE','HANDOFF_PENDING','WAITING')"),
            "handoffs_today": n("SELECT COUNT(*) x FROM handoffs WHERE created_at>=?", (day,)),
            "handoffs_week": n("SELECT COUNT(*) x FROM handoffs WHERE created_at>=?", (week,)),
            "handoffs_failed": n("SELECT COUNT(*) x FROM handoffs WHERE status='FAILED'"),
            "errors_today": n("SELECT COUNT(*) x FROM pool_audit WHERE ts>=? AND event_type LIKE '%FAIL%'",
                              (day,)),
        }
