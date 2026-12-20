"""approvals.py — Cola de APROBACIONES para el verbo REQUIRE_APPROVAL del Policy Engine (Fase 2, enforcement).

Cuando una operación de tool devolvería datos que la política marca como REQUIRE_APPROVAL (p.ej. datos de
salud/financieros, o demasiados registros), el gateway NO entrega los datos: registra una SOLICITUD y la deja
PENDIENTE. El operador la aprueba/deniega desde /cuenta. Si ya está APROBADA (misma data, mismo engagement),
la próxima corrida la deja pasar (saneada).

La solicitud guarda COUNTS + categorías + un fingerprint (HMAC del engagement+raw) — **nunca los valores**.
Misma redteamai.db, journal DELETE.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "data" / "redteamai.db"

PENDING = "PENDING"
APPROVED = "APPROVED"
DENIED = "DENIED"

SCHEMA = """
CREATE TABLE IF NOT EXISTS approval_requests (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement  TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  categories  TEXT,               -- JSON list (categorías presentes)
  records     INTEGER,
  reason      TEXT,
  status      TEXT NOT NULL DEFAULT 'PENDING',
  created_at  REAL NOT NULL,
  decided_at  REAL,
  decided_by  INTEGER,
  UNIQUE(engagement, fingerprint)
);
CREATE INDEX IF NOT EXISTS ix_appr_status ON approval_requests(status);
CREATE INDEX IF NOT EXISTS ix_appr_eng ON approval_requests(engagement);
"""

_INITED = False


def _conn() -> sqlite3.Connection:
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA busy_timeout=30000")
        c.execute("PRAGMA journal_mode=DELETE")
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


def _secret() -> bytes:
    import os
    k = os.environ.get("RTAI_SECRET_KEY")
    if k:
        return k.encode("utf-8")
    kf = ROOT / "data" / ".fw_key"
    try:
        return kf.read_bytes() if kf.exists() else b"rtai-fallback-fw-key"
    except Exception:
        return b"rtai-fallback-fw-key"


def fingerprint(engagement: str, raw_text: str) -> str:
    return hmac.new(_secret(), f"{engagement}\x00{raw_text}".encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def check_or_request(engagement: str, raw_text: str, categories: list[str], records: int,
                     reason: str) -> dict[str, Any]:
    """Devuelve el estado de aprobación para esta data. Si no existe, crea una solicitud PENDING."""
    init()
    fp = fingerprint(engagement, raw_text)
    now = time.time()
    with _conn() as c:
        row = c.execute("SELECT id, status FROM approval_requests WHERE engagement=? AND fingerprint=?",
                        (engagement, fp)).fetchone()
        if row:
            return {"id": row["id"], "status": row["status"], "fingerprint": fp}
        cur = c.execute("INSERT INTO approval_requests(engagement, fingerprint, categories, records, reason,"
                        " status, created_at) VALUES(?,?,?,?,?,?,?)",
                        (engagement, fp, json.dumps(sorted(categories)), int(records or 0), reason,
                         PENDING, now))
        return {"id": int(cur.lastrowid), "status": PENDING, "fingerprint": fp}


def decide(request_id: int, approve: bool, by_user_id: int | None = None) -> bool:
    init()
    with _conn() as c:
        cur = c.execute("UPDATE approval_requests SET status=?, decided_at=?, decided_by=? WHERE id=?",
                        (APPROVED if approve else DENIED, time.time(), by_user_id, int(request_id)))
        return cur.rowcount > 0


def get(request_id: int) -> dict[str, Any] | None:
    init()
    with _conn() as c:
        r = c.execute("SELECT * FROM approval_requests WHERE id=?", (int(request_id),)).fetchone()
    return dict(r) if r else None


def list_for_prefix(prefix: str, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    """Solicitudes de los engagements de un usuario (prefijo 'u{id}-'). Para el panel admin."""
    init()
    with _conn() as c:
        if status:
            rows = c.execute("SELECT * FROM approval_requests WHERE engagement LIKE ? AND status=?"
                             " ORDER BY id DESC LIMIT ?", (prefix + "%", status, int(limit))).fetchall()
        else:
            rows = c.execute("SELECT * FROM approval_requests WHERE engagement LIKE ?"
                             " ORDER BY id DESC LIMIT ?", (prefix + "%", int(limit))).fetchall()
        return [dict(r) for r in rows]


def list_all(status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    """Todas las solicitudes (para el panel admin, que es el operador de la plataforma)."""
    init()
    with _conn() as c:
        if status:
            rows = c.execute("SELECT * FROM approval_requests WHERE status=? ORDER BY id DESC LIMIT ?",
                             (status, int(limit))).fetchall()
        else:
            rows = c.execute("SELECT * FROM approval_requests ORDER BY id DESC LIMIT ?",
                             (int(limit),)).fetchall()
        return [dict(r) for r in rows]
