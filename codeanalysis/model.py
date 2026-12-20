"""model.py — Modelo del scope `code`: fuentes, máquina de estados de jobs y store (SQLite, por tenant).

Un `code` job atraviesa una PIPELINE idempotente por etapas. El estado vive en la DB (misma redteamai.db,
journal DELETE), aislado por tenant. NO ejecuta nada por sí mismo (eso lo hace pipeline.py con las primitivas).
"""
from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "data" / "redteamai.db"

# fuentes soportadas
SOURCES = {"github", "gitlab", "repository_url", "zip_upload", "source_upload"}

# estados (spec)
QUEUED = "queued"; ACQUIRING = "acquiring"; QUARANTINED = "quarantined"; SCANNING = "scanning"
STATIC = "static_analysis"; DYNAMIC = "dynamic_analysis"; SANITIZING = "sanitizing"
AI = "ai_analysis"; COMPLETED = "completed"; FAILED = "failed"; REJECTED = "rejected"

SCHEMA = """
CREATE TABLE IF NOT EXISTS code_jobs (
  id           TEXT PRIMARY KEY,
  tenant       TEXT NOT NULL,
  project_id   TEXT NOT NULL,
  source_type  TEXT NOT NULL,
  source_ref   TEXT,               -- URL (repo) o nombre de archivo (upload) — NUNCA se usa para armar paths
  commit_sha   TEXT,
  source_hash  TEXT,
  status       TEXT NOT NULL DEFAULT 'queued',
  findings_count INTEGER DEFAULT 0,
  error        TEXT,
  created_at   REAL NOT NULL,
  updated_at   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_codejobs_tenant ON code_jobs(tenant, created_at);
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
        # migración suave: el análisis de código pasa a estar asociado a un ENGAGEMENT
        cols = {r["name"] for r in c.execute("PRAGMA table_info(code_jobs)").fetchall()}
        if "engagement" not in cols:
            c.execute("ALTER TABLE code_jobs ADD COLUMN engagement TEXT")
    _INITED = True


@dataclass
class CodeScope:
    source_type: str
    source_ref: str = ""          # url del repo, o filename del upload

    def valid(self) -> tuple[bool, str]:
        if self.source_type not in SOURCES:
            return False, f"source_type inválido: {self.source_type}"
        if self.source_type in ("github", "gitlab", "repository_url") and not self.source_ref.strip():
            return False, "falta la URL del repositorio"
        return True, ""


def create_job(job_id: str, tenant: str, project_id: str, scope: CodeScope,
               engagement: str = "") -> dict:
    init()
    now = time.time()
    with _conn() as c:
        c.execute("INSERT INTO code_jobs(id, tenant, project_id, source_type, source_ref, status,"
                  " engagement, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                  (job_id, tenant, project_id, scope.source_type, scope.source_ref[:2048], QUEUED,
                   (engagement or "")[:120], now, now))
    return get_job(job_id, tenant)


def get_job(job_id: str, tenant: str | None = None) -> dict | None:
    """Trae un job. Si se pasa `tenant`, EXIGE que pertenezca a ese tenant (anti IDOR/cross-tenant)."""
    init()
    with _conn() as c:
        r = c.execute("SELECT * FROM code_jobs WHERE id=?", (job_id,)).fetchone()
    if not r:
        return None
    d = dict(r)
    if tenant is not None and d.get("tenant") != tenant:
        return None
    return d


def list_jobs(tenant: str, limit: int = 100, engagement: str | None = None) -> list[dict]:
    """Jobs del tenant. Si se pasa `engagement`, filtra SOLO los de ese engagement (cada engagement
    tiene su propio análisis de código); None = todos los del tenant (compat)."""
    init()
    with _conn() as c:
        if engagement is not None:
            rows = c.execute("SELECT * FROM code_jobs WHERE tenant=? AND engagement=? "
                             "ORDER BY created_at DESC LIMIT ?",
                             (tenant, (engagement or "")[:120], int(limit))).fetchall()
        else:
            rows = c.execute("SELECT * FROM code_jobs WHERE tenant=? ORDER BY created_at DESC LIMIT ?",
                             (tenant, int(limit))).fetchall()
    return [dict(r) for r in rows]


def set_status(job_id: str, status: str, error: str | None = None) -> None:
    init()
    with _conn() as c:
        c.execute("UPDATE code_jobs SET status=?, error=?, updated_at=? WHERE id=?",
                  (status, (error or None), time.time(), job_id))


def set_result(job_id: str, commit_sha: str = "", source_hash: str = "", findings_count: int = 0) -> None:
    init()
    with _conn() as c:
        c.execute("UPDATE code_jobs SET commit_sha=?, source_hash=?, findings_count=?, updated_at=? WHERE id=?",
                  (commit_sha or "", source_hash or "", int(findings_count), time.time(), job_id))
