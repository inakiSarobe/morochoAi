"""store.py — Memoria transaccional de RedTeamAI (SQLite, stdlib).

Guarda: hallazgos (findings), herramientas fabricadas (forge), turnos de conversacion
(para el resumen rodante) y patrones reutilizables. La busqueda semantica vive en vmemory.py.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "data" / "redteamai.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement TEXT NOT NULL,
  ts REAL NOT NULL,
  severity TEXT,
  vuln_class TEXT,
  title TEXT,
  asset TEXT,
  reproduce TEXT,
  fix TEXT,
  evidence TEXT,
  status TEXT DEFAULT 'open'
);
CREATE TABLE IF NOT EXISTS flows (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement TEXT NOT NULL,
  ts REAL NOT NULL,
  finding_id INTEGER DEFAULT 0,
  method TEXT,
  url TEXT,
  status INTEGER DEFAULT 0,
  request TEXT,
  response TEXT
);
CREATE TABLE IF NOT EXISTS plan_steps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement TEXT NOT NULL,
  ts REAL NOT NULL,
  intent TEXT NOT NULL,
  agent TEXT,
  target TEXT,
  priority INTEGER DEFAULT 0,
  status TEXT DEFAULT 'pending',
  worker TEXT,
  result TEXT,
  updated_ts REAL
);
CREATE TABLE IF NOT EXISTS tools (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  lang TEXT,
  description TEXT,
  tags TEXT,
  path TEXT,
  created_ts REAL,
  uses INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS turns (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement TEXT NOT NULL,
  ts REAL NOT NULL,
  role TEXT,
  text TEXT
);
CREATE TABLE IF NOT EXISTS summary (
  engagement TEXT PRIMARY KEY,
  rolling TEXT,
  updated_ts REAL
);
CREATE TABLE IF NOT EXISTS patterns (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  vuln_class TEXT,
  title TEXT,
  detail TEXT
);
CREATE TABLE IF NOT EXISTS recon (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement TEXT NOT NULL,
  kind TEXT,
  key TEXT,
  value TEXT,
  ts REAL,
  UNIQUE(engagement, kind, key)
);
CREATE TABLE IF NOT EXISTS cache (
  engagement TEXT NOT NULL,
  key TEXT NOT NULL,
  value TEXT,
  expires REAL,
  PRIMARY KEY(engagement, key)
);
CREATE TABLE IF NOT EXISTS vulndb (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tech TEXT, version TEXT, cve TEXT, title TEXT, howto TEXT, ref TEXT, ts REAL
);
CREATE TABLE IF NOT EXISTS jobs (
  job_id TEXT PRIMARY KEY,
  engagement TEXT NOT NULL,
  ts REAL NOT NULL,
  prompt TEXT,
  status TEXT DEFAULT 'running',
  model TEXT,
  cost_usd REAL,
  duration_ms INTEGER,
  num_turns INTEGER,
  in_tokens INTEGER,
  out_tokens INTEGER,
  cache_read INTEGER,
  cache_creation INTEGER,
  num_tools INTEGER
);
CREATE TABLE IF NOT EXISTS iolog (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  job_id TEXT,
  engagement TEXT,
  source TEXT,        -- 'claude' | 'ollama' | 'tool'
  direction TEXT,     -- 'in' | 'out'
  channel TEXT,       -- tool: nombre (Bash/Read/…); claude: prompt|text|tool_use|tool_result; ollama: fn
  model TEXT,
  detail TEXT,        -- corto: comando / archivo / label
  content TEXT,       -- contenido (capado alto)
  n_chars INTEGER,
  approx_tokens INTEGER,
  duration_ms INTEGER,
  is_error INTEGER DEFAULT 0,
  turn_idx INTEGER    -- ordinal dentro del job (para secuencia/bucles)
);
CREATE INDEX IF NOT EXISTS ix_iolog_job ON iolog(job_id);
CREATE INDEX IF NOT EXISTS ix_iolog_src ON iolog(source);
CREATE INDEX IF NOT EXISTS ix_iolog_chan ON iolog(channel);
CREATE TABLE IF NOT EXISTS iolog_done (
  job_id TEXT PRIMARY KEY,   -- jobs ya ingeridos a iolog (idempotencia)
  ts REAL
);
CREATE TABLE IF NOT EXISTS bench_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  label TEXT,          -- nombre de la corrida / config
  changelog TEXT,      -- qué cambió en el sistema desde la corrida anterior
  suite TEXT,          -- suite de tareas
  mode TEXT,           -- 'real' (invoca claude) | 'retro' (sobre datos ya capturados)
  config_json TEXT,    -- snapshot de config relevante (modelos, flags)
  n_tasks INTEGER,
  n_pass INTEGER,
  cost_usd REAL,
  duration_s REAL,
  in_tokens INTEGER,
  out_tokens INTEGER,
  total_tokens INTEGER,
  num_tools INTEGER,
  detail_json TEXT     -- desglose por tarea
);
"""

# columnas de metricas que pueden faltar en DBs creadas antes (migracion suave)
_JOB_METRIC_COLS = [
    ("model", "TEXT"), ("cost_usd", "REAL"), ("duration_ms", "INTEGER"),
    ("num_turns", "INTEGER"), ("in_tokens", "INTEGER"), ("out_tokens", "INTEGER"),
    ("cache_read", "INTEGER"), ("cache_creation", "INTEGER"), ("num_tools", "INTEGER"),
]


_INITED = False   # el schema se corre UNA vez por proceso (no en cada llamada → evita lentitud/locks)


def _conn() -> sqlite3.Connection:
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA busy_timeout=30000")   # espera si está lockeada en vez de fallar
        # rollback journal (DELETE), NO WAL: el WAL usa shared-memory (mmap del -shm) que es POCO
        # CONFIABLE en volúmenes Docker/overlay → distintas conexiones veían estados distintos (jobs y
        # iolog "apareciendo/desapareciendo"). DELETE es lento-pero-consistente. Al pasar de WAL→DELETE,
        # SQLite hace checkpoint del -wal automáticamente (no se pierde data).
        c.execute("PRAGMA journal_mode=DELETE")
        c.execute("PRAGMA synchronous=FULL")     # durabilidad (no perder writes en un corte)
    except Exception:
        pass
    return c


def init(force: bool = False) -> None:
    """Crea/migra el schema. Idempotente y SOLO la primera vez por proceso (el flag evita re-correr
    el executescript en cada operación, que hacía el backfill lentísimo y lockeaba la DB)."""
    global _INITED
    if _INITED and not force:
        return
    with _conn() as c:
        c.executescript(SCHEMA)
        cols = {r["name"] for r in c.execute("PRAGMA table_info(jobs)").fetchall()}
        for col, decl in _JOB_METRIC_COLS:
            if col not in cols:
                c.execute(f"ALTER TABLE jobs ADD COLUMN {col} {decl}")
        # migración suave: columnas de re-test/verificación en findings
        fcols = {r["name"] for r in c.execute("PRAGMA table_info(findings)").fetchall()}
        for col, decl in (("retested_ts", "REAL"), ("retest_note", "TEXT")):
            if col not in fcols:
                c.execute(f"ALTER TABLE findings ADD COLUMN {col} {decl}")
        # migracion suave: columnas de orquestacion/UI en plan_steps (Fase 2)
        pcols = {r["name"] for r in c.execute("PRAGMA table_info(plan_steps)").fetchall()}
        for col, decl in (("job_id", "TEXT"), ("started_ts", "REAL"), ("ended_ts", "REAL"),
                          ("created_by", "TEXT"), ("pool_session_id", "TEXT")):
            if col not in pcols:
                c.execute(f"ALTER TABLE plan_steps ADD COLUMN {col} {decl}")
        c.execute("CREATE INDEX IF NOT EXISTS ix_plan_eng_status ON plan_steps(engagement,status)")
    _INITED = True


# ---------------- findings ----------------
def add_finding(engagement: str, severity: str, vuln_class: str, title: str,
                asset: str, reproduce: str, fix: str, evidence: str = "") -> int:
    init()
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO findings(engagement,ts,severity,vuln_class,title,asset,reproduce,fix,evidence)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (engagement, time.time(), severity, vuln_class, title, asset, reproduce, fix, evidence),
        )
        return int(cur.lastrowid)


def delete_finding(fid: int) -> dict[str, Any]:
    """Borra un finding (para retractar uno que resultó falso). Devuelve el que borró."""
    init()
    with _conn() as c:
        row = c.execute("SELECT id,engagement,title FROM findings WHERE id=?", (fid,)).fetchone()
        c.execute("DELETE FROM findings WHERE id=?", (fid,))
        return dict(row) if row else {}


def find_findings_by_title(engagement: str, title: str) -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        rows = c.execute("SELECT id,title,severity FROM findings WHERE engagement=? AND title LIKE ?",
                         (engagement, f"%{title}%")).fetchall()
        return [dict(r) for r in rows]


def get_finding(fid: int) -> dict[str, Any] | None:
    """Un finding por id (para chequear a qué engagement/usuario pertenece antes de borrarlo)."""
    init()
    with _conn() as c:
        row = c.execute("SELECT * FROM findings WHERE id=?", (int(fid),)).fetchone()
        return dict(row) if row else None


def set_finding_status(fid: int, status: str, note: str = "") -> dict[str, Any] | None:
    """Actualiza el estado de un finding tras un RE-TEST (open|fixed|inconclusive) + nota y timestamp.
    Devuelve el finding actualizado (o None si no existe). Idempotente."""
    init()
    st = (status or "").strip().lower()
    if st not in ("open", "fixed", "inconclusive", "still_vulnerable"):
        st = "open"
    if st == "still_vulnerable":
        st = "open"                       # normalizamos: sigue explotable = open
    with _conn() as c:
        c.execute("UPDATE findings SET status=?, retest_note=?, retested_ts=? WHERE id=?",
                  (st, (note or "")[:2000], time.time(), int(fid)))
        row = c.execute("SELECT * FROM findings WHERE id=?", (int(fid),)).fetchone()
        return dict(row) if row else None


def update_finding_evidence(fid: int, evidence: str) -> None:
    """Actualiza el campo evidence de un finding (append de referencias de evidencia)."""
    init()
    with _conn() as c:
        c.execute("UPDATE findings SET evidence=? WHERE id=?",
                  ((evidence or "")[:50000], int(fid)))


# ---------------- flows (recibos: request/response reales atados a un finding) ----------------
def record_flow(engagement: str, method: str, url: str, request: str = "",
                response: str = "", status: int = 0, finding_id: int = 0) -> int:
    """Guarda un flujo HTTP real (request + response) como RECIBO. Devuelve el flow_id."""
    init()
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO flows(engagement,ts,finding_id,method,url,status,request,response)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (engagement, time.time(), int(finding_id or 0), (method or "")[:16],
             (url or "")[:2048], int(status or 0), (request or "")[:200000],
             (response or "")[:200000]),
        )
        return int(cur.lastrowid)


def link_flow_to_finding(flow_id: int, finding_id: int) -> None:
    """Ata un flow existente a un finding (el recibo del hallazgo)."""
    init()
    with _conn() as c:
        c.execute("UPDATE flows SET finding_id=? WHERE id=?", (int(finding_id), int(flow_id)))


def get_flow(flow_id: int) -> dict[str, Any] | None:
    init()
    with _conn() as c:
        row = c.execute("SELECT * FROM flows WHERE id=?", (int(flow_id),)).fetchone()
        return dict(row) if row else None


def list_flows(engagement: str | None = None, finding_id: int | None = None,
               limit: int = 200) -> list[dict[str, Any]]:
    """Lista flows (recibos). Filtra por engagement y/o finding_id. Trunca los cuerpos en el listado."""
    init()
    with _conn() as c:
        q = ("SELECT id,engagement,ts,finding_id,method,url,status,"
             "substr(request,1,200) AS request_preview,"
             "substr(response,1,200) AS response_preview FROM flows")
        conds: list[str] = []
        args: list[Any] = []
        if engagement:
            conds.append("engagement=?")
            args.append(engagement)
        if finding_id is not None:
            conds.append("finding_id=?")
            args.append(int(finding_id))
        if conds:
            q += " WHERE " + " AND ".join(conds)
        q += " ORDER BY id DESC LIMIT ?"
        args.append(int(limit))
        return [dict(r) for r in c.execute(q, args).fetchall()]


def list_flows_full(engagement: str, body_cap: int | None = None,
                    limit: int = 2000) -> list[dict[str, Any]]:
    """Flows del engagement CON request/response, en orden cronologico (para el informe de campaña).
    `body_cap` recorta los cuerpos EN SQL (no carga 200KB x N en memoria); `request_len`/`response_len`
    traen el largo original para poder avisar cuanto se omitio."""
    init()
    cap = int(body_cap) if body_cap else 1_000_000_000
    with _conn() as c:
        rows = c.execute(
            "SELECT id,engagement,ts,finding_id,method,url,status,"
            " substr(request,1,?) AS request, length(request) AS request_len,"
            " substr(response,1,?) AS response, length(response) AS response_len"
            " FROM flows WHERE engagement=? ORDER BY id ASC LIMIT ?",
            (cap, cap, engagement, int(limit))).fetchall()
        return [dict(r) for r in rows]


# -------- plan_steps (orquestacion: planner persistente + cola de intenciones) --------
def _sqlite_retry(fn, tries: int = 8):
    """Reintenta una escritura ante 'database is locked' (varios workers concurrentes)."""
    for i in range(tries):
        try:
            return fn()
        except sqlite3.OperationalError as e:
            if "lock" not in str(e).lower() or i >= tries - 1:
                raise
            time.sleep(0.03 * (i + 1))


def plan_add(engagement: str, intent: str, agent: str = "", target: str = "",
             priority: int = 0, created_by: str = "agent") -> int:
    """Agrega un paso (intencion) al plan persistente. Devuelve el step_id.
    created_by: 'agent' (la tool MCP, default) u 'operator' (alta manual desde la UI)."""
    init()
    now = time.time()
    cb = "operator" if str(created_by or "").lower() == "operator" else "agent"
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO plan_steps(engagement,ts,intent,agent,target,priority,status,updated_ts,created_by)"
            " VALUES(?,?,?,?,?,?, 'pending', ?, ?)",
            (engagement, now, (intent or "")[:4000], (agent or "")[:64],
             (target or "")[:1024], int(priority or 0), now, cb),
        )
        return int(cur.lastrowid)


def plan_claim(engagement: str, worker: str = "worker") -> dict[str, Any] | None:
    """Toma ATOMICAMENTE el proximo paso pendiente (mayor prioridad primero). None si no hay.

    Atomico: un solo UPDATE ... RETURNING -> dos workers nunca agarran el mismo paso."""
    init()

    def _do() -> dict[str, Any] | None:
        with _conn() as c:
            cur = c.execute(
                "UPDATE plan_steps SET status='in_progress', worker=?, updated_ts=?"
                " WHERE id=(SELECT id FROM plan_steps WHERE engagement=? AND status='pending'"
                " ORDER BY priority DESC, id ASC LIMIT 1)"
                " RETURNING id,intent,agent,target,priority",
                ((worker or "worker")[:64], time.time(), engagement),
            )
            row = cur.fetchone()
            return dict(row) if row else None

    return _sqlite_retry(_do)


def plan_complete(step_id: int, result: str = "", status: str = "done") -> None:
    """Cierra un paso: done | failed (con un resumen que otros workers leen)."""
    st = status if status in ("done", "failed", "pending", "in_progress") else "done"
    init()

    def _do() -> None:
        now = time.time()
        with _conn() as c:
            if st in ("done", "failed"):
                c.execute("UPDATE plan_steps SET status=?, result=?, updated_ts=?, ended_ts=? WHERE id=?",
                          (st, (result or "")[:8000], now, now, int(step_id)))
            else:
                c.execute("UPDATE plan_steps SET status=?, result=?, updated_ts=? WHERE id=?",
                          (st, (result or "")[:8000], now, int(step_id)))

    _sqlite_retry(_do)


def plan_requeue(step_id: int) -> None:
    """Devuelve un paso a 'pending' (p.ej. si no habia una cuenta del pool disponible para lanzarlo)."""
    init()

    def _do() -> None:
        with _conn() as c:
            c.execute("UPDATE plan_steps SET status='pending', worker=NULL, updated_ts=? WHERE id=?",
                      (time.time(), int(step_id)))

    _sqlite_retry(_do)


def plan_list(engagement: str, status: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
    """Lista los pasos del plan (todos, o por estado), ordenados por prioridad."""
    init()
    with _conn() as c:
        if status:
            rows = c.execute(
                "SELECT * FROM plan_steps WHERE engagement=? AND status=?"
                " ORDER BY priority DESC, id ASC LIMIT ?",
                (engagement, status, int(limit))).fetchall()
        else:
            rows = c.execute(
                "SELECT * FROM plan_steps WHERE engagement=?"
                " ORDER BY priority DESC, id ASC LIMIT ?",
                (engagement, int(limit))).fetchall()
        return [dict(r) for r in rows]


def plan_summary(engagement: str) -> dict[str, int]:
    """Conteo de pasos por estado (pending/in_progress/done/failed)."""
    init()
    with _conn() as c:
        rows = c.execute(
            "SELECT status, COUNT(*) AS n FROM plan_steps WHERE engagement=? GROUP BY status",
            (engagement,)).fetchall()
        return {r["status"]: int(r["n"]) for r in rows}


def plan_mark_started(step_id: int, job_id: str, worker: str = "",
                      pool_session_id: str | None = None) -> None:
    """Marca que un paso EMPEZO a ejecutarse: guarda job_id, worker (slot) y started_ts."""
    init()

    def _do() -> None:
        now = time.time()
        with _conn() as c:
            c.execute("UPDATE plan_steps SET job_id=?, worker=?, pool_session_id=?, started_ts=?,"
                      " updated_ts=? WHERE id=?",
                      ((job_id or "")[:128], (worker or "")[:64], (pool_session_id or None),
                       now, now, int(step_id)))

    _sqlite_retry(_do)


def plan_get(step_id: int) -> dict[str, Any] | None:
    """Un paso del plan por id (para chequear engagement/estado antes de actuar)."""
    init()
    with _conn() as c:
        row = c.execute("SELECT * FROM plan_steps WHERE id=?", (int(step_id),)).fetchone()
        return dict(row) if row else None


def plan_delete(step_id: int) -> dict[str, Any]:
    """Borra un paso del plan SOLO si no esta in_progress. Devuelve {ok, reason?}."""
    init()
    with _conn() as c:
        row = c.execute("SELECT id,status FROM plan_steps WHERE id=?", (int(step_id),)).fetchone()
        if not row:
            return {"ok": False, "reason": "no existe"}
        if row["status"] == "in_progress":
            return {"ok": False, "reason": "in_progress"}
        c.execute("DELETE FROM plan_steps WHERE id=?", (int(step_id),))
        return {"ok": True, "id": int(step_id)}


def plan_recover_orphans(engagement: str, alive_job_ids) -> int:
    """Pasa a 'failed' los pasos in_progress cuyo job ya no esta vivo (reinicio del servicio).
    Devuelve cuantos recupero."""
    init()
    alive = set(alive_job_ids or [])

    def _do() -> int:
        now = time.time()
        with _conn() as c:
            rows = c.execute("SELECT id,job_id FROM plan_steps WHERE engagement=? AND status='in_progress'",
                             (engagement,)).fetchall()
            n = 0
            for r in rows:
                if (r["job_id"] or "") not in alive:
                    c.execute("UPDATE plan_steps SET status='failed', result=?, updated_ts=?, ended_ts=?"
                              " WHERE id=?",
                              ("interrumpido (reinicio del servicio)", now, now, int(r["id"])))
                    n += 1
            return n

    return _sqlite_retry(_do) or 0


def plan_recover_all_orphans() -> int:
    """Al ARRANCAR el proceso: todo paso in_progress es huerfano (el bridge se reinicio y sus jobs no
    existen, tengan job_id o no). Los pasa a failed. Devuelve cuantos. Se corre UNA vez en el startup,
    nunca en una lectura de estado (evita marcar como huerfano un paso que recien se reclamo)."""
    init()

    def _do() -> int:
        now = time.time()
        with _conn() as c:
            rows = c.execute("SELECT id FROM plan_steps WHERE status='in_progress'").fetchall()
            for r in rows:
                c.execute("UPDATE plan_steps SET status='failed', result=?, updated_ts=?, ended_ts=?"
                          " WHERE id=?",
                          ("interrumpido (reinicio del servicio)", now, now, int(r["id"])))
            return len(rows)

    return _sqlite_retry(_do) or 0


def flow_counts(engagement: str) -> dict[int, int]:
    """Cuenta flows (recibos) por finding_id en un engagement (solo finding_id>0). Para el badge de la UI."""
    init()
    with _conn() as c:
        rows = c.execute("SELECT finding_id, COUNT(*) AS n FROM flows"
                         " WHERE engagement=? AND finding_id>0 GROUP BY finding_id",
                         (engagement,)).fetchall()
        return {int(r["finding_id"]): int(r["n"]) for r in rows}


def list_findings(engagement: str | None = None, limit: int = 200,
                  prefix: str | None = None) -> list[dict[str, Any]]:
    """Findings de un engagement (exacto), o de un usuario (prefix 'u{id}-'), o todos (None)."""
    init()
    with _conn() as c:
        if engagement:
            rows = c.execute("SELECT * FROM findings WHERE engagement=? ORDER BY id DESC LIMIT ?",
                             (engagement, limit)).fetchall()
        elif prefix:
            rows = c.execute("SELECT * FROM findings WHERE engagement LIKE ? ORDER BY id DESC LIMIT ?",
                             (prefix + "%", limit)).fetchall()
        else:
            rows = c.execute("SELECT * FROM findings ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


# ---------------- tools (forge registry) ----------------
def upsert_tool(name: str, lang: str, description: str, tags: str, path: str) -> int:
    init()
    with _conn() as c:
        c.execute(
            "INSERT INTO tools(name,lang,description,tags,path,created_ts,uses) VALUES(?,?,?,?,?,?,0)"
            " ON CONFLICT(name) DO UPDATE SET lang=excluded.lang, description=excluded.description,"
            " tags=excluded.tags, path=excluded.path",
            (name, lang, description, tags, path, time.time()),
        )
        row = c.execute("SELECT id FROM tools WHERE name=?", (name,)).fetchone()
        return int(row["id"])


def bump_tool(name: str) -> None:
    init()
    with _conn() as c:
        c.execute("UPDATE tools SET uses = uses + 1 WHERE name=?", (name,))


def list_tools(limit: int = 200) -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        rows = c.execute("SELECT * FROM tools ORDER BY uses DESC, id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def get_tool(name: str) -> dict[str, Any] | None:
    init()
    with _conn() as c:
        row = c.execute("SELECT * FROM tools WHERE name=?", (name,)).fetchone()
        return dict(row) if row else None


# ---------------- conversation / rolling summary ----------------
def add_turn(engagement: str, role: str, text: str) -> None:
    init()
    with _conn() as c:
        c.execute("INSERT INTO turns(engagement,ts,role,text) VALUES(?,?,?,?)",
                  (engagement, time.time(), role, text))


def recent_turns(engagement: str, limit: int = 8) -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        rows = c.execute("SELECT role,text,ts FROM turns WHERE engagement=? AND role IN ('user','assistant')"
                         " ORDER BY id DESC LIMIT ?", (engagement, limit)).fetchall()
        return [dict(r) for r in reversed(rows)]


def add_digest(engagement: str, text: str) -> None:
    """Digest de UN turno (computado una sola vez; NO se re-comprime nunca → sin degradación)."""
    add_turn(engagement, "digest", text)


def recent_digests(engagement: str, limit: int = 8) -> list[str]:
    init()
    with _conn() as c:
        rows = c.execute("SELECT text FROM turns WHERE engagement=? AND role='digest'"
                         " ORDER BY id DESC LIMIT ?", (engagement, limit)).fetchall()
        return [r["text"] for r in reversed(rows)]


def get_summary(engagement: str) -> str:
    init()
    with _conn() as c:
        row = c.execute("SELECT rolling FROM summary WHERE engagement=?", (engagement,)).fetchone()
        return row["rolling"] if row and row["rolling"] else ""


def set_summary(engagement: str, rolling: str) -> None:
    init()
    with _conn() as c:
        c.execute("INSERT INTO summary(engagement,rolling,updated_ts) VALUES(?,?,?)"
                  " ON CONFLICT(engagement) DO UPDATE SET rolling=excluded.rolling,"
                  " updated_ts=excluded.updated_ts",
                  (engagement, rolling, time.time()))


# ---------------- recon KB (mapa del objetivo — se reutiliza entre ataques) ----------------
def add_recon(engagement: str, kind: str, key: str, value: str) -> None:
    """Guarda/actualiza un hecho de recon (endpoint/auth/tech/surface/note). Upsert por (eng,kind,key)."""
    init()
    with _conn() as c:
        c.execute("INSERT INTO recon(engagement,kind,key,value,ts) VALUES(?,?,?,?,?)"
                  " ON CONFLICT(engagement,kind,key) DO UPDATE SET value=excluded.value, ts=excluded.ts",
                  (engagement, (kind or "note")[:32], (key or "")[:200], (value or "")[:2000], time.time()))


def get_recon(engagement: str, limit: int = 500) -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        rows = c.execute("SELECT kind,key,value,ts FROM recon WHERE engagement=?"
                         " ORDER BY kind, ts DESC LIMIT ?", (engagement, limit)).fetchall()
        return [dict(r) for r in rows]


def recon_count(engagement: str) -> int:
    init()
    with _conn() as c:
        return int(c.execute("SELECT COUNT(*) AS n FROM recon WHERE engagement=?",
                             (engagement,)).fetchone()["n"])


# ---------------- cache de resultados de tools (evita re-correr scans caros) ----------------
def cache_put(engagement: str, key: str, value: str, ttl_s: float = 21600) -> None:
    init()
    with _conn() as c:
        c.execute("INSERT INTO cache(engagement,key,value,expires) VALUES(?,?,?,?)"
                  " ON CONFLICT(engagement,key) DO UPDATE SET value=excluded.value, expires=excluded.expires",
                  (engagement, key[:300], (value or "")[:60000], time.time() + ttl_s))


def cache_get(engagement: str, key: str) -> str | None:
    init()
    with _conn() as c:
        row = c.execute("SELECT value,expires FROM cache WHERE engagement=? AND key=?",
                        (engagement, key[:300])).fetchone()
        if not row:
            return None
        if float(row["expires"] or 0) < time.time():
            c.execute("DELETE FROM cache WHERE engagement=? AND key=?", (engagement, key[:300]))
            return None
        return row["value"]


# ---------------- vulndb (tech+version -> exploit conocido; RAG-searchable) ----------------
def add_vuln(tech: str, version: str, title: str, howto: str, ref: str = "", cve: str = "") -> int:
    init()
    with _conn() as c:
        cur = c.execute("INSERT INTO vulndb(tech,version,cve,title,howto,ref,ts) VALUES(?,?,?,?,?,?,?)",
                        ((tech or "").lower()[:80], (version or "")[:40], cve[:40], title[:300],
                         howto[:4000], ref[:300], time.time()))
        return int(cur.lastrowid)


def find_vuln(tech: str, version: str = "") -> list[dict[str, Any]]:
    """Match por tech (LIKE) y, si se da versión, por prefijo/contains de versión."""
    init()
    t = f"%{(tech or '').lower().strip()}%"
    with _conn() as c:
        rows = c.execute("SELECT tech,version,cve,title,howto,ref FROM vulndb WHERE tech LIKE ?"
                         " ORDER BY ts DESC LIMIT 50", (t,)).fetchall()
    out = []
    v = (version or "").strip()
    for r in rows:
        rv = (r["version"] or "").strip()
        if v and rv and (v not in rv and rv not in v and not v.startswith(rv) and not rv.startswith(v)):
            continue
        out.append(dict(r))
    return out


# ---------------- patterns ----------------
def add_pattern(vuln_class: str, title: str, detail: str) -> int:
    init()
    with _conn() as c:
        cur = c.execute("INSERT INTO patterns(ts,vuln_class,title,detail) VALUES(?,?,?,?)",
                        (time.time(), vuln_class, title, detail))
        return int(cur.lastrowid)


# ---------------- jobs (sesion por engagement) ----------------
def add_job(job_id: str, engagement: str, prompt: str, model: str = "") -> None:
    init()
    with _conn() as c:
        c.execute("INSERT OR REPLACE INTO jobs(job_id,engagement,ts,prompt,status,model)"
                  " VALUES(?,?,?,?,?,?)",
                  (job_id, engagement, time.time(), prompt, "running", model))


def update_job_metrics(job_id: str, **m) -> None:
    """Actualiza métricas del job (costo, duración, turnos, tokens, tools). Ignora None."""
    init()
    allowed = {"status", "cost_usd", "duration_ms", "num_turns", "in_tokens", "out_tokens",
               "cache_read", "cache_creation", "num_tools", "model"}
    fields = {k: v for k, v in m.items() if k in allowed and v is not None}
    if not fields:
        return
    with _conn() as c:
        sets = ", ".join(f"{k}=?" for k in fields)
        c.execute(f"UPDATE jobs SET {sets} WHERE job_id=?", (*fields.values(), job_id))


def all_jobs() -> list[dict[str, Any]]:
    """Todos los jobs (de RedTeamAI) con sus métricas, para las estadísticas."""
    init()
    with _conn() as c:
        rows = c.execute("SELECT * FROM jobs ORDER BY ts ASC").fetchall()
        return [dict(r) for r in rows]


def set_job_status(job_id: str, status: str) -> None:
    init()
    with _conn() as c:
        c.execute("UPDATE jobs SET status=? WHERE job_id=?", (status, job_id))


def list_jobs(engagement: str, limit: int = 12) -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        rows = c.execute("SELECT job_id,engagement,ts,prompt,status FROM jobs"
                         " WHERE engagement=? ORDER BY ts ASC LIMIT ?",
                         (engagement, limit)).fetchall()
        return [dict(r) for r in rows]


def list_jobs_detail(engagement: str, limit: int = 1000) -> list[dict[str, Any]]:
    """Jobs del engagement con duracion/turnos/tools (SIN costos), en orden cronologico. Para el informe."""
    init()
    with _conn() as c:
        rows = c.execute("SELECT job_id,ts,status,model,duration_ms,num_turns,num_tools FROM jobs"
                         " WHERE engagement=? ORDER BY ts ASC LIMIT ?",
                         (engagement, int(limit))).fetchall()
        return [dict(r) for r in rows]


def running_job(engagement: str) -> str | None:
    init()
    with _conn() as c:
        row = c.execute("SELECT job_id FROM jobs WHERE engagement=? AND status='running'"
                        " ORDER BY ts DESC LIMIT 1", (engagement,)).fetchone()
        return row["job_id"] if row else None


def stats() -> dict[str, int]:
    init()
    with _conn() as c:
        def n(t):
            return int(c.execute(f"SELECT COUNT(*) AS n FROM {t}").fetchone()["n"])
        return {"findings": n("findings"), "tools": n("tools"),
                "turns": n("turns"), "patterns": n("patterns")}


# ---------------- iolog (captura fina: cada mensaje/tool/llamada a ollama) ----------------
_IOLOG_CAP = 200_000   # tope por fila (para no reventar la DB con outputs gigantes)


def _approx_tokens(n_chars: int) -> int:
    return int((n_chars or 0) / 4)   # heurística ~4 chars/token cuando no hay conteo real


def log_io(source: str, direction: str, channel: str = "", *, job_id: str | None = None,
           engagement: str | None = None, model: str | None = None, detail: str = "",
           content: str = "", approx_tokens: int | None = None, duration_ms: int | None = None,
           is_error: bool = False, turn_idx: int | None = None) -> int:
    """Registra UNA unidad de I/O (entrada o salida de claude/ollama/tool). Append-only.
    Es el grano fino que permite después: bucles, dónde se van los tokens, demoras, errores."""
    init()
    content = content or ""
    n_chars = len(content)
    if n_chars > _IOLOG_CAP:
        content = content[:_IOLOG_CAP] + "…[+%d]" % (n_chars - _IOLOG_CAP)
    at = approx_tokens if approx_tokens is not None else _approx_tokens(n_chars)
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO iolog(ts,job_id,engagement,source,direction,channel,model,detail,content,"
            "n_chars,approx_tokens,duration_ms,is_error,turn_idx) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), job_id, engagement, source, direction, (channel or "")[:64], model,
             (detail or "")[:400], content, n_chars, at, duration_ms, 1 if is_error else 0, turn_idx))
        return int(cur.lastrowid)


def _iolog_tuple(r: dict[str, Any]) -> tuple:
    content = r.get("content") or ""
    n_chars = len(content)
    if n_chars > _IOLOG_CAP:
        content = content[:_IOLOG_CAP] + "…[+%d]" % (n_chars - _IOLOG_CAP)
    at = r.get("approx_tokens")
    if at is None:
        at = _approx_tokens(n_chars)
    return (time.time(), r.get("job_id"), r.get("engagement"), r.get("source"), r.get("direction"),
            (r.get("channel") or "")[:64], r.get("model"), (r.get("detail") or "")[:400], content,
            n_chars, at, r.get("duration_ms"), 1 if r.get("is_error") else 0, r.get("turn_idx"))


def log_io_bulk(rows: list[dict[str, Any]]) -> int:
    """Inserta MUCHAS filas de iolog en UNA sola transacción (para el ingest de un job). Rápido y
    con lock mínimo."""
    if not rows:
        return 0
    init()
    payload = [_iolog_tuple(r) for r in rows]
    with _conn() as c:
        c.executemany(
            "INSERT INTO iolog(ts,job_id,engagement,source,direction,channel,model,detail,content,"
            "n_chars,approx_tokens,duration_ms,is_error,turn_idx) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            payload)
    return len(payload)


def iolog_is_done(job_id: str) -> bool:
    init()
    with _conn() as c:
        return c.execute("SELECT 1 FROM iolog_done WHERE job_id=?", (job_id,)).fetchone() is not None


def iolog_mark_done(job_id: str) -> None:
    init()
    with _conn() as c:
        c.execute("INSERT OR REPLACE INTO iolog_done(job_id,ts) VALUES(?,?)", (job_id, time.time()))


def iolog_rows(engagement: str | None = None, source: str | None = None,
               with_content: bool = False, limit: int = 100_000) -> list[dict[str, Any]]:
    """Filas de iolog (por defecto SIN content para no cargar megabytes; pedir with_content si hace falta)."""
    init()
    cols = ("id,ts,job_id,engagement,source,direction,channel,model,detail,"
            "n_chars,approx_tokens,duration_ms,is_error,turn_idx")
    if with_content:
        cols += ",content"
    q = f"SELECT {cols} FROM iolog"
    conds, args = [], []
    if engagement:
        conds.append("engagement=?"); args.append(engagement)
    if source:
        conds.append("source=?"); args.append(source)
    if conds:
        q += " WHERE " + " AND ".join(conds)
    q += " ORDER BY id ASC LIMIT ?"; args.append(limit)
    with _conn() as c:
        return [dict(r) for r in c.execute(q, args).fetchall()]


def iolog_for_job(job_id: str, with_content: bool = True) -> list[dict[str, Any]]:
    """Todas las filas de iolog de UN job, en orden (para normalizar a obs_events)."""
    init()
    cols = ("id,ts,job_id,engagement,source,direction,channel,model,detail,"
            "n_chars,approx_tokens,duration_ms,is_error,turn_idx")
    if with_content:
        cols += ",content"
    with _conn() as c:
        return [dict(r) for r in c.execute(
            f"SELECT {cols} FROM iolog WHERE job_id=? ORDER BY id", (job_id,)).fetchall()]


def iolog_stats() -> dict[str, Any]:
    init()
    with _conn() as c:
        n = int(c.execute("SELECT COUNT(*) AS n FROM iolog").fetchone()["n"])
        jobs = int(c.execute("SELECT COUNT(*) AS n FROM iolog_done").fetchone()["n"])
        return {"rows": n, "jobs_ingested": jobs}


def iolog_redundancy(engagement: str | None = None, min_repeat: int = 3,
                     limit: int = 30, min_len: int = 40,
                     prefix: str | None = None) -> list[dict[str, Any]]:
    """Salidas de tool IDÉNTICAS repetidas ≥ min_repeat (mismo canal + mismos ~180 primeros chars).
    Es el bucle 'real' que la repetición de comandos no siempre ve (ej: el mismo bloqueo de RoE 13×).
    `min_len` filtra salidas TRIVIALES (status codes, '(no output)', 'No matches') que muchos comandos
    distintos producen y NO son un bucle real ni queman contexto. `prefix` ('u{id}-') aísla por usuario.
    Agrupado en SQLite (no carga a Python)."""
    init()
    args: list[Any] = [min_len]
    eng_sql = ""
    if engagement:
        eng_sql = " AND engagement=?"
        args.append(engagement)
    elif prefix:
        eng_sql = " AND engagement LIKE ?"
        args.append(prefix + "%")
    args += [min_repeat, limit]
    with _conn() as c:
        rows = c.execute(
            "SELECT channel, substr(content,1,180) AS head, COUNT(*) AS n,"
            " COUNT(DISTINCT job_id) AS jobs FROM iolog"
            " WHERE source='tool' AND direction='out' AND length(trim(content))>=?" + eng_sql +
            " GROUP BY channel, head HAVING n>=? ORDER BY n DESC LIMIT ?", args).fetchall()
        return [dict(r) for r in rows]


# ---------------- benchmark (corridas + historial + changelog) ----------------
def bench_add_run(label: str, changelog: str, suite: str, mode: str, config_json: str,
                  n_tasks: int, n_pass: int, cost_usd: float, duration_s: float,
                  in_tokens: int, out_tokens: int, total_tokens: int, num_tools: int,
                  detail_json: str) -> int:
    init()
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO bench_runs(ts,label,changelog,suite,mode,config_json,n_tasks,n_pass,"
            "cost_usd,duration_s,in_tokens,out_tokens,total_tokens,num_tools,detail_json)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), label, changelog, suite, mode, config_json, n_tasks, n_pass,
             cost_usd, duration_s, in_tokens, out_tokens, total_tokens, num_tools, detail_json))
        return int(cur.lastrowid)


def bench_runs_list(limit: int = 100) -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        rows = c.execute("SELECT id,ts,label,changelog,suite,mode,n_tasks,n_pass,cost_usd,"
                         "duration_s,in_tokens,out_tokens,total_tokens,num_tools,config_json,detail_json"
                         " FROM bench_runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def bench_run_get(run_id: int) -> dict[str, Any] | None:
    init()
    with _conn() as c:
        row = c.execute("SELECT * FROM bench_runs WHERE id=?", (run_id,)).fetchone()
        return dict(row) if row else None


def bench_run_delete(run_id: int) -> None:
    init()
    with _conn() as c:
        c.execute("DELETE FROM bench_runs WHERE id=?", (run_id,))


# ---------------- dedup (deduplicación de findings duplicados) ----------------
def _title_norm(t: str) -> str:
    """Normaliza un título para comparación fuzzy: minúsculas, quita puntuación, colapsa espacios."""
    import re
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9 ]", "", (t or "").lower())).strip()


def _titles_similar(a: str, b: str, threshold: float = 0.55) -> bool:
    """Similitud por overlap de tokens (Jaccard). Rápido, sin deps externas."""
    ta = set(_title_norm(a).split())
    tb = set(_title_norm(b).split())
    if not ta or not tb:
        return False
    inter = ta & tb
    union = ta | tb
    return (len(inter) / len(union)) >= threshold


def dedup_findings(engagement: str, dry_run: bool = True) -> dict[str, Any]:
    """Detecta findings duplicados dentro de un engagement.

    Criterio: mismo vuln_class + mismo asset + título similar (Jaccard ≥ 0.65).
    Si dry_run=True solo reporta; si False, borra los duplicados (conserva el primero).

    Retorna: {"groups": [...], "total_dupes": N, "deleted_ids": [...]}
    """
    init()
    findings = list_findings(engagement, limit=500)
    # Agrupar por (vuln_class_norm, asset_norm)
    buckets: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for f in findings:
        key = ((f.get("vuln_class") or "").lower().strip(),
               (f.get("asset") or "").lower().strip())
        buckets.setdefault(key, []).append(f)

    groups: list[dict[str, Any]] = []
    to_delete: list[int] = []

    for (vc, asset), items in buckets.items():
        if len(items) < 2:
            continue
        # Dentro de cada bucket, agrupar por similitud de título
        used = set()
        for i, a in enumerate(items):
            if i in used:
                continue
            cluster = [a]
            for j in range(i + 1, len(items)):
                if j in used:
                    continue
                if _titles_similar(a.get("title", ""), items[j].get("title", "")):
                    cluster.append(items[j])
                    used.add(j)
            if len(cluster) >= 2:
                # Conservar el primero (id más bajo = más viejo), marcar los demás como dupes
                cluster.sort(key=lambda x: x["id"])
                keep = cluster[0]
                dupes = cluster[1:]
                groups.append({
                    "vuln_class": vc, "asset": asset,
                    "keep_id": keep["id"], "keep_title": keep.get("title", ""),
                    "dupe_ids": [d["id"] for d in dupes],
                    "dupe_titles": [d.get("title", "") for d in dupes],
                })
                to_delete.extend(d["id"] for d in dupes)

    deleted: list[int] = []
    if not dry_run and to_delete:
        with _conn() as c:
            for fid in to_delete:
                c.execute("DELETE FROM findings WHERE id=?", (fid,))
                deleted.append(fid)

    return {"groups": groups, "total_dupes": len(to_delete), "deleted_ids": deleted,
            "dry_run": dry_run}
