"""store.py — Persistencia del AI Quality Center (misma redteamai.db, aislada por tenant).

Tablas:
  obs_events   → eventos normalizados (event_type/trace_id/tenant), contenido REDACTADO.
  evaluations  → resultados de evaluadores (capa/categoría/severidad/score/confianza/evidencia) +
                 columnas de human-review ya preparadas.

Diseño pensado para VOLUMEN: índices por (tenant, ts), trace_id, conversación, tipo, categoría,
severidad. Capa de acceso agnóstica (solo SQL estándar + params) → migrable a Postgres sin reescribir
la lógica. TODO parametrizado y scopeado por tenant.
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
CREATE TABLE IF NOT EXISTS obs_events (
  event_id     TEXT PRIMARY KEY,
  ts           REAL NOT NULL,
  tenant       INTEGER,
  conversation TEXT,                 -- engagement (nombre visible)
  trace_id     TEXT,                 -- job_id (una ejecución de ataque)
  turn_idx     INTEGER,
  event_type   TEXT NOT NULL,        -- user_message|agent_message|llm_request|llm_response|
                                     -- tool_call|tool_result|tool_error|finding_created|conversation_finished
  source       TEXT,                 -- claude|tool|ollama|system
  tool_name    TEXT,
  status       TEXT,
  duration_ms  INTEGER,
  tokens       INTEGER,
  cost_usd     REAL,
  is_error     INTEGER DEFAULT 0,
  content      TEXT,                 -- REDACTADO
  metadata     TEXT                  -- json
);
CREATE INDEX IF NOT EXISTS ix_obs_tenant_ts ON obs_events(tenant, ts);
CREATE INDEX IF NOT EXISTS ix_obs_trace     ON obs_events(trace_id);
CREATE INDEX IF NOT EXISTS ix_obs_conv      ON obs_events(tenant, conversation);
CREATE INDEX IF NOT EXISTS ix_obs_type      ON obs_events(event_type);

CREATE TABLE IF NOT EXISTS evaluations (
  eval_id           TEXT PRIMARY KEY,
  ts                REAL NOT NULL,
  tenant            INTEGER,
  conversation      TEXT,
  trace_id          TEXT,
  layer             TEXT,            -- rule|heuristic|llm_judge|ground_truth
  evaluator         TEXT,
  evaluator_version TEXT,
  category          TEXT,            -- possible_hallucinated_action|tool_result_contradiction|exact_loop|...
  label             TEXT,            -- ok|problem|unknown
  severity          TEXT,            -- critical|high|medium|low|info
  score             REAL,
  confidence        REAL,
  reason            TEXT,
  evidence          TEXT,            -- json (event_ids, snippets) para drill-down
  status            TEXT DEFAULT 'ok', -- ok|failed
  failure_reason    TEXT,
  retry_count       INTEGER DEFAULT 0,
  -- human review (Fase 7 — columnas preparadas)
  human_label       TEXT,
  human_reviewer    TEXT,
  review_status     TEXT,
  review_comment    TEXT,
  reviewed_at       REAL
);
CREATE INDEX IF NOT EXISTS ix_eval_tenant_ts ON evaluations(tenant, ts);
CREATE INDEX IF NOT EXISTS ix_eval_trace     ON evaluations(trace_id);
CREATE INDEX IF NOT EXISTS ix_eval_cat       ON evaluations(category);
CREATE INDEX IF NOT EXISTS ix_eval_sev       ON evaluations(severity);
CREATE INDEX IF NOT EXISTS ix_eval_label     ON evaluations(label);

-- Fase 5: verdad de referencia (humana o dataset). Es la autoridad contra la que se mide P/R/F1.
CREATE TABLE IF NOT EXISTS ground_truth (
  gt_id     TEXT PRIMARY KEY,
  ts        REAL NOT NULL,
  tenant    INTEGER,
  trace_id  TEXT NOT NULL,
  category  TEXT NOT NULL,       -- misma taxonomía que evaluations.category (dimensión)
  gt_label  TEXT NOT NULL,       -- problem|ok
  dataset   TEXT DEFAULT 'default',
  source    TEXT,                -- human|review|import|seed
  author    TEXT,
  note      TEXT,
  UNIQUE(trace_id, category, dataset)
);
CREATE INDEX IF NOT EXISTS ix_gt_dataset ON ground_truth(dataset);
CREATE INDEX IF NOT EXISTS ix_gt_cat     ON ground_truth(category);

-- Fase 5: snapshots de métricas para regresión (comparar versiones de prompt/detector en el tiempo).
CREATE TABLE IF NOT EXISTS metric_snapshots (
  snap_id  TEXT PRIMARY KEY,
  ts       REAL NOT NULL,
  label    TEXT,
  dataset  TEXT,
  author   TEXT,
  metrics  TEXT                  -- json (resultado de metrics.compute)
);
CREATE INDEX IF NOT EXISTS ix_snap_ts ON metric_snapshots(ts);

-- Fase 8: historial de corridas de la suite de regresión (gate pass/fail sobre un dataset gold).
CREATE TABLE IF NOT EXISTS regression_runs (
  run_id       TEXT PRIMARY KEY,
  ts           REAL NOT NULL,
  dataset      TEXT,
  baseline_id  TEXT,
  passed       INTEGER,          -- 1/0
  regressed    INTEGER,          -- nº de grupos que empeoraron
  reprocessed  INTEGER,          -- 1 si re-corrió detectores antes de medir
  author       TEXT,
  summary      TEXT              -- json (filas por grupo)
);
CREATE INDEX IF NOT EXISTS ix_regrun_ts ON regression_runs(ts);

-- Fase 9: alertas (umbral + anomalía). Dedup por fingerprint mientras siguen 'active'.
CREATE TABLE IF NOT EXISTS alerts (
  alert_id     TEXT PRIMARY KEY,
  ts           REAL NOT NULL,
  kind         TEXT,             -- threshold|anomaly|regression
  category     TEXT,             -- problem_rate|tool_error_rate|judge_failure_rate|latency_p95|...
  severity     TEXT,             -- critical|high|medium|low|info
  metric       REAL,
  threshold    REAL,
  scope        TEXT,             -- 'global' | tool | model | grupo
  message      TEXT,
  fingerprint  TEXT,             -- kind|category|scope (dedup)
  status       TEXT DEFAULT 'active',   -- active|ack|resolved
  acked_by     TEXT,
  acked_at     REAL
);
CREATE INDEX IF NOT EXISTS ix_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS ix_alerts_fp     ON alerts(fingerprint);
"""

_INITED = False


def _conn() -> sqlite3.Connection:
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA busy_timeout=30000")
        c.execute("PRAGMA journal_mode=DELETE")   # confiable en volúmenes Docker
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


# ---------------- obs_events ----------------
_EVENT_COLS = ("event_id", "ts", "tenant", "conversation", "trace_id", "turn_idx", "event_type",
               "source", "tool_name", "status", "duration_ms", "tokens", "cost_usd", "is_error",
               "content", "metadata")


def delete_events_for_trace(trace_id: str) -> None:
    init()
    with _conn() as c:
        c.execute("DELETE FROM obs_events WHERE trace_id=?", (trace_id,))


def insert_events(rows: list[dict[str, Any]]) -> int:
    """Bulk insert de eventos normalizados (una transacción). rows = dicts con claves de _EVENT_COLS."""
    if not rows:
        return 0
    init()
    payload = []
    for r in rows:
        meta = r.get("metadata")
        payload.append(tuple(
            (json.dumps(meta, ensure_ascii=False) if k == "metadata" and not isinstance(meta, str)
             else r.get(k)) for k in _EVENT_COLS))
    ph = ",".join("?" * len(_EVENT_COLS))
    with _conn() as c:
        c.executemany(f"INSERT OR REPLACE INTO obs_events({','.join(_EVENT_COLS)}) VALUES({ph})", payload)
    return len(payload)


def events_for_trace(trace_id: str) -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM obs_events WHERE trace_id=? ORDER BY ts, rowid", (trace_id,)).fetchall()]


# ---------------- evaluations ----------------
def add_evaluation(tenant: int | None, conversation: str, trace_id: str, layer: str, evaluator: str,
                   evaluator_version: str, category: str, label: str, severity: str,
                   score: float | None, confidence: float | None, reason: str,
                   evidence: Any, status: str = "ok", failure_reason: str = "") -> str:
    import uuid
    init()
    eid = uuid.uuid4().hex
    ev = evidence if isinstance(evidence, str) else json.dumps(evidence or [], ensure_ascii=False)
    with _conn() as c:
        c.execute(
            "INSERT INTO evaluations(eval_id,ts,tenant,conversation,trace_id,layer,evaluator,"
            "evaluator_version,category,label,severity,score,confidence,reason,evidence,status,"
            "failure_reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (eid, time.time(), tenant, conversation, trace_id, layer, evaluator, evaluator_version,
             category, label, severity, score, confidence, reason, ev, status, failure_reason))
    return eid


def delete_evaluations_for_trace(trace_id: str, evaluator: str | None = None,
                                 layer: str | None = None) -> None:
    """Borra evaluaciones de una traza. NUNCA borra las que tienen revisión humana (human_label)."""
    init()
    conds = ["trace_id=?", "human_label IS NULL"]
    args: list[Any] = [trace_id]
    if evaluator:
        conds.append("evaluator=?"); args.append(evaluator)
    if layer:
        conds.append("layer=?"); args.append(layer)
    with _conn() as c:
        c.execute(f"DELETE FROM evaluations WHERE {' AND '.join(conds)}", args)


def get_evaluation(eval_id: str, tenant: int | None = None) -> dict[str, Any] | None:
    """Una evaluación. Si `tenant` se pasa, VALIDA tenant (aislamiento). tenant=None = vista operador."""
    init()
    with _conn() as c:
        if tenant is None:
            r = c.execute("SELECT * FROM evaluations WHERE eval_id=?", (eval_id,)).fetchone()
        else:
            r = c.execute("SELECT * FROM evaluations WHERE eval_id=? AND tenant=?",
                          (eval_id, int(tenant))).fetchone()
        return dict(r) if r else None


def list_evaluations(tenant: int | None = None, category: str | None = None, severity: str | None = None,
                     label: str | None = None, trace_id: str | None = None,
                     limit: int = 200) -> list[dict[str, Any]]:
    """Evaluaciones. tenant=int → aisladas por tenant; tenant=None → vista OPERADOR (todos, admin-only)."""
    init()
    conds: list[str] = []
    args: list[Any] = []
    if tenant is not None:
        conds.append("tenant=?"); args.append(int(tenant))
    for col, val in (("category", category), ("severity", severity), ("label", label),
                     ("trace_id", trace_id)):
        if val:
            conds.append(f"{col}=?"); args.append(val)
    where = (" WHERE " + " AND ".join(conds)) if conds else ""
    args.append(limit)
    with _conn() as c:
        rows = c.execute(f"SELECT * FROM evaluations{where} ORDER BY ts DESC LIMIT ?", args).fetchall()
        return [dict(r) for r in rows]


def summary(tenant: int | None = None, since_ts: float | None = None) -> dict[str, Any]:
    """Resumen por categoría/severidad/label. tenant=None = vista OPERADOR (todos los tenants, admin)."""
    init()
    conds: list[str] = []
    args: list[Any] = []
    if tenant is not None:
        conds.append("tenant=?"); args.append(int(tenant))
    if since_ts:
        conds.append("ts>=?"); args.append(since_ts)
    where = (" WHERE " + " AND ".join(conds)) if conds else ""
    with _conn() as c:
        def group(col):
            return {r[col]: r["n"] for r in c.execute(
                f"SELECT {col}, COUNT(*) AS n FROM evaluations{where} GROUP BY {col}", args).fetchall()}
        total = int(c.execute(f"SELECT COUNT(*) AS n FROM evaluations{where}", args).fetchone()["n"])
        return {"total": total, "by_category": group("category"),
                "by_severity": group("severity"), "by_label": group("label"),
                "by_layer": group("layer")}


def trace_ids_with_layer(layer: str, ok_only: bool = False) -> set[str]:
    """trace_ids que ya tienen evaluaciones de esa capa (para la cascada: flageadas / ya-juzgadas)."""
    init()
    q = "SELECT DISTINCT trace_id FROM evaluations WHERE layer=?"
    args: list[Any] = [layer]
    if ok_only:
        q += " AND status='ok'"
    with _conn() as c:
        return {r["trace_id"] for r in c.execute(q, args).fetchall() if r["trace_id"]}


def set_human_review(eval_id: str, tenant: int | None, human_label: str, reviewer: str,
                     review_status: str, comment: str) -> bool:
    """Revisión humana (Fase 7). tenant=int valida tenant; tenant=None = operador (admin)."""
    init()
    sets = ("human_label=?, human_reviewer=?, review_status=?, review_comment=?, reviewed_at=?")
    args: list[Any] = [human_label, reviewer, review_status, comment, time.time(), eval_id]
    cond = "eval_id=?"
    if tenant is not None:
        cond += " AND tenant=?"; args.append(int(tenant))
    with _conn() as c:
        cur = c.execute(f"UPDATE evaluations SET {sets} WHERE {cond}", args)
        return cur.rowcount > 0


# ---------------- Fase 5: ground truth ----------------
def set_ground_truth(trace_id: str, category: str, gt_label: str, tenant: int | None = None,
                     dataset: str = "default", source: str = "human", author: str = "",
                     note: str = "") -> str:
    """Fija/actualiza la verdad de una (traza, categoría) en un dataset. Idempotente por la UNIQUE."""
    import uuid
    init()
    gid = uuid.uuid4().hex
    with _conn() as c:
        c.execute(
            "INSERT INTO ground_truth(gt_id,ts,tenant,trace_id,category,gt_label,dataset,source,"
            "author,note) VALUES(?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(trace_id,category,dataset) DO UPDATE SET "
            "gt_label=excluded.gt_label, source=excluded.source, author=excluded.author, "
            "note=excluded.note, ts=excluded.ts",
            (gid, time.time(), tenant, trace_id, category, gt_label, dataset, source, author, note))
    return gid


def list_ground_truth(dataset: str | None = "default") -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        if dataset:
            rows = c.execute("SELECT * FROM ground_truth WHERE dataset=?", (dataset,)).fetchall()
        else:
            rows = c.execute("SELECT * FROM ground_truth").fetchall()
        return [dict(r) for r in rows]


def ground_truth_stats() -> dict[str, Any]:
    """Conteos de la verdad de referencia (para el dashboard): por dataset, categoría y label."""
    init()
    with _conn() as c:
        def grp(col):
            return {r[col]: r["n"] for r in c.execute(
                f"SELECT {col}, COUNT(*) n FROM ground_truth GROUP BY {col}").fetchall()}
        total = int(c.execute("SELECT COUNT(*) n FROM ground_truth").fetchone()["n"])
        datasets = [r["dataset"] for r in c.execute(
            "SELECT DISTINCT dataset FROM ground_truth ORDER BY dataset").fetchall()]
        return {"total": total, "datasets": datasets, "by_category": grp("category"),
                "by_label": grp("gt_label")}


def seed_ground_truth_from_reviews(dataset: str = "default") -> int:
    """Deriva ground truth de las revisiones humanas ya hechas (true_positive→problem, false_positive→ok).
    No pisa una verdad ya fijada a mano si es más nueva; usa la review como fuente 'review'."""
    init()
    n = 0
    with _conn() as c:
        rows = c.execute(
            "SELECT trace_id, category, human_label, human_reviewer, reviewed_at FROM evaluations "
            "WHERE human_label IS NOT NULL AND trace_id IS NOT NULL").fetchall()
    for r in rows:
        hl = (r["human_label"] or "").lower()
        if hl in ("true_positive", "problem", "tp"):
            lab = "problem"
        elif hl in ("false_positive", "ok", "fp"):
            lab = "ok"
        else:
            continue
        set_ground_truth(r["trace_id"], r["category"], lab, dataset=dataset, source="review",
                         author=(r["human_reviewer"] or "review"))
        n += 1
    return n


def all_evaluations_min(exclude_ground_truth: bool = True) -> list[dict[str, Any]]:
    """Fetch liviano para métricas: solo columnas necesarias (no trae content/evidence)."""
    init()
    q = ("SELECT trace_id, layer, evaluator, evaluator_version, category, label, status, human_label "
         "FROM evaluations")
    if exclude_ground_truth:
        q += " WHERE layer != 'ground_truth'"
    with _conn() as c:
        return [dict(r) for r in c.execute(q).fetchall()]


# ---------------- Fase 6: analítica (lecturas livianas de obs_events / evaluations) ----------------
def events_since(since_ts: float | None = None,
                 event_types: tuple[str, ...] | None = None) -> list[dict[str, Any]]:
    """obs_events para analítica (latencia/tendencias/comparación). Solo columnas usadas."""
    init()
    conds: list[str] = []
    args: list[Any] = []
    if since_ts:
        conds.append("ts>=?"); args.append(since_ts)
    if event_types:
        conds.append("event_type IN (%s)" % ",".join("?" * len(event_types)))
        args.extend(event_types)
    where = (" WHERE " + " AND ".join(conds)) if conds else ""
    with _conn() as c:
        rows = c.execute(
            "SELECT ts, trace_id, event_type, source, tool_name, duration_ms, tokens, cost_usd, "
            "is_error, metadata FROM obs_events" + where, args).fetchall()
        return [dict(r) for r in rows]


def evaluations_since(since_ts: float | None = None) -> list[dict[str, Any]]:
    """Evaluaciones (livianas) para tendencias/comparación por modelo. Excluye ground_truth."""
    init()
    conds = ["layer != 'ground_truth'"]
    args: list[Any] = []
    if since_ts:
        conds.append("ts>=?"); args.append(since_ts)
    where = " WHERE " + " AND ".join(conds)
    with _conn() as c:
        rows = c.execute(
            "SELECT ts, trace_id, layer, category, label, severity, status FROM evaluations" + where,
            args).fetchall()
        return [dict(r) for r in rows]


# ---------------- Fase 5: snapshots de métricas (regresión) ----------------
def save_snapshot(label: str, dataset: str, metrics: Any, author: str = "") -> str:
    import uuid
    init()
    sid = uuid.uuid4().hex[:12]
    m = metrics if isinstance(metrics, str) else json.dumps(metrics, ensure_ascii=False)
    with _conn() as c:
        c.execute("INSERT INTO metric_snapshots(snap_id,ts,label,dataset,author,metrics) "
                  "VALUES(?,?,?,?,?,?)", (sid, time.time(), label, dataset, author, m))
    return sid


def list_snapshots(dataset: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    """Lista snapshots SIN el blob de métricas (liviano, para el selector de baseline)."""
    init()
    conds: list[str] = []
    args: list[Any] = []
    if dataset:
        conds.append("dataset=?"); args.append(dataset)
    where = (" WHERE " + " AND ".join(conds)) if conds else ""
    args.append(limit)
    with _conn() as c:
        rows = c.execute(
            "SELECT snap_id, ts, label, dataset, author FROM metric_snapshots" + where +
            " ORDER BY ts DESC LIMIT ?", args).fetchall()
        return [dict(r) for r in rows]


def get_snapshot(snap_id: str) -> dict[str, Any] | None:
    init()
    with _conn() as c:
        r = c.execute("SELECT * FROM metric_snapshots WHERE snap_id=?", (snap_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        try:
            d["metrics"] = json.loads(d.get("metrics") or "{}")
        except Exception:
            pass
        return d


# ---------------- Fase 7: cola de revisión humana ----------------
_SEV_ORDER = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 " \
             "WHEN 'low' THEN 3 ELSE 4 END"


def review_queue(only_pending: bool = True, severity: str | None = None, layer: str | None = None,
                 category: str | None = None, limit: int = 60) -> list[dict[str, Any]]:
    """Cola priorizada de evaluaciones a revisar (pendientes primero, por severidad, recientes)."""
    init()
    conds = ["status != 'failed'"]
    args: list[Any] = []
    if only_pending:
        conds.append("human_label IS NULL")
    for col, val in (("severity", severity), ("layer", layer), ("category", category)):
        if val:
            conds.append(f"{col}=?"); args.append(val)
    where = " WHERE " + " AND ".join(conds)
    args.append(limit)
    with _conn() as c:
        rows = c.execute(
            "SELECT eval_id, ts, tenant, conversation, trace_id, layer, evaluator, category, label, "
            "severity, confidence, reason, human_label, review_status, reviewed_at FROM evaluations"
            + where + f" ORDER BY {_SEV_ORDER}, ts DESC LIMIT ?", args).fetchall()
        return [dict(r) for r in rows]


def review_stats() -> dict[str, Any]:
    """Progreso de revisión + acuerdo máquina-vs-humano (precisión sobre lo revisado)."""
    init()
    with _conn() as c:
        def n(q, a=()):
            return int(c.execute(q, a).fetchone()["x"])
        total = n("SELECT COUNT(*) x FROM evaluations WHERE status!='failed'")
        pending = n("SELECT COUNT(*) x FROM evaluations WHERE status!='failed' AND human_label IS NULL")
        reviewed = n("SELECT COUNT(*) x FROM evaluations WHERE human_label IS NOT NULL")
        tp = n("SELECT COUNT(*) x FROM evaluations WHERE human_label='true_positive'")
        fp = n("SELECT COUNT(*) x FROM evaluations WHERE human_label='false_positive'")
    agree = (tp / (tp + fp)) if (tp + fp) else None
    return {"total": total, "pending": pending, "reviewed": reviewed,
            "true_positive": tp, "false_positive": fp,
            "agreement_rate": round(agree, 4) if agree is not None else None}


def problem_layers_by_trace() -> dict[str, set]:
    """{trace_id: {capas que flaggearon 'problem'}} — para marcar desacuerdos entre reglas y judge."""
    init()
    with _conn() as c:
        rows = c.execute("SELECT DISTINCT trace_id, layer FROM evaluations "
                         "WHERE label='problem' AND status!='failed'").fetchall()
    out: dict[str, set] = {}
    for r in rows:
        out.setdefault(r["trace_id"], set()).add(r["layer"])
    return out


# ---------------- Fase 8: corridas de regresión ----------------
def save_regression_run(dataset: str, baseline_id: str, passed: bool, regressed: int,
                        reprocessed: bool, summary: Any, author: str = "") -> str:
    import uuid
    init()
    rid = uuid.uuid4().hex[:12]
    s = summary if isinstance(summary, str) else json.dumps(summary, ensure_ascii=False)
    with _conn() as c:
        c.execute("INSERT INTO regression_runs(run_id,ts,dataset,baseline_id,passed,regressed,"
                  "reprocessed,author,summary) VALUES(?,?,?,?,?,?,?,?,?)",
                  (rid, time.time(), dataset, baseline_id, int(passed), int(regressed),
                   int(reprocessed), author, s))
    return rid


def list_regression_runs(limit: int = 20) -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        rows = c.execute("SELECT run_id, ts, dataset, baseline_id, passed, regressed, reprocessed, "
                         "author FROM regression_runs ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def datasets_overview() -> list[dict[str, Any]]:
    """Datasets de ground truth con tamaño y balance (para elegir dataset gold en la suite)."""
    init()
    with _conn() as c:
        rows = c.execute(
            "SELECT dataset, COUNT(*) n, "
            "SUM(CASE WHEN gt_label='problem' THEN 1 ELSE 0 END) problems, "
            "SUM(CASE WHEN gt_label='ok' THEN 1 ELSE 0 END) oks, "
            "COUNT(DISTINCT trace_id) traces, COUNT(DISTINCT category) categories "
            "FROM ground_truth GROUP BY dataset ORDER BY n DESC").fetchall()
        return [dict(r) for r in rows]


# ---------------- Fase 9: alertas ----------------
def active_fingerprints() -> set[str]:
    init()
    with _conn() as c:
        return {r["fingerprint"] for r in c.execute(
            "SELECT DISTINCT fingerprint FROM alerts WHERE status='active'").fetchall()}


def add_alert(kind: str, category: str, severity: str, metric: float | None, threshold: float | None,
              scope: str, message: str, fingerprint: str) -> str:
    import uuid
    init()
    aid = uuid.uuid4().hex[:12]
    with _conn() as c:
        c.execute("INSERT INTO alerts(alert_id,ts,kind,category,severity,metric,threshold,scope,"
                  "message,fingerprint,status) VALUES(?,?,?,?,?,?,?,?,?,?, 'active')",
                  (aid, time.time(), kind, category, severity, metric, threshold, scope, message,
                   fingerprint))
    return aid


def list_alerts(status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    init()
    conds: list[str] = []
    args: list[Any] = []
    if status:
        conds.append("status=?"); args.append(status)
    where = (" WHERE " + " AND ".join(conds)) if conds else ""
    args.append(limit)
    with _conn() as c:
        rows = c.execute("SELECT * FROM alerts" + where + " ORDER BY ts DESC LIMIT ?", args).fetchall()
        return [dict(r) for r in rows]


def alert_counts() -> dict[str, int]:
    init()
    with _conn() as c:
        return {r["status"]: r["n"] for r in c.execute(
            "SELECT status, COUNT(*) n FROM alerts GROUP BY status").fetchall()}


def set_alert_status(alert_id: str, status: str, actor: str = "") -> bool:
    init()
    with _conn() as c:
        cur = c.execute("UPDATE alerts SET status=?, acked_by=?, acked_at=? WHERE alert_id=?",
                        (status, actor, time.time(), alert_id))
        return cur.rowcount > 0
