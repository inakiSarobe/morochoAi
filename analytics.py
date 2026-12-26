"""analytics.py — Estadísticas de uso/costo de RedTeamAI (solo este sistema).

Fuente de datos: la tabla `jobs` de RedTeamAI + los eventos persistidos en logs/jobs/*.jsonl.
NO lee ~/.claude/projects (eso mezclaría PASS/bug-bounty). Cada job = una interacción
(orden del pentester → ataque autónomo). Del evento `result` de claude sacamos costo, duración,
turnos y tokens.

IMPORTANTE: en Claude Pro/Max el `cost_usd` es una **estimación equivalente a API**, no una
factura. Con la suscripción tu costo real es el precio del plan mientras estés dentro de los límites.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from memory import store

ROOT = Path(__file__).resolve().parent
LOGS = ROOT / "logs" / "jobs"


# ---------------- extracción por job ----------------
def extract_job_metrics(job_file: Path) -> dict[str, Any]:
    cost = dur = turns = it = ot = cr = cc = None
    num_tools = 0
    tools: dict[str, int] = {}
    final_status = None
    if not job_file.exists():
        return {"cost_usd": None, "num_tools": 0, "tools": {}, "status": None}
    for line in job_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        t = e.get("type")
        if t == "tool" and e.get("action") == "start":
            num_tools += 1
            nm = e.get("tool") or "tool"
            tools[nm] = tools.get(nm, 0) + 1
        elif t == "status":
            ex = e.get("extra") or {}
            if ex.get("cost_usd") is not None:
                cost = ex.get("cost_usd"); dur = ex.get("duration_ms"); turns = ex.get("num_turns")
                it = ex.get("input_tokens"); ot = ex.get("output_tokens")
                cr = ex.get("cache_read_tokens"); cc = ex.get("cache_creation_tokens")
            if e.get("job_id"):
                final_status = e.get("status")
    return {"cost_usd": cost, "duration_ms": dur, "num_turns": turns,
            "in_tokens": it, "out_tokens": ot, "cache_read": cr, "cache_creation": cc,
            "num_tools": num_tools, "tools": tools, "status": final_status}


def record_job_metrics(job_id: str) -> None:
    """Extrae las métricas del archivo de eventos del job y las guarda en la tabla jobs."""
    m = extract_job_metrics(LOGS / f"{job_id}.jsonl")
    store.update_job_metrics(
        job_id, cost_usd=m.get("cost_usd"), duration_ms=m.get("duration_ms"),
        num_turns=m.get("num_turns"), in_tokens=m.get("in_tokens"), out_tokens=m.get("out_tokens"),
        cache_read=m.get("cache_read"), cache_creation=m.get("cache_creation"),
        num_tools=m.get("num_tools"))


def backfill() -> int:
    """Rellena métricas de jobs viejos que no las tengan. Devuelve cuántos actualizó."""
    n = 0
    for j in store.all_jobs():
        if j.get("cost_usd") is None:
            record_job_metrics(j["job_id"])
            n += 1
    return n


# ---------------- helpers ----------------
def _pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    k = (len(s) - 1) * p
    f = int(k); c = min(f + 1, len(s) - 1)
    return s[f] + (s[c] - s[f]) * (k - f)


def _mean(vals: list[float]) -> float:
    return sum(vals) / len(vals) if vals else 0.0


def _tokens(j: dict) -> int:
    return sum(int(j.get(k) or 0) for k in ("in_tokens", "out_tokens", "cache_read", "cache_creation"))


# ---------------- estadísticas ----------------
def compute_stats(user_prefix: str | None = None) -> dict[str, Any]:
    jobs = store.all_jobs()
    if user_prefix:      # aislamiento: solo los engagements del usuario ('u{id}-…')
        jobs = [j for j in jobs if str(j.get("engagement", "")).startswith(user_prefix)]
    # solo los que tienen costo medido (turno completado con result)
    measured = [j for j in jobs if j.get("cost_usd") is not None]
    now = time.time()

    costs = [float(j["cost_usd"]) for j in measured]
    durs = [float(j["duration_ms"] or 0) / 1000.0 for j in measured]      # seg
    turns = [int(j["num_turns"] or 0) for j in measured]

    total_cost = sum(costs)
    total_tokens = sum(_tokens(j) for j in measured)
    # --- prompt caching: input fresco vs servido desde caché (para VER el ahorro, no solo el total) ---
    fresh_in = sum(int(j.get("in_tokens") or 0) for j in measured)
    cache_read = sum(int(j.get("cache_read") or 0) for j in measured)
    cache_creation = sum(int(j.get("cache_creation") or 0) for j in measured)
    out_tok = sum(int(j.get("out_tokens") or 0) for j in measured)
    input_total = fresh_in + cache_read + cache_creation
    cache_hit = (cache_read / input_total) if input_total else 0.0
    # el input cacheado se factura ~10% del precio normal → ahorro ≈ 90% de los tokens leídos de caché
    saved_equiv = int(cache_read * 0.9)
    active_h = sum(durs) / 3600.0
    if measured:
        starts = [float(j["ts"]) for j in measured]
        ends = [float(j["ts"]) + float(j["duration_ms"] or 0) / 1000.0 for j in measured]
        span_h = max(1e-9, (max(ends) - min(starts)) / 3600.0)
    else:
        span_h = 0.0
    days = {datetime.fromtimestamp(float(j["ts"]), timezone.utc).strftime("%Y-%m-%d") for j in measured}
    n_days = max(1, len(days))

    cph_active = (total_cost / active_h) if active_h > 0 else 0.0     # $/hora de trabajo real
    cph_clock = (total_cost / span_h) if span_h > 0 else 0.0          # $/hora de reloj (incl. idle)
    cpd = total_cost / n_days                                          # $/día promedio (días activos)

    def window(sec: float) -> dict:
        w = [j for j in measured if now - float(j["ts"]) <= sec]
        wc = [float(j["cost_usd"]) for j in w]
        return {"interactions": len(w), "cost": round(sum(wc), 4),
                "cost_avg": round(_mean(wc), 4)}

    # buckets por hora (últimas 24h) y por día (últimos 30d)
    by_hour = _bucket(measured, now, span=24 * 3600, step=3600, fmt="%H:00")
    by_day = _bucket(measured, now, span=30 * 86400, step=86400, fmt="%Y-%m-%d", with_tokens=True)

    by_eng = _group(measured, "engagement")
    by_model = _group(measured, "model")
    by_tool = _tool_freq(measured)

    st_counts: dict[str, int] = {}
    for j in jobs:
        st_counts[j.get("status") or "?"] = st_counts.get(j.get("status") or "?", 0) + 1
    n_success = st_counts.get("success", 0)

    return {
        "note": "cost_usd es ESTIMACIÓN equivalente a API (Claude Pro/Max no factura por token). "
                "Solo datos de RedTeamAI.",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "totals": {
            "interactions": len(measured), "cost_usd": round(total_cost, 4),
            "tokens": total_tokens, "active_hours": round(active_h, 2),
            "span_hours": round(span_h, 2), "days_active": len(days),
        },
        "per_interaction": {
            "cost_avg": round(_mean(costs), 4), "cost_median": round(_pct(costs, .5), 4),
            "cost_p95": round(_pct(costs, .95), 4),
            "dur_avg_s": round(_mean(durs), 1), "dur_median_s": round(_pct(durs, .5), 1),
            "dur_p95_s": round(_pct(durs, .95), 1),
            "turns_avg": round(_mean(turns), 1),
            "tokens_avg": round(total_tokens / len(measured)) if measured else 0,
        },
        "rates": {
            "cost_per_active_hour": round(cph_active, 4),
            "cost_per_calendar_hour": round(cph_clock, 4),
            "cost_per_day_avg": round(cpd, 4),
        },
        "cache": {
            "_help": "Prompt caching: el input servido desde CACHÉ se factura ~10% del precio normal. "
                     "hit_rate alto = el prefijo estable (metodología+RoE) se reusa entre turnos → menos costo. "
                     "OJO: recortar tokens puede ROMPER el prefijo cacheado y SUBIR el costo — mirá ESTO, "
                     "no solo 'tokens'.",
            "fresh_input_tokens": fresh_in,
            "cache_read_tokens": cache_read,
            "cache_creation_tokens": cache_creation,
            "output_tokens": out_tok,
            "input_total": input_total,
            "hit_rate": round(cache_hit, 4),
            "hit_rate_pct": round(cache_hit * 100, 1),
            "saved_input_token_equiv": saved_equiv,
        },
        "projection": {
            "_base": "sobre $/hora de trabajo activo (si corriera sin parar)",
            "day_24_7": round(cph_active * 24, 2),
            "month_24_7": round(cph_active * 24 * 30, 2),
            "month_12h": round(cph_active * 12 * 30, 2),
            "month_8h": round(cph_active * 8 * 30, 2),
        },
        "efficiency": {
            "last_1h": window(3600), "last_24h": window(86400),
            "last_7d": window(7 * 86400), "last_30d": window(30 * 86400),
        },
        "by_hour": by_hour, "by_day": by_day,
        "by_engagement": by_eng, "by_model": by_model, "by_tool": by_tool,
        "success": {**st_counts,
                    "cost_per_success": round(total_cost / n_success, 4) if n_success else 0.0},
    }


def _bucket(measured, now, span, step, fmt, with_tokens=False):
    start = now - span
    buckets: dict[int, dict] = {}
    for j in measured:
        ts = float(j["ts"])
        if ts < start:
            continue
        b = int(ts // step) * step
        d = buckets.setdefault(b, {"cost": 0.0, "count": 0, "tokens": 0, "dur_h": 0.0})
        d["cost"] += float(j["cost_usd"]); d["count"] += 1
        d["tokens"] += _tokens(j); d["dur_h"] += float(j["duration_ms"] or 0) / 3600000.0
    out = []
    for b in sorted(buckets):
        d = buckets[b]
        row = {"label": datetime.fromtimestamp(b, timezone.utc).strftime(fmt),
               "cost": round(d["cost"], 4), "count": d["count"]}
        if with_tokens:
            row["tokens"] = d["tokens"]; row["dur_h"] = round(d["dur_h"], 2)
        out.append(row)
    return out


def _group(measured, key):
    g: dict[str, dict] = {}
    for j in measured:
        k = j.get(key) or "?"
        d = g.setdefault(k, {"cost": 0.0, "count": 0, "tokens": 0})
        d["cost"] += float(j["cost_usd"]); d["count"] += 1; d["tokens"] += _tokens(j)
    out = [{"name": k, "cost": round(v["cost"], 4), "count": v["count"], "tokens": v["tokens"],
            "cost_per_task": round(v["cost"] / v["count"], 4) if v["count"] else 0.0}
           for k, v in g.items()]
    return sorted(out, key=lambda x: x["cost"], reverse=True)


def build_allchats_db(out_path: str | None = None, user_prefix: str | None = None) -> str:
    """Exporta las charlas a una SQLite `allchats.db` para análisis de datos: 1 fila por ataque con
    prompt, transcript, tools, costo, tiempo, tokens, estado. Si se pasa `user_prefix` ('u{id}-…'),
    exporta SOLO los engagements de ese usuario (aislamiento)."""
    import sqlite3
    # asegura que el I/O fino esté ingerido antes de exportar (idempotente)
    try:
        from lab import capture as _cap
        _cap.backfill_all()
    except Exception:
        pass

    # mapa job_id -> lo que RECIBIÓ Claude (system prompt + contexto + orden)
    claude_in: dict[str, str] = {}
    try:
        for r in store.iolog_rows(source="claude", with_content=True):
            if r["direction"] == "in" and r["job_id"]:
                claude_in[r["job_id"]] = r.get("content") or ""
    except Exception:
        pass

    def _owned(eng: str) -> bool:
        return (not user_prefix) or str(eng or "").startswith(user_prefix)

    out = out_path or str(ROOT / "data" / "allchats.db")
    conn = sqlite3.connect(out)
    conn.execute("DROP TABLE IF EXISTS chats")
    conn.execute("""CREATE TABLE chats(
        job_id TEXT, engagement TEXT, ts REAL, datetime TEXT, prompt TEXT,
        claude_input TEXT, transcript TEXT,
        tools_json TEXT, num_tools INTEGER, cost_usd REAL, duration_s REAL, num_turns INTEGER,
        in_tokens INTEGER, out_tokens INTEGER, cache_read INTEGER, status TEXT)""")
    for j in store.all_jobs():
        if not _owned(j.get("engagement", "")):
            continue
        f = LOGS / f"{j['job_id']}.jsonl"
        m = extract_job_metrics(f)
        transcript = ""
        if f.exists():
            texts = []
            for line in f.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if e.get("type") == "ai_token" and e.get("text") and not e.get("tab"):
                    texts.append(e["text"])   # el texto de subagentes (tab) NO entra al transcript
            transcript = " ".join(texts)[:300000]
        conn.execute("INSERT INTO chats VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            j["job_id"], j["engagement"], j["ts"],
            datetime.fromtimestamp(float(j["ts"]), timezone.utc).isoformat(),
            j.get("prompt"), claude_in.get(j["job_id"], ""), transcript,
            json.dumps(m.get("tools", {}), ensure_ascii=False),
            j.get("num_tools"), j.get("cost_usd"), (j.get("duration_ms") or 0) / 1000.0,
            j.get("num_turns"), j.get("in_tokens"), j.get("out_tokens"), j.get("cache_read"),
            j.get("status")))

    # io_events: TODO el I/O fino (lo que recibe/responde claude, cada tool, cada llamada a ollama)
    conn.execute("DROP TABLE IF EXISTS io_events")
    conn.execute("""CREATE TABLE io_events(
        id INTEGER, ts REAL, datetime TEXT, job_id TEXT, engagement TEXT, source TEXT,
        direction TEXT, channel TEXT, model TEXT, detail TEXT, content TEXT,
        n_chars INTEGER, approx_tokens INTEGER, duration_ms INTEGER, is_error INTEGER, turn_idx INTEGER)""")
    try:
        for r in store.iolog_rows(with_content=True):
            if not _owned(r.get("engagement", "")):
                continue
            conn.execute("INSERT INTO io_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
                r["id"], r["ts"], datetime.fromtimestamp(float(r["ts"]), timezone.utc).isoformat(),
                r["job_id"], r["engagement"], r["source"], r["direction"], r["channel"], r["model"],
                r["detail"], (r.get("content") or "")[:40000], r["n_chars"], r["approx_tokens"],
                r["duration_ms"], r["is_error"], r["turn_idx"]))
    except Exception:
        pass

    conn.commit()
    conn.execute("CREATE INDEX IF NOT EXISTS ix_io_job ON io_events(job_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_io_src ON io_events(source, channel)")
    conn.commit()
    n = conn.execute("SELECT COUNT(*) FROM chats").fetchone()[0]
    conn.close()
    return out


def usage_windows(user_prefix: str, hours_day, tz: str = "America/Argentina/Buenos_Aires") -> dict[str, Any]:
    """Uso METERADO por morocho para las barras del cliente (uso diario / semanal).

    "Uso" = horas de trabajo REAL de la IA = suma de la duración de los jobs del usuario
    (engagement 'u{id}-…') dentro de la ventana local. No inventa métricas del proveedor:
    mide lo que efectivamente corrió en la plataforma.

        hours_day : tope diario del plan del usuario (None = ilimitado). El semanal = hours_day*7.
        tz        : zona horaria para el corte del día/semana (reinicio a la medianoche local).

    Devuelve {tz, plan_hours_day, daily:{...}, weekly:{...}} donde cada ventana trae
    used_min, limit_min, pct (0..1|None), reset_at (ISO) y reset_in_s (cuenta regresiva).
    """
    from datetime import datetime, timedelta
    try:
        from zoneinfo import ZoneInfo
        z = ZoneInfo(tz)
    except Exception:                       # imagen sin tzdata → ART fija (UTC-3)
        z = timezone(timedelta(hours=-3))
    now_local = datetime.now(z)
    day_start = now_local.replace(hour=0, minute=0, second=0, microsecond=0)
    day_reset = day_start + timedelta(days=1)
    week_start = day_start - timedelta(days=now_local.weekday())   # lunes 00:00 local
    week_reset = week_start + timedelta(days=7)
    ds, ws = day_start.timestamp(), week_start.timestamp()

    jobs = [j for j in store.all_jobs() if str(j.get("engagement", "")).startswith(user_prefix)]

    def _secs_since(since_ts: float) -> float:
        return sum(float(j.get("duration_ms") or 0) / 1000.0
                   for j in jobs if float(j.get("ts") or 0) >= since_ts)

    now_ts = time.time()

    def _pack(used_s: float, limit_h, reset_dt) -> dict[str, Any]:
        limit_min = None if limit_h is None else float(limit_h) * 60.0
        used_min = used_s / 60.0
        pct = None if not limit_min else max(0.0, min(1.0, used_min / limit_min))
        return {"used_min": round(used_min, 1),
                "limit_min": None if limit_min is None else round(limit_min, 1),
                "pct": None if pct is None else round(pct, 4),
                "reset_at": reset_dt.isoformat(),
                "reset_in_s": max(0, int(reset_dt.timestamp() - now_ts))}

    week_h = None if hours_day is None else float(hours_day) * 7.0
    return {"tz": tz, "plan_hours_day": hours_day,
            "daily": _pack(_secs_since(ds), hours_day, day_reset),
            "weekly": _pack(_secs_since(ws), week_h, week_reset)}


def _tool_freq(measured):
    freq: dict[str, int] = {}
    for j in measured:
        m = extract_job_metrics(LOGS / f"{j['job_id']}.jsonl")
        for nm, n in (m.get("tools") or {}).items():
            freq[nm] = freq.get(nm, 0) + n
    out = [{"tool": k, "calls": v} for k, v in freq.items()]
    return sorted(out, key=lambda x: x["calls"], reverse=True)[:20]
