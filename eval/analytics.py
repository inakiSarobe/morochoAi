"""analytics.py — Fase 6: latencia (p50/p95/p99), tendencias y comparación por tool/modelo/source.

Todo se deriva de `obs_events` (ya redactado) + `evaluations`. Sin numpy: percentiles en stdlib puro.

Fuentes reales de los datos (verificadas contra normalize.py):
  - duración de tools    → obs_events.duration_ms de tool_call/tool_result/tool_error.
  - duración de LLM       → obs_events.duration_ms de llm_response (ollama; claude a veces null).
  - duración de la traza  → obs_events.duration_ms del evento conversation_finished (ataque entero).
  - modelo                → metadata.model del evento conversation_finished (por traza, no por llamada).
  - problemas             → evaluations.label='problem'.
NOTA: no hay identificador de "agente/subagente" por evento en la captura actual → la comparación es por
tool / modelo / source (lo que el stream sí distingue). Agregar 'por agente' requiere instrumentar el
router para etiquetar cada agent_message (tarea futura acotada).
"""
from __future__ import annotations

import json
import time
from collections import defaultdict
from typing import Any

from eval import store

_TOOL_EVENTS = ("tool_call", "tool_result", "tool_error")


def _pct(vals: list[float], p: float) -> float | None:
    if not vals:
        return None
    k = (len(vals) - 1) * p
    f = int(k)
    c = min(f + 1, len(vals) - 1)
    if f == c:
        return vals[f]
    return vals[f] + (vals[c] - vals[f]) * (k - f)


def _stats(raw: list[Any]) -> dict[str, Any]:
    v = sorted(float(x) for x in raw if x is not None)
    if not v:
        return {"n": 0, "p50": None, "p95": None, "p99": None, "avg": None, "max": None}
    return {"n": len(v), "p50": round(_pct(v, .50)), "p95": round(_pct(v, .95)),
            "p99": round(_pct(v, .99)), "avg": round(sum(v) / len(v)), "max": round(v[-1])}


def _day(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(ts or 0))


def compute(days: int = 30) -> dict[str, Any]:
    since = time.time() - max(1, days) * 86400 if days else None
    events = store.events_since(since)
    evals = store.evaluations_since(since)

    # ---- problemas por traza (para tasa de problemas por modelo/día) ----
    problem_traces: set[str] = {e["trace_id"] for e in evals
                                if e["label"] == "problem" and (e.get("status") or "ok") != "failed"}

    # ---- latencia ----
    dur_tool, dur_llm, dur_trace = [], [], []
    by_type: dict[str, list] = defaultdict(list)
    by_source: dict[str, list] = defaultdict(list)
    by_tool: dict[str, dict] = defaultdict(lambda: {"calls": 0, "errors": 0, "dur": []})
    model_of: dict[str, str] = {}
    trace_dur: dict[str, float] = {}
    trace_cost: dict[str, float] = {}
    trace_tokens: dict[str, float] = {}

    for e in events:
        d = e.get("duration_ms")
        et = e["event_type"]
        if d is not None:
            by_type[et].append(d)
            if e.get("source"):
                by_source[e["source"]].append(d)
        if et in _TOOL_EVENTS:
            tn = e.get("tool_name") or "?"
            b = by_tool[tn]
            if et == "tool_call":
                b["calls"] += 1
            if e.get("is_error"):
                b["errors"] += 1
            if d is not None:
                b["dur"].append(d); dur_tool.append(d)
        elif et == "llm_response" and d is not None:
            dur_llm.append(d)
        elif et == "conversation_finished":
            tid = e["trace_id"]
            if d is not None:
                dur_trace.append(d); trace_dur[tid] = d
            if e.get("cost_usd") is not None:
                trace_cost[tid] = e["cost_usd"]
            if e.get("tokens") is not None:
                trace_tokens[tid] = e["tokens"]
            try:
                meta = json.loads(e.get("metadata") or "{}")
                if meta.get("model"):
                    model_of[tid] = meta["model"]
            except Exception:
                pass

    latency = {
        "tools": _stats(dur_tool), "llm": _stats(dur_llm), "traces": _stats(dur_trace),
        "by_event_type": {k: _stats(v) for k, v in sorted(by_type.items())},
        "by_source": {k: _stats(v) for k, v in sorted(by_source.items())},
    }

    # ---- comparación por tool (conteos + errores = datos reales; duración solo si está instrumentada) ----
    tool_rows = []
    for tn, b in by_tool.items():
        calls = b["calls"] or (len(b["dur"]) or b["errors"])
        st = _stats(b["dur"])
        row = {"tool": tn, "calls": calls, "errors": b["errors"],
               "error_rate": round(b["errors"] / calls, 3) if calls else None}
        if st["n"]:                       # solo si la captura registró duration_ms de tools
            row["p50"] = st["p50"]; row["p95"] = st["p95"]
        tool_rows.append(row)
    tool_rows.sort(key=lambda r: -(r["calls"] or 0))
    tool_dur_instrumented = _stats(dur_tool)["n"] > 0

    # ---- comparación por modelo (nivel traza) ----
    model_agg: dict[str, dict] = defaultdict(lambda: {"traces": 0, "problems": 0, "dur": [],
                                                       "cost": [], "tokens": []})
    for tid, model in model_of.items():
        m = model_agg[model]
        m["traces"] += 1
        if tid in problem_traces:
            m["problems"] += 1
        if tid in trace_dur:
            m["dur"].append(trace_dur[tid])
        if tid in trace_cost:
            m["cost"].append(trace_cost[tid])
        if tid in trace_tokens:
            m["tokens"].append(trace_tokens[tid])
    model_rows = []
    for model, m in model_agg.items():
        st = _stats(m["dur"])
        model_rows.append({
            "model": model, "traces": m["traces"], "problems": m["problems"],
            "problem_rate": round(m["problems"] / m["traces"], 3) if m["traces"] else None,
            "latency_p50": st["p50"], "latency_p95": st["p95"],
            "avg_cost_usd": round(sum(m["cost"]) / len(m["cost"]), 4) if m["cost"] else None,
            "avg_tokens": round(sum(m["tokens"]) / len(m["tokens"])) if m["tokens"] else None})
    model_rows.sort(key=lambda r: -r["traces"])

    # ---- tendencias por día ----
    day_traces: dict[str, set] = defaultdict(set)
    day_tool_calls: dict[str, int] = defaultdict(int)
    day_tool_err: dict[str, int] = defaultdict(int)
    day_trace_dur: dict[str, list] = defaultdict(list)
    for e in events:
        dstr = _day(e["ts"])
        if e["event_type"] in _TOOL_EVENTS:
            if e["event_type"] == "tool_call":
                day_tool_calls[dstr] += 1
            if e.get("is_error"):
                day_tool_err[dstr] += 1
        elif e["event_type"] == "conversation_finished":
            day_traces[dstr].add(e["trace_id"])
            if e.get("duration_ms") is not None:
                day_trace_dur[dstr].append(e["duration_ms"])
    day_problems: dict[str, int] = defaultdict(int)
    for e in evals:
        if e["label"] == "problem" and (e.get("status") or "ok") != "failed":
            day_problems[_day(e["ts"])] += 1
    all_days = sorted(set(day_traces) | set(day_tool_calls) | set(day_problems))
    trends = []
    for dstr in all_days:
        calls = day_tool_calls.get(dstr, 0)
        trends.append({
            "day": dstr, "traces": len(day_traces.get(dstr, ())),
            "problems": day_problems.get(dstr, 0), "tool_calls": calls,
            "tool_error_rate": round(day_tool_err.get(dstr, 0) / calls, 3) if calls else 0,
            "trace_latency_p95": _stats(day_trace_dur.get(dstr, []))["p95"]})

    return {
        "days": days, "n_events": len(events), "n_traces": len(trace_dur) or len(model_of),
        "latency": latency, "by_tool": tool_rows, "by_model": model_rows, "trends": trends,
        "tool_dur_instrumented": tool_dur_instrumented,
        "latency_note": ("Latencia medida con datos REALES: tool (bridge timestampea "
                         "tool_use→tool_result), LLM (ollama) y ataque completo (traza)."
                         if tool_dur_instrumented else
                         "Latencia medida con datos REALES: LLM (ollama) y ataque completo (traza). "
                         "La duración por tool ya está instrumentada (el bridge timestampea "
                         "tool_use→tool_result), pero solo aparece en ataques NUEVOS: las trazas "
                         "históricas no la tienen porque su stream crudo ya se borró. by_tool muestra "
                         "conteos y tasa de error, que sí son reales."),
        "agent_note": ("Comparación por agente/subagente: no disponible (la captura no etiqueta el "
                       "agente por evento). Por tool/modelo/source sí, con datos reales."),
    }
