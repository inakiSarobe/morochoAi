"""alerts.py — Fase 9: alertas por umbral + detección de anomalías.

Corre reglas sobre los datos REALES de una ventana y crea filas en `alerts` (dedup por fingerprint
mientras la alerta sigue 'active', para no spamear). Dos tipos:
  - **threshold**: métrica supera un límite de config.json (problem_rate, tool_error_rate por tool,
    judge_failure_rate, latencia p95 de la traza, regresión fallida).
  - **anomaly**: z-score sobre la serie diaria (problemas/día, tasa de error/día); dispara si el último
    día se aparta > `anomaly_z` desvíos de la media histórica. Requiere `anomaly_min_history` días; si no
    hay historia suficiente lo dice y NO inventa una anomalía.

No usa Ollama ni Claude: es puro cálculo sobre la DB → barato, se puede correr al terminar cada ataque.
"""
from __future__ import annotations

import json
import statistics
import time
from pathlib import Path
from typing import Any

from eval import store, analytics

ROOT = Path(__file__).resolve().parents[1]

_DEFAULTS = {
    "enabled": True,
    "window_days": 7,
    "problem_rate_max": 0.5,
    "tool_error_rate_max": 0.5,
    "min_tool_calls": 10,
    "judge_failure_rate_max": 0.25,
    "latency_p95_trace_max_s": 1500,
    "anomaly_z": 2.5,
    "anomaly_min_history": 5,
}


def _cfg(overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = dict(_DEFAULTS)
    try:
        raw = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
        cfg.update({k: v for k, v in (raw.get("alerts") or {}).items() if not k.startswith("_")})
    except Exception:
        pass
    if overrides:
        cfg.update(overrides)
    return cfg


def _anomaly(series: list[float], z_thresh: float, min_history: int) -> dict[str, Any] | None:
    """z-score del último punto contra la media/desvío de los anteriores. None si no hay historia."""
    if len(series) < min_history + 1:
        return None
    hist = series[:-1]
    last = series[-1]
    mu = statistics.mean(hist)
    sd = statistics.pstdev(hist)
    if sd <= 0:
        return None
    z = (last - mu) / sd
    if z >= z_thresh:
        return {"last": last, "mean": round(mu, 3), "std": round(sd, 3), "z": round(z, 2)}
    return None


def evaluate(overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = _cfg(overrides)
    if not cfg.get("enabled", True):
        return {"enabled": False, "created": 0, "alerts": []}

    window = int(cfg["window_days"]) if cfg.get("window_days") else 0
    since = time.time() - window * 86400 if window else None
    a = analytics.compute(days=window)
    evs = store.evaluations_since(since)
    fin = store.events_since(since, ("conversation_finished",))

    active = store.active_fingerprints()
    created: list[dict[str, Any]] = []

    def fire(kind, category, severity, metric, threshold, scope, message):
        fp = f"{kind}|{category}|{scope}"
        if fp in active:
            return
        store.add_alert(kind, category, severity, metric, threshold, scope, message, fp)
        active.add(fp)
        created.append({"kind": kind, "category": category, "severity": severity, "scope": scope,
                        "metric": metric, "threshold": threshold, "message": message})

    checks: list[dict[str, Any]] = []

    # 1. tasa de problemas global (trazas con ≥1 problema / trazas totales)
    total_traces = len({e["trace_id"] for e in fin})
    problem_traces = len({e["trace_id"] for e in evs
                          if e["label"] == "problem" and (e.get("status") or "ok") != "failed"})
    if total_traces:
        pr = problem_traces / total_traces
        checks.append({"check": "problem_rate", "value": round(pr, 3), "max": cfg["problem_rate_max"]})
        if pr > cfg["problem_rate_max"]:
            fire("threshold", "problem_rate", "high", round(pr, 3), cfg["problem_rate_max"], "global",
                 f"{problem_traces}/{total_traces} trazas ({pr:.0%}) con al menos un problema "
                 f"(> {cfg['problem_rate_max']:.0%}).")

    # 2. tasa de error por tool
    for t in a.get("by_tool", []):
        er = t.get("error_rate")
        if er is not None and t["calls"] >= cfg["min_tool_calls"] and er > cfg["tool_error_rate_max"]:
            fire("threshold", "tool_error_rate", "medium", round(er, 3), cfg["tool_error_rate_max"],
                 t["tool"], f"{t['tool']}: {t['errors']}/{t['calls']} errores ({er:.0%} > "
                            f"{cfg['tool_error_rate_max']:.0%}).")

    # 3. tasa de fallo del LLM judge
    judge = [e for e in evs if e["layer"] == "llm_judge"]
    jfail = [e for e in judge if (e.get("status") or "ok") == "failed"]
    if judge:
        jr = len(jfail) / len(judge)
        checks.append({"check": "judge_failure_rate", "value": round(jr, 3),
                       "max": cfg["judge_failure_rate_max"]})
        if jr > cfg["judge_failure_rate_max"]:
            fire("threshold", "judge_failure_rate", "medium", round(jr, 3),
                 cfg["judge_failure_rate_max"], "global",
                 f"{len(jfail)}/{len(judge)} evaluaciones del judge fallaron ({jr:.0%}).")

    # 4. latencia p95 de la traza (ataque entero)
    p95 = (a.get("latency", {}).get("traces", {}) or {}).get("p95")
    if p95 is not None:
        lim_ms = cfg["latency_p95_trace_max_s"] * 1000
        checks.append({"check": "latency_p95_trace_s", "value": round(p95 / 1000, 1),
                       "max": cfg["latency_p95_trace_max_s"]})
        if p95 > lim_ms:
            fire("threshold", "latency_p95", "low", round(p95 / 1000, 1),
                 cfg["latency_p95_trace_max_s"], "global",
                 f"p95 de la traza {p95/1000:.0f}s (> {cfg['latency_p95_trace_max_s']}s).")

    # 5. anomalías (z-score sobre series diarias)
    trends = a.get("trends", [])
    anomaly_info = {}
    for key, sev, label in (("problems", "high", "problemas/día"),
                            ("tool_error_rate", "medium", "tasa de error/día")):
        series = [d.get(key) or 0 for d in trends]
        an = _anomaly(series, cfg["anomaly_z"], int(cfg["anomaly_min_history"]))
        anomaly_info[key] = an or ("sin historia suficiente"
                                   if len(series) < int(cfg["anomaly_min_history"]) + 1 else "normal")
        if an:
            fire("anomaly", key, sev, an["last"], None, "daily",
                 f"Anomalía en {label}: {an['last']} vs media {an['mean']}±{an['std']} "
                 f"(z={an['z']} ≥ {cfg['anomaly_z']}).")

    # 6. última corrida de regresión fallida
    runs = store.list_regression_runs(limit=1)
    if runs and runs[0].get("passed") == 0:
        fire("regression", "regression", "high", runs[0].get("regressed"), 0, runs[0].get("dataset"),
             f"La suite de regresión falló en '{runs[0].get('dataset')}' "
             f"({runs[0].get('regressed')} grupo(s) regresaron).")

    return {"enabled": True, "window_days": window, "created": len(created), "alerts": created,
            "checks": checks, "anomaly": anomaly_info,
            "active_total": len(store.list_alerts(status="active"))}
