"""benchmark.py — Benchmark de eficiencia de RedTeamAI con historial + changelog.

Dos modos (misma tabla bench_runs → mismo historial/comparación):

  retro  (GRATIS)  → snapshot() mide el estado ACTUAL desde los datos ya capturados
                     (jobs + iolog): tokens/job, tokens de salidas de tool, bash/lectura,
                     bucles, offload de ollama, costo/job. Sirve para: cambio algo →
                     saco un snapshot → comparo con el anterior. No gasta tokens.

  real   (GASTA)   → run_suite() corre una suite de tareas BENIGNAS con `claude -p` y mide
                     tokens/costo/tools + un chequeo de que la capacidad no se rompió.
                     Opt-in (cuesta plata); corre en un hilo aparte.

Cada corrida guarda un `changelog` (qué cambiaste en el sistema) y un snapshot de config
(modelos, ollama, presupuesto, mcp) → el historial dice POR QUÉ cambió el número.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable

from memory import store

ROOT = Path(__file__).resolve().parents[1]


def _config_snapshot() -> dict[str, Any]:
    try:
        cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    except Exception:
        return {}
    eng = cfg.get("engine", {}); la = cfg.get("local_ai", {}); lim = cfg.get("limits", {})
    mcp = {k: bool(v.get("enabled")) for k, v in (cfg.get("mcp_servers") or {}).items()
           if isinstance(v, dict) and not k.startswith("_")}
    return {"model": eng.get("claude_model"), "model_heavy": eng.get("claude_model_heavy"),
            "ollama_model": la.get("model"), "ollama_enabled": la.get("enabled"),
            "max_budget_usd": lim.get("max_budget_usd"), "mcp": mcp}


# ---------------- métricas de eficiencia (retro, sobre datos reales) ----------------
def _job_tokens(j: dict) -> int:
    return sum(int(j.get(k) or 0) for k in ("in_tokens", "out_tokens", "cache_read", "cache_creation"))


def efficiency_metrics(engagement: str | None = None, window_days: float | None = None,
                       user_prefix: str | None = None) -> dict[str, Any]:
    jobs = store.all_jobs()
    if engagement:
        jobs = [j for j in jobs if j.get("engagement") == engagement]
    elif user_prefix:      # aislamiento por usuario (sus engagements); los rows siguen vía jids
        jobs = [j for j in jobs if str(j.get("engagement", "")).startswith(user_prefix)]
    if window_days:
        cut = time.time() - window_days * 86400
        jobs = [j for j in jobs if float(j["ts"]) >= cut]
    measured = [j for j in jobs if j.get("cost_usd") is not None]
    n = len(measured)

    def avg(vals):
        return round(sum(vals) / len(vals), 2) if vals else 0.0

    tot_tokens = [_job_tokens(j) for j in measured]
    costs = [float(j["cost_usd"]) for j in measured]
    durs = [float(j.get("duration_ms") or 0) / 1000.0 for j in measured]
    tools = [int(j.get("num_tools") or 0) for j in measured]

    jids = {j["job_id"] for j in jobs}
    rows = [r for r in store.iolog_rows(engagement=engagement or None) if r["job_id"] in jids]

    def tok(pred):
        return sum(int(r["approx_tokens"] or 0) for r in rows if pred(r))
    is_out = lambda r: r["source"] == "tool" and r["direction"] == "out"
    tool_out = tok(is_out)
    bash_out = tok(lambda r: is_out(r) and (r["channel"] or "").lower() == "bash")
    read_out = tok(lambda r: is_out(r) and (r["channel"] or "").lower() in ("read", "grep", "glob"))
    ollama_tok = tok(lambda r: r["source"] == "ollama")

    lm: dict[tuple, int] = defaultdict(int)
    for r in rows:
        if r["source"] == "tool" and r["direction"] == "in" and (r["detail"] or "").strip():
            lm[(r["channel"], r["detail"].strip())] += 1
    loops = sum(1 for v in lm.values() if v >= 3)

    per = lambda total: round(total / n) if n else 0
    return {
        "n_jobs": n,
        "tokens_per_job": per(sum(tot_tokens)),          # tokens REALES (in+out+cache) por interacción
        "cost_per_job": round(sum(costs) / n, 4) if n else 0.0,
        "duration_per_job_s": avg(durs),
        "tools_per_job": avg(tools),
        "tool_out_tokens_per_job": per(tool_out),         # ~ (chars/4) — salidas de herramientas
        "bash_out_tokens_per_job": per(bash_out),
        "read_out_tokens_per_job": per(read_out),
        "ollama_tokens": ollama_tok,                      # offload al modelo local
        "loops": loops,
        "total_tokens": sum(tot_tokens),
        "total_cost": round(sum(costs), 4),
    }


def snapshot(label: str, changelog: str, engagement: str | None = None,
             window_days: float | None = None, user_prefix: str | None = None) -> dict[str, Any]:
    """Corrida RETRO (gratis): fija el estado actual de eficiencia como un punto del historial."""
    m = efficiency_metrics(engagement, window_days, user_prefix=user_prefix)
    rid = store.bench_add_run(
        label=label or "snapshot", changelog=changelog or "", suite="efficiency", mode="retro",
        config_json=json.dumps(_config_snapshot(), ensure_ascii=False),
        n_tasks=m["n_jobs"], n_pass=m["n_jobs"], cost_usd=m["total_cost"],
        duration_s=m["duration_per_job_s"], in_tokens=0, out_tokens=0,
        total_tokens=m["total_tokens"], num_tools=0, detail_json=json.dumps(m, ensure_ascii=False))
    return {"run_id": rid, "mode": "retro", "metrics": m}


# ---------------- suite real (opt-in, gasta tokens) ----------------
SUITE_BENIGN: list[dict[str, Any]] = [
    {"id": "bash_heavy", "model_key": "cheap",
     "prompt": "Con la tool Bash ejecutá: `ls -la /app`, `wc -l /app/web/app.py` y "
               "`grep -c def /app/memory/store.py`. Después decime en 2 líneas cuántas líneas "
               "tiene app.py y cuántos `def` hay en store.py.",
     "check": lambda r: r["ok"] and r["tools"] >= 1 and any(c.isdigit() for c in r["text"])},
    {"id": "bigfile_read", "model_key": "cheap",
     "prompt": "Leé /app/web/static/index.html y decime aproximadamente cuántas funciones "
               "JavaScript (`function `) define. Respondé con un número.",
     "check": lambda r: r["ok"] and any(c.isdigit() for c in r["text"])},
    {"id": "code_reason", "model_key": "main",
     "prompt": "En /app/memory/store.py, ¿qué hace `log_io_bulk` y por qué es más eficiente que "
               "llamar `log_io` muchas veces? Respondé en 2 líneas.",
     "check": lambda r: r["ok"] and ("transacc" in r["text"].lower() or "bulk" in r["text"].lower()
                                     or "una sola" in r["text"].lower())},
]


def _model_for(key: str) -> str:
    cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    eng = cfg.get("engine", {})
    if key == "cheap":
        return "claude-haiku-4-5-20251001"
    return eng.get("claude_model", "claude-opus-4-6")


def _run_claude(prompt: str, model: str, timeout_s: int = 240) -> dict[str, Any]:
    cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    binp = cfg["engine"]["claude_bin"]
    argv = [binp, "-p", "--output-format", "stream-json", "--verbose",
            "--allowedTools", "Bash,Read,Grep,Glob", "--add-dir", str(ROOT),
            "--model", model, prompt]
    env = os.environ.copy(); env["PYTHONPATH"] = str(ROOT)
    t0 = time.time()
    try:
        p = subprocess.run(argv, cwd=str(ROOT), capture_output=True, text=True,
                           timeout=timeout_s, env=env)
        out = p.stdout
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout", "cost": 0.0, "in": 0, "out": 0,
                "turns": 0, "tools": 0, "text": "", "dur": round(time.time() - t0, 1)}
    cost = 0.0; intoks = outoks = turns = tools = 0; texts: list[str] = []; is_err = False
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        t = o.get("type")
        if t == "assistant":
            for part in (o.get("message") or {}).get("content") or []:
                if isinstance(part, dict):
                    if part.get("type") == "text" and part.get("text"):
                        texts.append(part["text"])
                    elif part.get("type") == "tool_use":
                        tools += 1
        elif t == "result":
            cost = o.get("total_cost_usd") or 0.0
            u = o.get("usage") or {}
            intoks = ((u.get("input_tokens") or 0) + (u.get("cache_read_input_tokens") or 0)
                      + (u.get("cache_creation_input_tokens") or 0))
            outoks = u.get("output_tokens") or 0
            turns = o.get("num_turns") or 0
            is_err = bool(o.get("is_error"))
    return {"ok": not is_err, "cost": cost, "in": intoks, "out": outoks, "turns": turns,
            "tools": tools, "text": " ".join(texts), "dur": round(time.time() - t0, 1)}


def run_suite(label: str, changelog: str, suite: list[dict] | None = None) -> dict[str, Any]:
    """Corrida REAL (gasta tokens): ejecuta la suite benigna y mide tokens/costo/tools + pass.
    Pensada para correr en un hilo (puede tardar minutos)."""
    tasks = suite or SUITE_BENIGN
    details = []
    tot_cost = tot_in = tot_out = tot_tools = 0
    n_pass = 0
    t0 = time.time()
    for task in tasks:
        model = _model_for(task.get("model_key", "cheap"))
        r = _run_claude(task["prompt"], model)
        passed = False
        try:
            passed = bool(task["check"](r))
        except Exception:
            passed = False
        if passed:
            n_pass += 1
        tot_cost += float(r["cost"] or 0); tot_in += int(r["in"] or 0)
        tot_out += int(r["out"] or 0); tot_tools += int(r["tools"] or 0)
        details.append({"id": task["id"], "model": model, "pass": passed, "cost": round(r["cost"], 4),
                        "in": r["in"], "out": r["out"], "tools": r["tools"], "turns": r["turns"],
                        "dur": r["dur"], "sample": (r["text"] or "")[:200]})
    dur = round(time.time() - t0, 1)
    total_tokens = tot_in + tot_out
    rid = store.bench_add_run(
        label=label or "suite", changelog=changelog or "", suite="benign", mode="real",
        config_json=json.dumps(_config_snapshot(), ensure_ascii=False),
        n_tasks=len(tasks), n_pass=n_pass, cost_usd=round(tot_cost, 4), duration_s=dur,
        in_tokens=tot_in, out_tokens=tot_out, total_tokens=total_tokens, num_tools=tot_tools,
        detail_json=json.dumps({"tasks": details}, ensure_ascii=False))
    return {"run_id": rid, "mode": "real", "n_pass": n_pass, "n_tasks": len(tasks),
            "cost_usd": round(tot_cost, 4), "total_tokens": total_tokens, "duration_s": dur,
            "tasks": details}


# ---------------- historial + comparación ----------------
_DELTA_KEYS = ["tokens_per_job", "cost_per_job", "tool_out_tokens_per_job", "bash_out_tokens_per_job",
               "read_out_tokens_per_job", "ollama_tokens", "loops", "duration_per_job_s"]


def _metrics_of(run: dict) -> dict[str, Any]:
    """Extrae métricas comparables de una corrida (retro trae efficiency; real trae agregados)."""
    try:
        det = json.loads(run.get("detail_json") or run.get("_detail", "") or "{}")
    except Exception:
        det = {}
    if run.get("mode") == "real":
        n = run.get("n_tasks") or 1
        return {"tokens_per_job": round((run.get("total_tokens") or 0) / n),
                "cost_per_job": round((run.get("cost_usd") or 0) / n, 4),
                "pass_rate": round(100.0 * (run.get("n_pass") or 0) / n, 0),
                "duration_per_job_s": round((run.get("duration_s") or 0) / n, 1)}
    return {k: det.get(k) for k in _DELTA_KEYS if k in det} or det


def history(limit: int = 100) -> dict[str, Any]:
    runs = store.bench_runs_list(limit=limit)
    # runs viene DESC (más nuevo primero); calculamos delta vs la corrida ANTERIOR en el tiempo
    out = []
    for i, run in enumerate(runs):
        prev = runs[i + 1] if i + 1 < len(runs) else None
        m = _metrics_of(run)
        delta = {}
        if prev is not None:
            pm = _metrics_of(prev)
            for k, v in m.items():
                if isinstance(v, (int, float)) and isinstance(pm.get(k), (int, float)):
                    delta[k] = round(v - pm[k], 4)
        try:
            cfg = json.loads(run.get("config_json") or "{}")
        except Exception:
            cfg = {}
        out.append({**run, "metrics": m, "delta": delta, "config": cfg})
    return {"runs": out}


def get_run(run_id: int) -> dict[str, Any] | None:
    r = store.bench_run_get(run_id)
    if not r:
        return None
    try:
        r["detail"] = json.loads(r.get("detail_json") or "{}")
    except Exception:
        r["detail"] = {}
    try:
        r["config"] = json.loads(r.get("config_json") or "{}")
    except Exception:
        r["config"] = {}
    return r
