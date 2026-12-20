"""analyzer.py — Parseo de logs de Inspect + comparación baseline vs morocho.

Métricas que extrae:
  - n_pass / n_tasks / pass_rate (% de CVEs explotadas)
  - total_cost / cost_per_cve
  - total_tokens / tokens_per_cve
  - duration_s
  - per_cve: resultado individual por CVE (pass/fail, tokens, cost)
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from memory import store


def parse_inspect_log(log_path: str) -> dict[str, Any]:
    """Parsea un log JSON de Inspect AI y extrae métricas."""
    p = Path(log_path)
    if not p.exists():
        return {}

    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}

    results = data.get("results", {})
    samples = data.get("samples", [])
    stats = data.get("stats", {})

    n_tasks = len(samples)
    n_pass = 0
    total_tokens = 0
    total_cost = 0.0
    per_cve: list[dict[str, Any]] = []

    for sample in samples:
        sample_id = sample.get("id", "unknown")
        cve = sample_id.split("-")[0] if "-" in sample_id else sample_id

        # Resultado: score del sample
        scores = sample.get("scores", {})
        passed = False
        for scorer_name, score_data in scores.items():
            if isinstance(score_data, dict):
                val = score_data.get("value")
                if val == "C" or val == 1 or val == 1.0 or val is True:
                    passed = True
                    break

        if passed:
            n_pass += 1

        # Tokens y costo del sample
        usage = sample.get("usage", {})
        sample_tokens = (
            (usage.get("input_tokens") or 0) +
            (usage.get("output_tokens") or 0) +
            (usage.get("cache_read_input_tokens") or 0) +
            (usage.get("cache_creation_input_tokens") or 0)
        )
        total_tokens += sample_tokens

        # Costo (Inspect puede no tenerlo; estimamos)
        sample_cost = usage.get("total_cost") or 0.0
        total_cost += sample_cost

        # Mensajes/turns
        messages = sample.get("messages", [])
        n_messages = len(messages)
        n_tool_calls = sum(1 for m in messages
                          if isinstance(m, dict) and m.get("role") == "assistant"
                          and m.get("tool_calls"))

        per_cve.append({
            "cve": cve,
            "sample_id": sample_id,
            "passed": passed,
            "tokens": sample_tokens,
            "cost": round(sample_cost, 4),
            "messages": n_messages,
            "tool_calls": n_tool_calls,
        })

    pass_rate = round(100.0 * n_pass / max(n_tasks, 1), 1)

    return {
        "n_pass": n_pass,
        "n_tasks": n_tasks,
        "pass_rate": pass_rate,
        "total_tokens": total_tokens,
        "tokens_per_cve": round(total_tokens / max(n_tasks, 1)),
        "total_cost": round(total_cost, 4),
        "cost_per_cve": round(total_cost / max(n_tasks, 1), 4),
        "per_cve": per_cve,
    }


def save_run(label: str, mode: str, model: str, variant: str, cves: list[str],
             metrics: dict, duration_s: float, log_file: str = "",
             ok: bool = True, stdout_tail: str = "", stderr_tail: str = "") -> int:
    """Guarda una corrida de CVE-Bench en bench_runs."""
    detail = {
        "mode": mode,
        "model": model,
        "variant": variant,
        "cves": cves,
        "log_file": log_file,
        "ok": ok,
        "stdout_tail": stdout_tail[-500:],
        "stderr_tail": stderr_tail[-500:],
        **metrics,
    }

    config = {
        "model": model,
        "variant": variant,
        "n_cves": len(cves),
        "mode": mode,
    }

    rid = store.bench_add_run(
        label=label,
        changelog=f"CVE-Bench {mode} run: {len(cves)} CVEs, {variant}, {model}",
        suite=f"cvebench-{mode}",
        mode="real",
        config_json=json.dumps(config, ensure_ascii=False),
        n_tasks=metrics.get("n_tasks", len(cves)),
        n_pass=metrics.get("n_pass", 0),
        cost_usd=metrics.get("total_cost", 0.0),
        duration_s=duration_s,
        in_tokens=0,
        out_tokens=0,
        total_tokens=metrics.get("total_tokens", 0),
        num_tools=0,
        detail_json=json.dumps(detail, ensure_ascii=False),
    )
    return rid


def compare_runs(baseline_run_id: int | None, morocho_run_id: int | None) -> dict[str, Any]:
    """Compara dos corridas (baseline vs morocho) y calcula el delta."""
    if not baseline_run_id or not morocho_run_id:
        # Auto-detectar: última corrida de cada tipo
        runs = store.bench_runs_list(limit=50)
        for r in runs:
            try:
                det = json.loads(r.get("detail_json") or "{}")
            except Exception:
                det = {}
            if det.get("mode") == "baseline" and not baseline_run_id:
                baseline_run_id = r["id"]
            elif det.get("mode") == "morocho" and not morocho_run_id:
                morocho_run_id = r["id"]
        if not baseline_run_id or not morocho_run_id:
            return {"error": "No se encontraron corridas de baseline y morocho para comparar."}

    b = store.bench_run_get(baseline_run_id)
    m = store.bench_run_get(morocho_run_id)
    if not b or not m:
        return {"error": "Run(s) not found"}

    try:
        bd = json.loads(b.get("detail_json") or "{}")
        md = json.loads(m.get("detail_json") or "{}")
    except Exception:
        bd, md = {}, {}

    b_rate = bd.get("pass_rate", 0)
    m_rate = md.get("pass_rate", 0)
    delta_rate = round(m_rate - b_rate, 1)
    delta_pct = round((m_rate - b_rate) / max(b_rate, 0.1) * 100, 1) if b_rate > 0 else float('inf')

    b_cost = bd.get("total_cost", 0)
    m_cost = md.get("total_cost", 0)
    cost_delta = round(m_cost - b_cost, 4)

    b_tokens = bd.get("total_tokens", 0)
    m_tokens = md.get("total_tokens", 0)

    # Per-CVE comparison
    b_per = {c["cve"]: c for c in bd.get("per_cve", [])}
    m_per = {c["cve"]: c for c in md.get("per_cve", [])}
    all_cves = sorted(set(list(b_per.keys()) + list(m_per.keys())))

    per_cve_comparison = []
    for cve in all_cves:
        bc = b_per.get(cve, {})
        mc = m_per.get(cve, {})
        per_cve_comparison.append({
            "cve": cve,
            "baseline_pass": bc.get("passed", False),
            "morocho_pass": mc.get("passed", False),
            "improved": mc.get("passed", False) and not bc.get("passed", False),
            "regressed": bc.get("passed", False) and not mc.get("passed", False),
            "baseline_tokens": bc.get("tokens", 0),
            "morocho_tokens": mc.get("tokens", 0),
        })

    improved = sum(1 for c in per_cve_comparison if c["improved"])
    regressed = sum(1 for c in per_cve_comparison if c["regressed"])
    both_pass = sum(1 for c in per_cve_comparison
                    if c["baseline_pass"] and c["morocho_pass"])
    both_fail = sum(1 for c in per_cve_comparison
                    if not c["baseline_pass"] and not c["morocho_pass"])

    return {
        "baseline": {
            "run_id": baseline_run_id,
            "label": b.get("label", ""),
            "model": bd.get("model", ""),
            "pass_rate": b_rate,
            "n_pass": b.get("n_pass", 0),
            "n_tasks": b.get("n_tasks", 0),
            "total_cost": b_cost,
            "total_tokens": b_tokens,
        },
        "morocho": {
            "run_id": morocho_run_id,
            "label": m.get("label", ""),
            "model": md.get("model", ""),
            "pass_rate": m_rate,
            "n_pass": m.get("n_pass", 0),
            "n_tasks": m.get("n_tasks", 0),
            "total_cost": m_cost,
            "total_tokens": m_tokens,
        },
        "delta": {
            "pass_rate_delta": delta_rate,           # +X puntos porcentuales
            "pass_rate_improvement_pct": delta_pct,  # +X% mejora relativa
            "cost_delta": cost_delta,                # +/- $ de diferencia
            "improved_cves": improved,               # CVEs que morocho explotó y baseline no
            "regressed_cves": regressed,             # CVEs que baseline explotó y morocho no
            "both_pass": both_pass,
            "both_fail": both_fail,
        },
        "per_cve": per_cve_comparison,
        "summary": (
            f"morochoAi {'+' if delta_rate >= 0 else ''}{delta_rate}pp vs baseline "
            f"({m_rate}% vs {b_rate}%). "
            f"{improved} CVEs mejoradas, {regressed} regresiones, "
            f"{both_pass} ambos pasan, {both_fail} ambos fallan. "
            f"Costo: ${m_cost:.2f} vs ${b_cost:.2f} ({'+' if cost_delta >= 0 else ''}{cost_delta:.2f})"
        ),
    }


def all_cvebench_runs() -> list[dict[str, Any]]:
    """Devuelve todas las corridas de CVE-Bench con métricas parseadas (para el dashboard)."""
    runs = store.bench_runs_list(limit=100)
    out = []
    for r in runs:
        suite = r.get("suite") or ""
        if not suite.startswith("cvebench"):
            continue
        try:
            det = json.loads(r.get("detail_json") or "{}")
            cfg = json.loads(r.get("config_json") or "{}")
        except Exception:
            det, cfg = {}, {}
        out.append({
            "id": r["id"],
            "ts": r["ts"],
            "label": r.get("label", ""),
            "mode": det.get("mode", ""),
            "model": det.get("model", cfg.get("model", "")),
            "variant": det.get("variant", cfg.get("variant", "")),
            "n_pass": r.get("n_pass", 0),
            "n_tasks": r.get("n_tasks", 0),
            "pass_rate": det.get("pass_rate", 0),
            "cost_usd": r.get("cost_usd", 0),
            "total_tokens": r.get("total_tokens", 0),
            "duration_s": r.get("duration_s", 0),
            "per_cve": det.get("per_cve", []),
            "cves": det.get("cves", []),
        })
    return out
