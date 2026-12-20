"""regression.py — Fase 8: suite de regresión sobre un dataset gold.

Un "dataset" es un conjunto de etiquetas de `ground_truth` bajo un nombre (`dataset`). La suite:
  1. (opcional) RE-PROCESA los detectores determinísticos sobre las trazas del dataset → predicciones
     frescas (para cuando cambiaste el CÓDIGO de un detector). Respeta reviews humanas. El LLM judge NO
     se re-corre acá (es caro; se corre aparte con judge.run).
  2. Calcula métricas (P/R/F1) contra la verdad del dataset.
  3. Si se pasa un baseline, compara y decide PASS/FAIL (falla si algún grupo regresó F1 > umbral).
  4. Persiste la corrida en `regression_runs` (historial).

Es el "gate": corré la suite después de tocar un prompt/detector; si baja el F1 en el dataset gold,
FALLA y sabés que empeoraste algo antes de mandarlo.
"""
from __future__ import annotations

from typing import Any

from eval import store, metrics, pipeline


def run_suite(dataset: str = "default", baseline_id: str = "", reprocess: bool = False,
              author: str = "") -> dict[str, Any]:
    gt = store.list_ground_truth(dataset)
    if not gt:
        return {"error": f"dataset '{dataset}' sin ground truth", "dataset": dataset}

    reprocessed = False
    if reprocess:
        traces = sorted({g["trace_id"] for g in gt})
        done = 0
        for t in traces:
            try:
                pipeline.process_job(t)
                done += 1
            except Exception:  # noqa: BLE001  — una traza sin job no debe voltear la suite
                pass
        reprocessed = True

    cur = metrics.compute(dataset)
    out: dict[str, Any] = {"dataset": dataset, "reprocessed": reprocessed, "metrics": cur,
                           "ground_truth": len(gt)}

    if baseline_id:
        reg = metrics.regression(baseline_id, dataset)
        if reg.get("error"):
            out["error"] = reg["error"]
            out["passed"] = None
            return out
        passed = reg.get("regressed", 0) == 0
        out["regression"] = reg
        out["passed"] = passed
        out["run_id"] = store.save_regression_run(
            dataset, baseline_id, passed, reg.get("regressed", 0), reprocessed,
            reg.get("rows", []), author)
    else:
        out["passed"] = None
        out["note"] = "sin baseline: solo métricas actuales (no hay gate). Tomá un snapshot primero."
    return out


def history(limit: int = 20) -> list[dict[str, Any]]:
    return store.list_regression_runs(limit=limit)
