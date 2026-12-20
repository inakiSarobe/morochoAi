"""pipeline.py — Orquesta la evaluación de una traza (job): normaliza + detecta + persiste.

Se llama:
  - en `on_complete` (async, por ataque) → no bloquea al usuario (#27).
  - en backfill (jobs históricos).
Idempotente: reemplaza los obs_events y las evaluaciones de capa 'rule' de la traza (respeta reviews
humanas). El LLM judge (Fase 4) se enganchará acá como una capa aparte.
"""
from __future__ import annotations

from memory import store as mem_store
from eval import store as eval_store, normalize, detectors


def process_job(job_id: str) -> dict[str, int]:
    """Normaliza a obs_events + corre detectores determinísticos. Devuelve conteos."""
    events = normalize.normalize_job(job_id)
    eval_store.delete_events_for_trace(job_id)
    n_ev = eval_store.insert_events(events)

    eval_store.delete_evaluations_for_trace(job_id, layer="rule")   # re-evalúa reglas (no toca reviews)
    evals = detectors.detect(events)
    for e in evals:
        eval_store.add_evaluation(
            tenant=e["tenant"], conversation=e["conversation"], trace_id=e["trace_id"],
            layer=e["layer"], evaluator=e["evaluator"], evaluator_version=e["evaluator_version"],
            category=e["category"], label=e["label"], severity=e["severity"],
            score=e["score"], confidence=e["confidence"], reason=e["reason"], evidence=e["evidence"])
    return {"events": n_ev, "evaluations": len(evals)}


def backfill(force: bool = False) -> dict[str, int]:
    """Procesa TODOS los jobs conocidos (para poblar el histórico)."""
    jobs = mem_store.all_jobs()
    tot_ev = tot_eval = 0
    for j in jobs:
        r = process_job(j["job_id"])
        tot_ev += r["events"]; tot_eval += r["evaluations"]
    return {"jobs": len(jobs), "events": tot_ev, "evaluations": tot_eval}
