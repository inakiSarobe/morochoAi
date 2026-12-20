"""normalize.py — iolog + jobs → obs_events (modelo normalizado con event_type/trace_id).

Reusa la captura existente (`iolog`, poblada por lab/capture) en vez de re-parsear el stream. Cada fila
de iolog se mapea a un evento normalizado con event_type explícito y contenido REDACTADO. Agrega un
evento `conversation_finished` por job con el resumen (costo/tokens/estado). Idempotente por trace_id.
"""
from __future__ import annotations

from typing import Any

from memory import store as mem_store
from eval import store as eval_store, redact
from eval.util import parse_scoped


def _event_type(source: str, direction: str, channel: str) -> tuple[str, str | None]:
    """(event_type, tool_name) según el origen del evento en iolog."""
    if source == "tool":
        return ("tool_call" if direction == "in" else "tool_result"), (channel or "tool")
    if source == "ollama":
        return ("llm_request" if direction == "in" else "llm_response"), None
    if source == "claude":
        if direction == "in":
            return "llm_request", None      # el prompt que recibe Claude (system+contexto+orden)
        return "agent_message", None        # texto que produce el agente
    return "system", None


def normalize_job(job_id: str) -> list[dict[str, Any]]:
    """Devuelve los obs_events (dicts) de un job. NO persiste."""
    job = next((j for j in mem_store.all_jobs() if j["job_id"] == job_id), None)
    engagement = (job or {}).get("engagement") or ""
    tenant, conversation = parse_scoped(engagement)

    rows = mem_store.iolog_for_job(job_id, with_content=True)
    out: list[dict[str, Any]] = []
    for r in rows:
        etype, tool = _event_type(r["source"], r["direction"], r["channel"])
        is_err = int(r.get("is_error") or 0)
        if etype == "tool_result" and is_err:
            etype = "tool_error"
        out.append({
            "event_id": f"e{r['id']}",
            "ts": r["ts"], "tenant": tenant, "conversation": conversation, "trace_id": job_id,
            "turn_idx": r.get("turn_idx"), "event_type": etype, "source": r["source"],
            "tool_name": tool, "status": "error" if is_err else "ok",
            "duration_ms": r.get("duration_ms"), "tokens": r.get("approx_tokens"),
            "cost_usd": None, "is_error": is_err,
            "content": redact.redact(r.get("content") or "", engagement),
            "metadata": {"channel": r.get("channel"), "detail": redact.redact(r.get("detail") or "",
                                                                              engagement)},
        })

    # evento de cierre de la traza (resumen del job)
    if job:
        tok = sum(int(job.get(k) or 0) for k in ("in_tokens", "out_tokens", "cache_read", "cache_creation"))
        out.append({
            "event_id": f"end-{job_id}", "ts": float(job.get("ts") or 0) + (job.get("duration_ms") or 0) / 1000.0,
            "tenant": tenant, "conversation": conversation, "trace_id": job_id, "turn_idx": None,
            "event_type": "conversation_finished", "source": "system", "tool_name": None,
            "status": job.get("status"), "duration_ms": job.get("duration_ms"), "tokens": tok,
            "cost_usd": job.get("cost_usd"), "is_error": 1 if job.get("status") == "failed" else 0,
            "content": redact.redact((job.get("prompt") or "")[:500], engagement),
            "metadata": {"num_turns": job.get("num_turns"), "num_tools": job.get("num_tools"),
                         "model": job.get("model")},
        })
    return out


def persist_job(job_id: str) -> int:
    """Normaliza y persiste (reemplaza) los obs_events del job. Devuelve nº de eventos."""
    events = normalize_job(job_id)
    eval_store.delete_events_for_trace(job_id)
    return eval_store.insert_events(events)
