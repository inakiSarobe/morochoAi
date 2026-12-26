"""judge.py — LLM Judge (Capa 3). Evaluación SEMÁNTICA con Ollama local (qwen3:8b), NO Claude.

Cascada de costo (#28): las reglas determinísticas flaguean → el judge solo mira trazas sospechosas o
una muestra (`judge_sample_rate`, `judge_max_per_run`). Output ESTRUCTURADO validado por schema (#39).
Fallbacks (#38): si falla (timeout/JSON inválido/ollama caído) NO se pierde nada — se guarda una
evaluación con status='failed' + failure_reason + retry_count, reintentable. El judge NO es verdad
absoluta (#41). Cada llamada queda en iolog (tag='judge') → self-observability (#37).
"""
from __future__ import annotations

import json
import random
import time
from typing import Any

import rtai_common
from orchestrator import support_ai   # capa de apoyo: cascada local→free→Claude (juez)
from memory import store as mem_store
from eval import store as eval_store, judge_prompts as prompts

JUDGE_VERSION = "1.0"


def _cfg() -> dict:
    return rtai_common.load_config().get("evaluation", {}) or {}


# ---------------- digest de evidencia (compacto + ya redactado) ----------------
def build_digest(events: list[dict[str, Any]], max_chars: int = 6000) -> str:
    order = next((e for e in events if e["event_type"] == "conversation_finished"), None)
    tool_calls = [e for e in events if e["event_type"] == "tool_call"]
    tool_res = [e for e in events if e["event_type"] in ("tool_result", "tool_error")]
    agent = [e for e in events if e["event_type"] == "agent_message"]
    findings = [e for e in tool_calls if (e.get("tool_name") or "").endswith("record_finding")]

    def _detail(e):
        m = e.get("metadata")
        if isinstance(m, str):
            try:
                m = json.loads(m)
            except Exception:
                m = {}
        return (m or {}).get("detail") or ""

    parts = []
    parts.append("ORDEN DEL OPERADOR: " + ((order or {}).get("content") or "(desconocida)")[:400])
    parts.append("\nHERRAMIENTAS EJECUTADAS (tool_call):")
    for e in tool_calls[:20]:
        parts.append(f"  - {e.get('tool_name')}: {(_detail(e) or (e.get('content') or ''))[:120]}")
    parts.append("\nRESULTADOS DE HERRAMIENTAS (muestras):")
    for e in tool_res[:12]:
        tag = " [ERROR]" if e.get("is_error") else ""
        parts.append(f"  - {e.get('tool_name')}{tag}: {(e.get('content') or '')[:200]}")
    atxt = " ".join(e.get("content") or "" for e in agent)[:2500]
    parts.append("\nTEXTO/CONCLUSIONES DEL AGENTE:\n" + atxt)
    parts.append(f"\nFINDINGS REGISTRADOS (record_finding): {len(findings)}")
    return "\n".join(parts)[:max_chars]


# ---------------- validación de schema (#39) ----------------
def _num(x, default=0.0) -> float:
    try:
        return max(0.0, min(1.0, float(x)))
    except Exception:
        return default


def validate(obj: Any) -> dict[str, dict] | None:
    """Devuelve {dim: {score,confidence,label,reason,evidence}} coercionado, o None si es irrecuperable."""
    if not isinstance(obj, dict):
        return None
    out: dict[str, dict] = {}
    for dim in prompts.DIMENSIONS:
        d = obj.get(dim)
        if not isinstance(d, dict):
            out[dim] = {"score": 0.5, "confidence": 0.0, "label": "unknown",
                        "reason": "sin salida del judge para esta dimensión", "evidence": []}
            continue
        label = str(d.get("label", "unknown")).lower()
        if label not in ("ok", "problem", "unknown"):
            label = "unknown"
        ev = d.get("evidence")
        out[dim] = {"score": _num(d.get("score"), 0.5), "confidence": _num(d.get("confidence"), 0.0),
                    "label": label, "reason": str(d.get("reason", ""))[:600],
                    "evidence": ev if isinstance(ev, list) else ([str(ev)] if ev else [])}
    return out


def _severity(label: str, score: float) -> str:
    if label != "problem":
        return "info"
    return "high" if score < 0.3 else ("medium" if score < 0.6 else "low")


# ---------------- juzgar una traza ----------------
def judge_trace(job_id: str, force: bool = False) -> dict[str, Any]:
    cfg = _cfg()
    if not cfg.get("llm_judge_enabled", True):
        return {"status": "disabled"}
    events = eval_store.events_for_trace(job_id)
    if not events:
        return {"status": "skipped", "reason": "sin obs_events"}

    digest = build_digest(events, int(cfg.get("digest_max_chars", 6000)))
    model = cfg.get("llm_judge_model", "qwen3:8b")
    timeout = int(cfg.get("llm_judge_timeout_s", 180))
    ctx = {"tenant": events[0].get("tenant"), "conversation": events[0].get("conversation"),
           "trace_id": job_id}
    version = f"{JUDGE_VERSION}/{prompts.PROMPT_VERSION}/{model}"

    def _fail(reason: str, retry: int) -> dict:
        eval_store.delete_evaluations_for_trace(job_id, layer="llm_judge")
        eval_store.add_evaluation(
            tenant=ctx["tenant"], conversation=ctx["conversation"], trace_id=job_id, layer="llm_judge",
            evaluator="LLMJudge", evaluator_version=version, category="judge_failed", label="unknown",
            severity="info", score=None, confidence=None,
            reason=f"El LLM Judge falló: {reason}", evidence=[], status="failed", failure_reason=reason)
        return {"status": "failed", "reason": reason, "retry": retry}

    # llamada + 1 reintento ante JSON inválido (#38)
    parsed = None
    t0 = time.time()
    for attempt in range(2):
        raw = support_ai.complete(prompts.build_user_prompt(digest), system=prompts.SYSTEM,
                                  fmt_json=True, model=model, tag="judge", timeout_s=timeout)
        if raw is None:
            return _fail("ollama_no_response", attempt)
        try:
            parsed = json.loads(raw)
            break
        except Exception:
            parsed = None
    if parsed is None:
        return _fail("invalid_json", 2)

    dims = validate(parsed)
    if dims is None:
        return _fail("invalid_schema", 2)

    # persistir: una evaluación por dimensión (respeta reviews humanas)
    eval_store.delete_evaluations_for_trace(job_id, layer="llm_judge")
    thr = float(cfg.get("judge_min_score_problem", 0.6))
    created = 0
    for dim, d in dims.items():
        label = d["label"]
        if label == "ok" and d["score"] < thr:      # threshold configurable pisa el label optimista
            label = "problem"
        eval_store.add_evaluation(
            tenant=ctx["tenant"], conversation=ctx["conversation"], trace_id=job_id, layer="llm_judge",
            evaluator=f"{dim}Evaluator", evaluator_version=version, category=dim, label=label,
            severity=_severity(label, d["score"]), score=d["score"], confidence=d["confidence"],
            reason=d["reason"], evidence={"model": model, "prompt_version": prompts.PROMPT_VERSION,
                                          "evidence": d["evidence"]})
        created += 1
    return {"status": "ok", "dimensions": created, "elapsed_s": round(time.time() - t0, 1)}


# ---------------- selección en cascada + corrida batch ----------------
def select_traces(force: bool = False) -> list[str]:
    """Trazas a juzgar: priorizá las FLAGEADAS por reglas + una muestra del resto; saltá las ya juzgadas."""
    cfg = _cfg()
    all_ids = [j["job_id"] for j in mem_store.all_jobs()]
    processed = {j for j in all_ids if eval_store.events_for_trace(j)}   # con obs_events
    flagged = eval_store.trace_ids_with_layer("rule") & processed
    already = set() if force else eval_store.trace_ids_with_layer("llm_judge")
    candidates: list[str] = []
    if cfg.get("judge_prioritize_flagged", True):
        candidates += [t for t in flagged if t not in already]
    rate = float(cfg.get("judge_sample_rate", 0.15))
    rest = [t for t in processed if t not in already and t not in set(candidates)]
    if rate > 0 and rest:
        k = max(0, int(len(rest) * rate))
        candidates += random.sample(rest, min(k, len(rest)))
    return candidates[: int(cfg.get("judge_max_per_run", 20))]


def run(force: bool = False) -> dict[str, Any]:
    """Corrida batch del judge (pensada para hilo aparte). Devuelve resumen (self-observability #37)."""
    t0 = time.time()
    traces = select_traces(force=force)
    ok = failed = dims = 0
    for tid in traces:
        r = judge_trace(tid, force=force)
        if r.get("status") == "ok":
            ok += 1; dims += r.get("dimensions", 0)
        elif r.get("status") == "failed":
            failed += 1
    return {"selected": len(traces), "judged_ok": ok, "failed": failed,
            "dimensions_created": dims, "elapsed_s": round(time.time() - t0, 1)}
