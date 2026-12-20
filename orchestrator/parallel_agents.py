"""parallel_agents.py — Conecta el planner/cola (plan_steps) con el run REAL de agentes.

Lanza hasta `max_workers` pasos PENDIENTES del plan como jobs de agente EN PARALELO, reusando el
MISMO camino que un turno normal: build_job (claude_cmd) -> create_job (bridge). Cada job, al
terminar, marca su paso del plan (done/failed) via `on_complete`.

Es ADITIVO: no toca el relay secuencial ni el loop existente; se dispara explicitamente (p. ej.
el endpoint /api/plan/run). Las cuentas/budget siguen manejandose como en cualquier job (el bridge
y el pool); cada job corre con el env que arma build_job.

Dependencias INYECTADAS (para testear con mocks y no acoplar):
  - build_job_fn(engagement, message) -> {"argv", "cwd", "env", ...}
  - create_job_fn(job_id, argv, cwd, *, owner_id, env, on_complete) -> job
"""
from __future__ import annotations

import asyncio
from typing import Any, Callable

from memory import store


class NoAccountAvailable(Exception):
    """El pool no tiene una cuenta disponible: el paso se re-encola y no se lanzan mas por ahora."""


class NoQuota(Exception):
    """El usuario llego al tope mensual de ataques de su plan: el paso se re-encola y se corta la corrida."""


def _step_message(step: dict[str, Any]) -> str:
    """Arma el mensaje/prompt del agente a partir del paso del plan."""
    parts = [str(step.get("intent", "")).strip()]
    if step.get("target"):
        parts.append(f"Objetivo / alcance: {step['target']}")
    if step.get("agent"):
        parts.append(f"Agente sugerido para este paso: {step['agent']}")
    return "\n".join(p for p in parts if p)


def launch_pending_steps(engagement: str, build_job_fn: Callable[..., dict],
                         create_job_fn: Callable[..., Any], max_workers: int = 3,
                         owner_id: int | None = None, job_prefix: str = "plan",
                         worker_name: str = "pw") -> dict[str, Any]:
    """Toma hasta `max_workers` pasos PENDIENTES y los lanza como jobs de agente en paralelo.

    Devuelve {"launched": [{step_id, job_id}], "count"}. Al terminar cada job, `on_complete` marca
    el paso del plan (done si returncode==0, si no failed). Llamar de nuevo para lanzar mas cuando
    haya capacidad y pendientes. El claim es atomico: dos llamadas concurrentes no pisan pasos."""
    launched: list[dict[str, Any]] = []
    for _ in range(max(1, int(max_workers))):
        step = store.plan_claim(engagement, worker=worker_name)
        if step is None:
            break  # no hay mas pendientes
        sid = int(step["id"])
        message = _step_message(step)
        try:
            spec = build_job_fn(engagement, message)
        except NoAccountAvailable:
            store.plan_requeue(sid)   # no hay cuenta del pool -> vuelve a pending y cortamos
            break
        except Exception as e:  # noqa: BLE001
            store.plan_complete(sid, result=f"build_job fallo: {e}", status="failed")
            continue
        job_id = f"{job_prefix}-{engagement}-{sid}"

        def _on_complete(job: Any, _sid: int = sid, _jid: str = job_id) -> None:
            if getattr(job, "status", "") == "cancelled":   # no pisar el texto del operador
                store.plan_complete(_sid, result="cancelado por el operador", status="failed")
                return
            rc = getattr(job, "returncode", None)
            status = "done" if rc == 0 else "failed"
            store.plan_complete(_sid, result=f"job {getattr(job, 'id', _jid)} rc={rc}", status=status)

        try:
            create_job_fn(job_id, spec["argv"], spec.get("cwd"),
                          owner_id=owner_id, env=spec.get("env"), on_complete=_on_complete)
            launched.append({"step_id": sid, "job_id": job_id})
        except Exception as e:  # noqa: BLE001
            store.plan_complete(sid, result=f"create_job fallo: {e}", status="failed")

    return {"launched": launched, "count": len(launched)}


async def alaunch_pending_steps(engagement: str, build_job_fn: Callable[..., dict],
                                create_job_fn: Callable[..., Any], max_workers: int = 3,
                                owner_id: int | None = None, job_prefix: str = "plan") -> dict[str, Any]:
    """Version ASYNC del launcher, pensada para un dispatcher CONTINUO (drena la cola con N slots).

    - No bloquea el event loop: build_job_fn corre en un hilo (asyncio.to_thread).
    - Asigna un SLOT real w1..wN (el menor libre entre los in_progress del engagement).
    - Guarda job_id/worker/started_ts con plan_mark_started.
    - El llamador DEBE serializar las corridas del mismo engagement (un asyncio.Lock por engagement),
      asi dos jobs que terminan juntos no sobre-lanzan.

    Devuelve {"launched":[{step_id,job_id,worker}], "count", "stop_reason"}.
    stop_reason: None (lleno), "cola vacia" (no hay pending) o "sin cuenta del pool"."""
    max_workers = max(1, min(int(max_workers or 1), 5))
    inprog = store.plan_list(engagement, "in_progress")
    occupied = {(stp.get("worker") or "") for stp in inprog}
    free = [f"w{i}" for i in range(1, max_workers + 1) if f"w{i}" not in occupied]
    launched: list[dict[str, Any]] = []
    stop_reason: str | None = None

    while free:
        step = store.plan_claim(engagement, worker="pending")
        if step is None:
            stop_reason = "cola vacia"
            break
        sid = int(step["id"])
        message = _step_message(step)
        try:
            spec = await asyncio.to_thread(build_job_fn, engagement, message)
        except NoAccountAvailable:
            store.plan_requeue(sid)
            stop_reason = "sin cuenta del pool"
            break
        except NoQuota:
            store.plan_requeue(sid)
            stop_reason = "sin cuota"
            break
        except Exception as e:  # noqa: BLE001
            store.plan_complete(sid, result=f"build_job fallo: {e}", status="failed")
            continue
        slot = free.pop(0)
        job_id = f"{job_prefix}-{engagement}-{sid}"
        psid = (spec.get("env") or {}).get("RTAI_POOL_SESSION_ID")
        store.plan_mark_started(sid, job_id, slot, psid)

        def _on_complete(job: Any, _sid: int = sid, _jid: str = job_id) -> None:
            if getattr(job, "status", "") == "cancelled":   # no pisar el texto del operador
                store.plan_complete(_sid, result="cancelado por el operador", status="failed")
                return
            rc = getattr(job, "returncode", None)
            status = "done" if rc == 0 else "failed"
            store.plan_complete(_sid, result=f"job {getattr(job, 'id', _jid)} rc={rc}", status=status)

        try:
            create_job_fn(job_id, spec["argv"], spec.get("cwd"),
                          owner_id=owner_id, env=spec.get("env"), on_complete=_on_complete)
            launched.append({"step_id": sid, "job_id": job_id, "worker": slot})
        except Exception as e:  # noqa: BLE001
            store.plan_complete(sid, result=f"create_job fallo: {e}", status="failed")
            free.insert(0, slot)

    return {"launched": launched, "count": len(launched), "stop_reason": stop_reason}
