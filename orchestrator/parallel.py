"""parallel.py — Dispatcher de orquestacion paralela (Fase 1).

Varios WORKERS toman pasos de la cola del plan (memoria: plan_steps) EN PARALELO, sin chocar:
el claim es atomico (store.plan_claim -> UPDATE ... RETURNING), asi que dos workers nunca
agarran el mismo paso. Cada worker procesa su paso con `worker_fn(step) -> (status, result)` y
lo cierra; los demas ven el avance en la memoria compartida (plan_status / findings / kb).

`worker_fn` es INYECTABLE:
  - en tests, un mock;
  - en produccion, el run de un agente (claude_cmd / relay) sobre el intent/target del paso.

El modo EN CADENA sigue disponible: simplemente no se usa este dispatcher (relay.py secuencial).
"""
from __future__ import annotations

import threading
from typing import Any, Callable

from memory import store

# worker_fn recibe el step (dict: id, intent, agent, target, priority) y devuelve (status, result).
WorkerFn = Callable[[dict[str, Any]], "tuple[str, str]"]


def run_parallel(engagement: str, worker_fn: WorkerFn, max_workers: int = 3,
                 max_steps: int = 1000) -> dict[str, Any]:
    """Corre hasta `max_workers` workers en paralelo tomando pasos pendientes del plan hasta vaciar la cola.

    Devuelve {processed, by_worker, summary}. No crea pasos: se agregan con store.plan_add (planner)."""
    processed: list[int] = []
    by_worker: dict[str, int] = {}
    lock = threading.Lock()

    def _loop(wid: str) -> None:
        while True:
            with lock:
                if len(processed) >= max_steps:
                    return
            step = store.plan_claim(engagement, worker=wid)
            if step is None:
                return  # cola vacia -> este worker termina
            try:
                out = worker_fn(step)
                status, result = (out if isinstance(out, tuple) and len(out) == 2 else ("done", str(out)))
            except Exception as e:  # noqa: BLE001  (un worker que falla no tumba al resto)
                status, result = "failed", f"worker error: {e}"
            store.plan_complete(int(step["id"]), result=str(result or ""), status=str(status or "done"))
            with lock:
                processed.append(int(step["id"]))
                by_worker[wid] = by_worker.get(wid, 0) + 1

    n = max(1, int(max_workers))
    threads = [threading.Thread(target=_loop, args=(f"w{i + 1}",), daemon=True) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    return {"processed": len(processed), "by_worker": by_worker,
            "summary": store.plan_summary(engagement)}
