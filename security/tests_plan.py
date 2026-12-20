"""tests_plan.py — Fase 1 (orquestacion): planner persistente + cola + dispatcher paralelo.

Self-contained: DB temporal. Prueba el claim ATOMICO bajo concurrencia real (4 threads, sin duplicados).
Corre con: python security/tests_plan.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from memory import store  # noqa: E402

_N = {"n": 0, "fail": 0}


def check(name: str, cond: bool, detail: object = "") -> None:
    _N["n"] += 1
    if not cond:
        _N["fail"] += 1
    line = f"  [{'PASS' if cond else 'FAIL'}] {name}"
    if not cond and detail != "":
        line += f"  -> {detail!r}"
    print(line)


def run() -> bool:
    tmp = Path(tempfile.mkdtemp()) / "test_plan.db"
    store.DB = tmp
    store._INITED = False
    store.init(force=True)

    eng = "e1"
    s_hi = store.plan_add(eng, "paso alta prioridad", priority=5)
    s_lo = store.plan_add(eng, "paso baja prioridad", priority=0)
    s_mid = store.plan_add(eng, "paso media prioridad", priority=1)

    c1 = store.plan_claim(eng, "wA")
    check("claim 1 = mayor prioridad", bool(c1) and c1["id"] == s_hi, c1)
    c2 = store.plan_claim(eng, "wB")
    check("claim 2 = media", bool(c2) and c2["id"] == s_mid, c2)
    c3 = store.plan_claim(eng, "wC")
    check("claim 3 = baja", bool(c3) and c3["id"] == s_lo, c3)
    c4 = store.plan_claim(eng, "wD")
    check("claim 4 = None (cola vacia)", c4 is None, c4)

    store.plan_complete(s_hi, "listo", "done")
    summ = store.plan_summary(eng)
    check("summary cuenta estados", summ.get("done") == 1 and summ.get("in_progress") == 2, summ)

    # --- dispatcher paralelo: 4 workers, 30 pasos, claim atomico -> sin duplicados ---
    from orchestrator.parallel import run_parallel
    eng2 = "e2"
    for i in range(30):
        store.plan_add(eng2, f"step {i}", priority=i % 3)

    seen: list[int] = []
    seen_lock = threading.Lock()
    # Arranque SINCRONIZADO: el worker es instantaneo, asi que sin esto un solo thread podia vaciar la cola
    # antes de que arrancaran los demas (test intermitente). El PRIMER paso de cada thread espera en la
    # barrera hasta que los 4 tienen un paso tomado (hay 30, alcanzan). Si el dispatcher arrancara menos
    # threads, la barrera se rompe por timeout y el check de abajo falla en vez de colgarse.
    start_line = threading.Barrier(4, timeout=10)
    first_step = threading.local()

    def worker(step: dict) -> tuple[str, str]:
        if not getattr(first_step, "done", False):
            first_step.done = True
            try:
                start_line.wait()
            except threading.BrokenBarrierError:
                pass
        with seen_lock:
            seen.append(int(step["id"]))
        return ("done", f"hecho {step['id']}")

    res = run_parallel(eng2, worker, max_workers=4)
    check("dispatcher proceso los 30", res["processed"] == 30, res["processed"])
    check("sin duplicados (claim atomico bajo concurrencia)",
          len(seen) == 30 and len(set(seen)) == 30, (len(seen), len(set(seen))))
    check("usó mas de un worker", len(res["by_worker"]) >= 2, res["by_worker"])
    check("todos quedaron done", store.plan_summary(eng2).get("done") == 30, store.plan_summary(eng2))
    check("cola vacia al final", store.plan_claim(eng2, "x") is None)

    # --- integracion: launch_pending_steps lanza jobs reales (bridge/build_job mockeados) ---
    from orchestrator import parallel_agents
    eng3 = "e3"
    for i in range(3):
        store.plan_add(eng3, f"atacar endpoint {i}", target=f"https://t/{i}", agent="idor-agent")

    created: list[dict] = []

    def fake_build_job(engagement: str, message: str) -> dict:
        return {"argv": ["claude", "-p", message], "cwd": "/tmp", "env": {"X": "1"}}

    def fake_create_job(job_id, argv, cwd, *, owner_id=None, env=None, on_complete=None):
        created.append({"job_id": job_id, "argv": argv, "on_complete": on_complete})
        return object()

    res2 = parallel_agents.launch_pending_steps(eng3, fake_build_job, fake_create_job, max_workers=2)
    check("lanza hasta max_workers (2)", res2["count"] == 2, res2)
    check("crea un job por paso", len(created) == 2, len(created))
    check("el job usa el build_job (argv con el mensaje)", any("atacar endpoint" in " ".join(c["argv"]) for c in created))

    class _JobOK:
        id = "j-ok"
        returncode = 0

    created[0]["on_complete"](_JobOK())
    check("on_complete rc=0 marca el paso done", store.plan_summary(eng3).get("done") == 1, store.plan_summary(eng3))

    class _JobFail:
        id = "j-fail"
        returncode = 1

    created[1]["on_complete"](_JobFail())
    check("on_complete rc!=0 marca failed", store.plan_summary(eng3).get("failed") == 1, store.plan_summary(eng3))

    # --- hardening: si no hay cuenta del pool, el paso se re-encola (vuelve a pending) y corta ---
    eng4 = "e4"
    store.plan_add(eng4, "paso 1")
    store.plan_add(eng4, "paso 2")

    def build_no_account(engagement: str, message: str) -> dict:
        raise parallel_agents.NoAccountAvailable()

    res3 = parallel_agents.launch_pending_steps(eng4, build_no_account, fake_create_job, max_workers=3)
    check("no lanza nada si no hay cuenta", res3["count"] == 0, res3)
    check("el paso vuelve a pending (re-encolado, no failed)",
          store.plan_summary(eng4).get("pending") == 2 and not store.plan_summary(eng4).get("failed"),
          store.plan_summary(eng4))

    try:
        os.remove(tmp)
    except Exception:
        pass

    print(f"\n==== plan/orquestacion: {_N['n']-_N['fail']}/{_N['n']} PASS ====",
          "TODO OK" if _N["fail"] == 0 else f"{_N['fail']} FALLOS")
    return _N["fail"] == 0


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
