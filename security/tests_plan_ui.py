"""tests_plan_ui.py — Fase 2 (UI de planes): migracion de plan_steps, funciones nuevas del store,
slots w1..wN y el dispatcher async (alaunch_pending_steps) con mocks.

Self-contained: DB temporal, no toca la real, no levanta FastAPI (sin deps pesadas). Corre con:
  python security/tests_plan_ui.py
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from memory import store  # noqa: E402
from orchestrator import parallel_agents  # noqa: E402

_N = {"n": 0, "fail": 0}


def check(name: str, cond: bool, detail: object = "") -> None:
    _N["n"] += 1
    if not cond:
        _N["fail"] += 1
    line = f"  [{'PASS' if cond else 'FAIL'}] {name}"
    if not cond and detail != "":
        line += f"  -> {detail!r}"
    print(line)


class FakeJob:
    def __init__(self, jid: str, rc: int = 0):
        self.id = jid
        self.returncode = rc
        self.status = "success" if rc == 0 else "failed"


def _fresh_db():
    tmp = Path(tempfile.mkdtemp()) / "test_plan_ui.db"
    store.DB = tmp
    store._INITED = False
    store.init(force=True)
    return tmp


def _cols() -> set:
    with store._conn() as c:
        return {r["name"] for r in c.execute("PRAGMA table_info(plan_steps)").fetchall()}


def run() -> bool:
    _fresh_db()

    # ---- migracion idempotente: columnas nuevas + correr init 2 veces no rompe ----
    store.init(force=True)
    cols = _cols()
    for col in ("job_id", "started_ts", "ended_ts", "created_by", "pool_session_id"):
        check(f"migracion: columna {col} existe", col in cols, cols)

    eng = "u1-engA"
    other = "u1-engB"

    # ---- created_by ----
    sid = store.plan_add(eng, "paso manual", target="app.acme.com", created_by="operator")
    g = store.plan_get(sid)
    check("plan_add created_by=operator", g and g.get("created_by") == "operator", g)
    sid_ag = store.plan_add(eng, "paso agente")
    check("plan_add default created_by=agent", store.plan_get(sid_ag).get("created_by") == "agent")

    # ---- plan_mark_started / plan_complete: timestamps ----
    claimed = store.plan_claim(eng, worker="w1")
    store.plan_mark_started(int(claimed["id"]), "job-xyz", "w1", None)
    st = store.plan_get(int(claimed["id"]))
    check("mark_started setea job_id/worker/started_ts",
          st.get("job_id") == "job-xyz" and st.get("worker") == "w1" and st.get("started_ts"), st)
    check("mark_started no setea ended_ts", not st.get("ended_ts"), st)
    store.plan_complete(int(claimed["id"]), result="listo", status="done")
    st2 = store.plan_get(int(claimed["id"]))
    check("plan_complete(done) setea ended_ts", bool(st2.get("ended_ts")), st2)
    check("plan_complete guarda status/result", st2.get("status") == "done" and st2.get("result") == "listo")

    # ---- plan_delete: no borra in_progress ----
    sid_ip = store.plan_add(eng, "paso a ejecutar")
    store.plan_claim(eng, worker="w1")  # toma el de mayor prioridad/menor id pendiente (sid_ag ya? no, es pending)
    # aseguremos uno in_progress concreto:
    sid_del = store.plan_add(eng, "borrable")
    c_del = store.plan_claim(eng, worker="w2")
    rdel = store.plan_delete(int(c_del["id"]))
    check("plan_delete rechaza in_progress", (not rdel.get("ok")) and rdel.get("reason") == "in_progress", rdel)
    store.plan_complete(int(c_del["id"]), status="failed")
    rdel2 = store.plan_delete(int(c_del["id"]))
    check("plan_delete borra un paso no-in_progress", rdel2.get("ok") is True, rdel2)
    check("plan_delete de inexistente da ok=False", store.plan_delete(999999).get("ok") is False)

    # ---- plan_recover_orphans ----
    _fresh_db()
    s1 = store.plan_add(eng, "huerfano")
    cc = store.plan_claim(eng, worker="w1")
    store.plan_mark_started(int(cc["id"]), "job-alive", "w1")
    s2 = store.plan_add(eng, "vivo")
    cc2 = store.plan_claim(eng, worker="w2")
    store.plan_mark_started(int(cc2["id"]), "job-dead", "w2")
    n = store.plan_recover_orphans(eng, {"job-alive"})
    check("recover_orphans recupera 1 (job muerto)", n == 1, n)
    check("recover_orphans deja vivo el in_progress con job vivo",
          store.plan_get(int(cc["id"])).get("status") == "in_progress")
    dead = store.plan_get(int(cc2["id"]))
    check("recover_orphans marca failed con mensaje de reinicio",
          dead.get("status") == "failed" and "reinicio" in (dead.get("result") or ""), dead)

    # ---- A (fix): la LECTURA de estado NO recupera huerfanos; el boot (recover_all) SI ----
    _fresh_db()
    store.plan_add(eng, "recien reclamado")
    ca = store.plan_claim(eng, worker="pending")   # in_progress con job_id aun NULL (ventana real de alaunch)
    check("claim deja job_id NULL (la ventana real del race)",
          store.plan_get(int(ca["id"])).get("job_id") in (None, ""), store.plan_get(int(ca["id"])))
    # lo que hace una lectura de estado del stream es SOLO leer: no debe tocar el paso
    _ = store.plan_list(eng, limit=500)
    _ = store.plan_summary(eng)
    check("una lectura de estado NO marca huerfano un in_progress recien reclamado",
          store.plan_get(int(ca["id"])).get("status") == "in_progress", store.plan_get(int(ca["id"])))
    # el startup SI lo recupera (tras un reinicio, TODO in_progress es huerfano)
    n_boot = store.plan_recover_all_orphans()
    check("recover_all_orphans pasa a failed el in_progress (con o sin job_id)", n_boot == 1, n_boot)
    rec = store.plan_get(int(ca["id"]))
    check("recover_all deja failed + mensaje de reinicio",
          rec.get("status") == "failed" and "reinicio" in (rec.get("result") or ""), rec)

    # ---- flow_counts ----
    _fresh_db()
    fid1 = store.add_finding(eng, "high", "idor", "IDOR en orders", "app", "repro", "fix")
    store.record_flow(eng, "GET", "https://t/1", "req", "resp", 200, fid1)
    store.record_flow(eng, "POST", "https://t/2", "req", "resp", 500, fid1)
    store.record_flow(eng, "GET", "https://t/3", "req", "resp", 200, 0)   # suelto, no cuenta
    store.record_flow(other, "GET", "https://o/1", "req", "resp", 200, 777)  # otro engagement
    fc = store.flow_counts(eng)
    check("flow_counts cuenta por finding (solo id>0)", fc.get(fid1) == 2, fc)
    check("flow_counts no mezcla engagements", 777 not in fc, fc)

    # ---- scoping: plan_list / summary no cruzan engagements ----
    _fresh_db()
    store.plan_add(eng, "a1")
    store.plan_add(eng, "a2")
    store.plan_add(other, "b1")
    check("plan_list filtra por engagement", len(store.plan_list(eng)) == 2 and len(store.plan_list(other)) == 1,
          (len(store.plan_list(eng)), len(store.plan_list(other))))
    check("plan_summary por engagement", store.plan_summary(eng).get("pending") == 2)

    # ---- dispatcher async: slots w1..wN (menor libre) ----
    ok_async = asyncio.run(_async_suite())
    return _N["fail"] == 0 and ok_async


async def _async_suite() -> bool:
    eng = "u1-async"

    def build(engagement, msg):
        return {"argv": ["echo", msg], "cwd": None, "env": {}}

    created = []

    def create(job_id, argv, cwd, *, owner_id=None, env=None, on_complete=None):
        created.append({"job_id": job_id, "on_complete": on_complete})
        return FakeJob(job_id)

    # --- slots: 2 ocupados (w1,w3) -> asigna w2 y w4 ---
    _fresh_db()
    a = store.plan_add(eng, "ocupado1")
    ca = store.plan_claim(eng, worker="x")
    store.plan_mark_started(int(ca["id"]), "j1", "w1")
    b = store.plan_add(eng, "ocupado2")
    cb = store.plan_claim(eng, worker="x")
    store.plan_mark_started(int(cb["id"]), "j3", "w3")
    store.plan_add(eng, "nuevo1")
    store.plan_add(eng, "nuevo2")
    res = await parallel_agents.alaunch_pending_steps(eng, build, create, max_workers=4, owner_id=1)
    slots = sorted(x["worker"] for x in res["launched"])
    check("slots: asigna los menores libres (w2,w4)", slots == ["w2", "w4"], slots)
    check("slots: lanza exactamente 2 (4 - 2 ocupados)", res["count"] == 2, res)

    # --- invariante max_workers + drenaje completo bajo refill ---
    _fresh_db()
    created.clear()
    for i in range(9):
        store.plan_add(eng, f"step {i}")
    run = {"active": True}
    lock = asyncio.Lock()
    N = 3
    max_seen = {"v": 0}

    async def refill():
        if not run["active"]:
            return
        async with lock:
            if not run["active"]:
                return
            await parallel_agents.alaunch_pending_steps(eng, build, create, N, owner_id=1)

    await refill()
    # drena: completa TODO lo en vuelo (completaciones concurrentes) y luego varios refills a la vez
    guard = 0
    while created and guard < 100:
        guard += 1
        max_seen["v"] = max(max_seen["v"], len(store.plan_list(eng, "in_progress")))
        batch = list(created)
        created.clear()
        for item in batch:
            if item["on_complete"]:
                item["on_complete"](FakeJob(item["job_id"], rc=0))
        await asyncio.gather(refill(), refill(), refill())  # refills concurrentes: el lock evita sobre-lanzar
        max_seen["v"] = max(max_seen["v"], len(store.plan_list(eng, "in_progress")))
    check("dispatcher: nunca excede max_workers in_progress", max_seen["v"] <= N, max_seen["v"])
    check("dispatcher: drena toda la cola (9 done)", store.plan_summary(eng).get("done") == 9,
          store.plan_summary(eng))

    # --- stop detiene el refill ---
    _fresh_db()
    created.clear()
    for i in range(5):
        store.plan_add(eng, f"s{i}")
    run2 = {"active": False}

    async def refill2():
        if not run2["active"]:
            return
        await parallel_agents.alaunch_pending_steps(eng, build, create, 3, owner_id=1)

    await refill2()
    check("stop: con active=False no lanza nada", len(created) == 0 and store.plan_summary(eng).get("pending") == 5,
          (len(created), store.plan_summary(eng)))

    # --- NoAccountAvailable: reencola y corta ---
    _fresh_db()
    store.plan_add(eng, "x1")
    store.plan_add(eng, "x2")

    def build_no_acct(engagement, msg):
        raise parallel_agents.NoAccountAvailable()

    res_na = await parallel_agents.alaunch_pending_steps(eng, build_no_acct, create, max_workers=3, owner_id=1)
    check("NoAccountAvailable: no lanza y reencola (sigue todo pending)",
          res_na["count"] == 0 and store.plan_summary(eng).get("pending") == 2 and not store.plan_summary(eng).get("failed"),
          store.plan_summary(eng))
    check("NoAccountAvailable: stop_reason correcto", res_na["stop_reason"] == "sin cuenta del pool", res_na)

    # --- NoQuota: reencola y corta ---
    _fresh_db()
    store.plan_add(eng, "y1")
    store.plan_add(eng, "y2")

    def build_no_quota(engagement, msg):
        raise parallel_agents.NoQuota()

    res_nq = await parallel_agents.alaunch_pending_steps(eng, build_no_quota, create, max_workers=2, owner_id=1)
    check("NoQuota: no lanza y reencola",
          res_nq["count"] == 0 and store.plan_summary(eng).get("pending") == 2, store.plan_summary(eng))
    check("NoQuota: stop_reason correcto", res_nq["stop_reason"] == "sin cuota", res_nq)

    return _N["fail"] == 0


if __name__ == "__main__":
    ok = run()
    total = _N["n"]
    print(f"\n==== plan-ui: {total - _N['fail']}/{total} PASS ====", "TODO OK" if ok else "HAY FALLOS")
    sys.exit(0 if ok else 1)
