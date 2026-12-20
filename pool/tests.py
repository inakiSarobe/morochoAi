"""tests.py — Tests del Worker Pool (unitarios + integración del flujo completo).

Ejecutar: python -m pool.tests   (dentro del contenedor). Usa la DB real pero con ids de test
(`__test_*`, user_ids 90001/90002) y limpia todo al final. Adaptador = FakeAdapter (no llama a ninguna IA).
"""
from __future__ import annotations

import time

from pool import store, selector, crypto, usage, config as pool_config, service, adapter as adapter_mod

UA, UB = 90001, 90002        # dos usuarios de test (aislamiento)
TASK = "__test_task_1"
_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def _cleanup():
    with store._conn() as c:
        c.execute("DELETE FROM worker_accounts WHERE user_id IN (?,?)", (UA, UB))
        for t in (TASK, "__test_task_iso", "__test_task_wait", "__test_task_fail", "__test_task_done"):
            c.execute("DELETE FROM pool_sessions WHERE task_id=?", (t,))
            c.execute("DELETE FROM context_snapshots WHERE task_id=?", (t,))
            c.execute("DELETE FROM handoffs WHERE task_id=?", (t,))
        c.execute("DELETE FROM pool_audit WHERE user_id IN (?,?)", (UA, UB))


def run():
    store.init(force=True)
    _cleanup()
    cfg = pool_config.load()

    print("== crypto (cifrado de credenciales) ==")
    tok = crypto.encrypt("super-secreto-123")
    check("encrypt no es plaintext", tok and "super-secreto" not in tok)
    check("decrypt roundtrip", crypto.decrypt(tok) == "super-secreto-123")
    check("token inválido -> None", crypto.decrypt("basura") is None)
    check("'' -> ''", crypto.encrypt("") == "")

    print("== Claude Code env: cuenta -> variables oficiales (sin escribir archivos) ==")
    env = adapter_mod.apply_account_env(
        {"PATH": "/bin"},
        {"id": 123, "provider": "anthropic_api_key", "label": "A", "account_identifier": "a@x"},
        "sk-ant-test")
    check("ANTHROPIC_API_KEY aplicado", env.get("ANTHROPIC_API_KEY") == "sk-ant-test")
    check("metadatos no secretos aplicados", env.get("RTAI_POOL_ACCOUNT_ID") == "123")
    env2 = adapter_mod.apply_account_env(
        {},
        {"id": 124, "provider": "anthropic_auth_token", "label": "GW"},
        '{"ANTHROPIC_AUTH_TOKEN":"bearer-test","ANTHROPIC_BASE_URL":"https://gw.example","EVIL":"x"}')
    check("JSON allowlist: bearer + base_url", env2.get("ANTHROPIC_AUTH_TOKEN") == "bearer-test"
          and env2.get("ANTHROPIC_BASE_URL") == "https://gw.example")
    check("JSON allowlist ignora claves no permitidas", "EVIL" not in env2)

    print("== cuentas: create/list + credencial NUNCA en vista pública ==")
    a1 = store.create_account(UA, "generic", "A1", "a1@x", crypto.encrypt("credA1"), priority=20)
    a2 = store.create_account(UA, "generic", "A2", "a2@x", crypto.encrypt("credA2"), priority=10)
    a3 = store.create_account(UA, "generic", "A3", "a3@x", crypto.encrypt("credA3"), priority=30)
    b1 = store.create_account(UB, "generic", "B1", "b1@x", crypto.encrypt("credB1"), priority=99)
    pub = store.get_account(a1)
    check("vista pública NO trae credential_ref", "credential_ref" not in pub)
    check("vista pública marca has_credential", pub.get("has_credential") is True)
    check("list por usuario aísla", {x["id"] for x in store.list_accounts(UA)} == {a1, a2, a3})

    print("== usage: sin fuente -> UNKNOWN (no se inventa) ==")
    ref = usage.refresh(store.get_account(a1), cfg)
    check("usage_state UNKNOWN", ref["usage_state"] == "UNKNOWN")
    check("usage_percentage None", ref["usage_percentage"] is None)
    check("classify(None)=UNKNOWN", usage.classify(None, cfg) == "UNKNOWN")
    check("classify(0.92)=NEAR_LIMIT", usage.classify(0.92, cfg) == "NEAR_LIMIT")

    print("== selector: determinismo + filtros + multi-tenant ==")
    acc, why = selector.select(UA, cfg=cfg)
    check("elige mayor prioridad (A3, prio 30)", acc and acc["id"] == a3, acc and acc["id"])
    # multi-tenant: el selector de UA jamás trae b1
    accs_ua = {x["id"] for x in store.list_accounts(UA)}
    check("aislamiento: b1 NO está en las de UA", b1 not in accs_ua)
    acc_ub, _ = selector.select(UB, cfg=cfg)
    check("UB elige su propia cuenta (b1)", acc_ub and acc_ub["id"] == b1)
    # deshabilitar A3, error A1 -> queda A2
    store.update_account(a3, is_active=0, status="DISABLED")
    store.update_account(a1, status="ERROR")
    acc2, _ = selector.select(UA, cfg=cfg)
    check("filtra DISABLED/ERROR -> queda A2", acc2 and acc2["id"] == a2, acc2 and acc2["id"])
    store.update_account(a3, is_active=1, status="AVAILABLE")
    store.update_account(a1, status="AVAILABLE")

    print("== sesión + concurrencia (reserva) ==")
    st = service.start_task(UA, TASK, cfg=cfg)
    check("start_task ACTIVE", st["status"] == "ACTIVE", st)
    chosen = st["account_id"]
    check("cuenta ocupada cuenta 1 sesión activa", store.active_session_count(chosen) == 1)
    # con max_concurrent=1, esa cuenta ya no es elegible
    acc3, _ = selector.select(UA, cfg=cfg)
    check("selector evita la cuenta ocupada", acc3 and acc3["id"] != chosen)

    print("== cierre de sesión pool desde job real ==")
    done_sid = store.create_session("__test_task_done", UA, a1, status="ACTIVE")
    cr = service.complete_session(done_sid, "success", {"job_id": "job-test"})
    check("complete_session ok", cr["ok"] is True and cr["status"] == "COMPLETED", cr)
    done_s = store.get_session(done_sid)
    check("sesión COMPLETED + ended_at", done_s["status"] == "COMPLETED" and bool(done_s["ended_at"]))
    check("metadata mergeó job_id", "job-test" in (done_s.get("meta") or ""))

    print("== snapshots: versionado monotónico ==")
    s1 = service.snapshot_task(TASK, service.assemble_state(objective="o", next_action="scan"), st["session_id"], cfg)
    s2 = service.snapshot_task(TASK, service.assemble_state(objective="o2"), st["session_id"], cfg)
    check("versiones 1,2", (s1["version"], s2["version"]) == (1, 2), (s1["version"], s2["version"]))
    check("latest = v2", store.latest_snapshot(TASK)["version"] == 2)

    print("== HANDOFF exitoso (FakeAdapter) ==")
    fake = adapter_mod.FakeAdapter()
    src_sid = st["session_id"]
    r = service.handoff(src_sid, reason="SESSION_FAILED", state=service.assemble_state(objective="o", next_action="continuar"),
                        adapter=fake, cfg=cfg)
    check("handoff COMPLETED", r["status"] == "COMPLETED", r)
    check("creó sesión destino", bool(r.get("target_session_id")))
    check("source quedó HANDED_OFF", store.get_session(src_sid)["status"] == "HANDED_OFF")
    check("target ACTIVE", store.get_session(r["target_session_id"])["status"] == "ACTIVE")
    check("adapter recibió contexto (>0 chars)", fake.calls and fake.calls[-1]["context_chars"] > 0)
    check("adapter recibió credencial descifrada", fake.calls[-1]["had_credential"] is True)
    check("target en cuenta DISTINTA (no loop)", store.get_session(r["target_session_id"])["account_id"] != chosen)

    print("== IDEMPOTENCIA: handoff dos veces = una sola transición ==")
    r2 = service.handoff(src_sid, reason="SESSION_FAILED", adapter=fake, cfg=cfg)
    check("2da vez es idempotente", r2.get("idempotent") is True and r2["status"] == "COMPLETED", r2)
    check("mismo target (no crea 2da sesión activa)", r2["target_session_id"] == r["target_session_id"])

    print("== REHÚSA rotar por LÍMITE DE USO (no evasión) ==")
    st2 = service.start_task(UA, "__test_task_wait", cfg=cfg)
    rr = service.handoff(st2["session_id"], reason="USAGE_LIMIT", adapter=fake, cfg=cfg)
    check("status REFUSED", rr["status"] == "REFUSED", rr)
    check("sesión queda WAITING (no rota)", store.get_session(st2["session_id"])["status"] == "WAITING")

    print("== SIN cuenta disponible -> WAITING (no se pierde trabajo) ==")
    # deshabilito TODAS las de UA salvo la ocupada, y fuerzo handoff excluyendo
    for aid in (a1, a2, a3):
        store.update_account(aid, is_active=0, status="DISABLED")
    stw = store.create_session("__test_task_fail", UA, a1, status="ACTIVE")
    rw = service.handoff(stw, reason="TIMEOUT", state=service.assemble_state(objective="x"), adapter=fake, cfg=cfg)
    check("status WAITING", rw["status"] == "WAITING", rw)
    check("snapshot guardado igual (trabajo preservado)", store.latest_snapshot("__test_task_fail") is not None)
    check("sesión source en WAITING", store.get_session(stw)["status"] == "WAITING")
    for aid in (a1, a2, a3):
        store.update_account(aid, is_active=1, status="AVAILABLE")

    print("== HANDOFF con adapter que FALLA -> source recuperable, retries ==")
    class BoomAdapter:
        name = "boom"
        def start_session(self, *a, **k): raise RuntimeError("boom")
        def health(self, account): return {"ok": False}
    stf = service.start_task(UA, "__test_task_iso", cfg=cfg)
    rf = service.handoff(stf["session_id"], reason="ACCOUNT_ERROR", state=service.assemble_state(objective="x"),
                         adapter=BoomAdapter(), cfg=cfg)
    check("status FAILED", rf["status"] == "FAILED", rf)
    check("source NO destruida (recuperable)", store.get_session(stf["session_id"])["status"] in ("HANDOFF_PENDING",))
    # ninguna sesión destino quedó ACTIVE para esa tarea
    active_targets = [s for s in store.sessions_for_task("__test_task_iso") if s["status"] == "ACTIVE"]
    check("no quedó sesión destino ACTIVE", len(active_targets) == 0, len(active_targets))

    print("== auditoría registrada ==")
    ev = {e["event_type"] for e in store.list_audit(limit=500, task_id=TASK)}
    check("hay HANDOFF_COMPLETED + SESSION_CREATED", "HANDOFF_COMPLETED" in ev and "SESSION_CREATED" in ev, ev)

    _cleanup()
    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
