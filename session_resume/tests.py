"""tests.py — Tests de session_resume (CÓDIGO 1). No abre TUIs: usa sender/disponibilidad falsos.

Ejecutar: python -m session_resume.tests   (dentro del contenedor).
"""
from __future__ import annotations

import session_resume as sr

TU = 987654
TASK = f"u{TU}-resumetest"
_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def _clean():
    sr.init()
    with sr._conn() as c:
        c.execute("DELETE FROM resume_queue WHERE user_id=?", (TU,))


def run():
    _clean()

    print("== captura ==")
    iid = sr.capture(TASK, TU, 1, "escaneá el host X y reportá findings",
                     context={"objective": "pentest X", "last_action": "nmap parcial",
                              "next_action": "seguir con puertos altos", "findings": [{"title": "TLS 1.0"}]},
                     reason=sr.USAGE_LIMIT)
    it = sr.get(iid)
    check("capture devuelve id", isinstance(iid, int) and iid > 0, iid)
    check("estado inicial WAITING", it["status"] == sr.WAITING, it["status"])
    check("guarda la MISMA cuenta (account_id=1)", it["account_id"] == 1, it["account_id"])
    check("guarda el motivo", it["reason"] == sr.USAGE_LIMIT)

    print("== mensaje de reanudación ==")
    msg = sr.build_resume_message(it)
    check("incluye la orden original", "escaneá el host X" in msg)
    check("incluye estado (next_action)", "puertos altos" in msg)
    check("marca que retoma (no reinicia)", "RETOMANDO" in msg or "No reinicies" in msg or "NO reinicies" in msg)

    print("== disponibilidad ==")
    check("motivo != USAGE_LIMIT -> disponible ya", sr.account_available(TU, 1, sr.CONTEXT_FULL) is True)

    print("== resume con sender OK ==")
    sent = {}
    def sender_ok(item, message):
        sent["account_id"] = item["account_id"]; sent["msg"] = message
        return {"ok": True, "job_id": "job-abc"}
    r = sr.resume(iid, sender_ok)
    check("resume -> RESUMED", r["status"] == sr.RESUMED, r)
    check("sender recibió la MISMA cuenta (no rotación)", sent.get("account_id") == 1, sent.get("account_id"))
    check("guarda resume_job_id", sr.get(iid)["resume_job_id"] == "job-abc")
    check("re-resume es idempotente", sr.resume(iid, sender_ok).get("idempotent") is True)

    print("== resume con sender que falla -> reintenta hasta el tope ==")
    iid2 = sr.capture(TASK, TU, 2, "orden 2", reason=sr.SESSION_ENDED)
    def sender_fail(item, message):
        return {"ok": False, "error": "boom"}
    last = None
    for _ in range(sr.MAX_ATTEMPTS + 2):
        last = sr.resume(iid2, sender_fail)
        if last["status"] == sr.FAILED:
            break
    check("tras varios fallos -> FAILED", sr.get(iid2)["status"] == sr.FAILED, sr.get(iid2)["status"])
    check("guarda el último error", (sr.get(iid2)["last_error"] or "").startswith("boom"))

    print("== resume_due: respeta available_at futuro y la disponibilidad ==")
    import time
    _clean()
    a = sr.capture(TASK, TU, 1, "listo ahora", reason=sr.CONTEXT_FULL)                 # due ya
    b = sr.capture(TASK, TU, 1, "recién en 1h", reason=sr.CONTEXT_FULL,
                   available_at=time.time() + 3600)                                     # NO due
    got = []
    def sender_tick(item, message):
        got.append(item["id"]); return {"ok": True, "job_id": "j-" + str(item["id"])}
    out = sr.resume_due(sender_tick, availability=lambda u, ac, rs: True)
    check("reanuda el que está listo", a in got, got)
    check("NO reanuda el de available_at futuro", b not in got, got)
    check("resumen trae 1 resumed", len(out["resumed"]) == 1, out["resumed"])

    print("== resume_due: si la cuenta no está disponible, NO reanuda (queda WAITING) ==")
    _clean()
    c1 = sr.capture(TASK, TU, 1, "espera reset", reason=sr.USAGE_LIMIT)
    out2 = sr.resume_due(sender_tick, availability=lambda u, ac, rs: False)             # simula tope aún activo
    check("no reanuda si no disponible", not out2["resumed"], out2)
    check("queda WAITING (no se pierde)", sr.get(c1)["status"] == sr.WAITING)

    print("== resume_due: rota por margen de uso entre cuentas ==")
    _clean()
    rotated = sr.capture(TASK, TU, 1, "reanudar con otra cuenta", reason=sr.USAGE_LIMIT)
    selected = []
    def sender_rotation(item, message):
        selected.append(item["account_id"])
        return {"ok": True, "job_id": "rotated"}
    out3 = sr.resume_due(sender_rotation, account_selector=lambda uid, excluded: 2)
    check("selecciona la cuenta alternativa", selected == [2], selected)
    check("persiste la cuenta elegida", sr.get(rotated)["account_id"] == 2)

    _clean()
    no_margin = sr.capture(TASK, TU, 1, "esperar margen", reason=sr.USAGE_LIMIT)
    sent = []
    out4 = sr.resume_due(lambda item, message: sent.append(item["account_id"]) or {"ok": True},
                         account_selector=lambda uid, excluded: None)
    check("no envía si todas superan 75%", not sent and not out4["resumed"], out4)
    check("sin margen queda WAITING", sr.get(no_margin)["status"] == sr.WAITING)

    print("== cancel ==")
    check("cancel marca CANCELLED", sr.cancel(no_margin) is True and sr.get(no_margin)["status"] == sr.CANCELLED)

    _clean()
    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
