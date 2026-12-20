"""tests_enforce.py — Enforcement del Policy Engine: DENY / REQUIRE_APPROVAL a nivel gateway.
Ejecutar: python -m security.tests_enforce"""
from __future__ import annotations

import json
from pathlib import Path

from security import firewall as fw, tokenizer, approvals
import security.policy as pol

EA = "u99030-enf"        # default (FINANCIAL -> REQUIRE_APPROVAL)
ED = "u99031-deny"       # con override deny_categories
TMP = Path("/tmp/_test_enf_policy.json")
_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def _clean():
    tokenizer.init(); approvals.init()
    with tokenizer._conn() as c:
        c.execute("DELETE FROM firewall_tokens WHERE engagement LIKE 'u9903%'")
        c.execute("DELETE FROM approval_requests WHERE engagement LIKE 'u9903%'")


def run():
    pol._OVERRIDE_FILE = TMP
    TMP.unlink(missing_ok=True)
    pol._cache.update({"mtime": None, "cfg": None, "eff": {}})
    _clean()

    print("== enforce=False (default): nunca bloquea/retiene ==")
    r = fw.sanitize(json.dumps({"card": "4111111111111111"}), EA)   # sin enforce
    check("no held/blocked", not r.get("held") and not r.get("blocked"), r.keys())

    print("== REQUIRE_APPROVAL: FINANCIAL retiene + crea solicitud ==")
    raw = json.dumps({"card": "4111111111111111", "name": "Juan"})
    r = fw.sanitize(raw, EA, source="sh", enforce=True)
    check("held=True", r.get("held") is True, r.keys())
    check("output dice PENDIENTE, sin datos", "PENDIENTE DE APROBACIÓN" in r["sanitized"] and "4111" not in r["sanitized"], r["sanitized"])
    reqs = approvals.list_all("PENDING")
    mine = [x for x in reqs if x["engagement"] == EA]
    check("se creó una solicitud PENDING", len(mine) == 1, mine)
    rid = mine[0]["id"]

    print("== idempotencia: misma data no duplica la solicitud ==")
    fw.sanitize(raw, EA, source="sh", enforce=True)
    again = [x for x in approvals.list_all("PENDING") if x["engagement"] == EA]
    check("sigue habiendo 1 solicitud", len(again) == 1, len(again))

    print("== tras APROBAR, la misma data pasa (saneada) ==")
    approvals.decide(rid, True, by_user_id=1)
    r = fw.sanitize(raw, EA, source="sh", enforce=True)
    check("ya NO está held", not r.get("held"), r.keys())
    out = json.loads(r["sanitized"])
    check("datos saneados (card redactada, nombre tokenizado)", "REDACTED" in out["card"] and out["name"].startswith("PERSON_"), out)

    print("== DENY: categoría denegada bloquea (sin datos) ==")
    TMP.write_text(json.dumps({"tenants": {"u99031": {"deny_categories": ["EMAIL"]}}}), encoding="utf-8")
    pol._cache.update({"mtime": None, "cfg": None, "eff": {}})
    r = fw.sanitize(json.dumps({"email": "x@y.com"}), ED, source="sh", enforce=True)
    check("blocked=True", r.get("blocked") is True, r.keys())
    check("output = motivo, sin email", "BLOQUEADO" in r["sanitized"] and "x@y.com" not in r["sanitized"], r["sanitized"])

    print("== max_records: demasiados registros -> REQUIRE_APPROVAL ==")
    big = json.dumps([{"email": f"u{i}@x.com"} for i in range(20)])   # 20 registros
    # bajamos el tope para este tenant a 5
    TMP.write_text(json.dumps({"tenants": {"u99031": {"max_records_without_approval": 5}}}), encoding="utf-8")
    pol._cache.update({"mtime": None, "cfg": None, "eff": {}})
    r = fw.sanitize(big, ED, source="sh", enforce=True)
    check("20 registros con tope 5 -> held", r.get("held") is True, r.keys())

    TMP.unlink(missing_ok=True)
    pol._cache.update({"mtime": None, "cfg": None, "eff": {}})
    _clean()
    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
