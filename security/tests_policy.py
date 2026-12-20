"""tests_policy.py — Policy Engine (Fase 2): defaults, 5 verbos, override por tenant, field-level.
Ejecutar: python -m security.tests_policy"""
from __future__ import annotations

import json
from pathlib import Path

import security.policy as pol
from security import firewall as fw, tokenizer

TMP = Path("/tmp/_test_data_policy.json")
_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def _reset():
    pol._cache.update({"mtime": None, "cfg": None, "eff": {}})


def run():
    pol._OVERRIDE_FILE = TMP                     # monkeypatch: no tocamos data/data_policy.json real
    TMP.unlink(missing_ok=True)
    _reset()
    tokenizer.init()
    with tokenizer._conn() as c:
        c.execute("DELETE FROM firewall_tokens WHERE engagement LIKE 'u990%'")

    print("== defaults (sin archivo de override) ==")
    check("email -> synthetic", pol.resolve("u1-x", "email", "EMAIL") == "synthetic")
    check("password -> redact", pol.resolve("u1-x", "password", "PASSWORD") == "redact")
    check("role -> allow", pol.resolve("u1-x", "role", "ROLE") == "allow")
    check("categoría desconocida -> redact (fail-closed)", pol.resolve("u1-x", "zzz", "UNKNOWN_CAT") == "redact")

    print("== decide(): los 5 verbos ==")
    check("sin sensibles -> ALLOW", pol.decide("u1-x", ["ROLE", "STATUS"])["verb"] == pol.ALLOW)
    check("solo EMAIL (sintético) -> ALLOW_WITH_SYNTHETIC_DATA",
          pol.decide("u1-x", ["EMAIL"])["verb"] == pol.ALLOW_WITH_SYNTHETIC_DATA)
    check("PASSWORD -> ALLOW_AND_SANITIZE", pol.decide("u1-x", ["PASSWORD"])["verb"] == pol.ALLOW_AND_SANITIZE)
    check("PRIVATE_KEY -> REQUIRE_APPROVAL", pol.decide("u1-x", ["PRIVATE_KEY"])["verb"] == pol.REQUIRE_APPROVAL)
    check("muchos registros -> REQUIRE_APPROVAL",
          pol.decide("u1-x", ["EMAIL"], records=999999)["verb"] == pol.REQUIRE_APPROVAL)

    print("== override por tenant + field-level ==")
    TMP.write_text(json.dumps({"tenants": {
        "u5": {"field_actions": {"email": "redact", "role": "redact"}},
        "u6": {"deny_categories": ["EMAIL"]},
    }}), encoding="utf-8")
    _reset()
    check("u5: email override -> redact", pol.resolve("u5-x", "email", "EMAIL") == "redact")
    check("u5: role override -> redact (pisa allow)", pol.resolve("u5-x", "role", "ROLE") == "redact")
    check("otro tenant sigue en default (synthetic)", pol.resolve("u9-x", "email", "EMAIL") == "synthetic")
    check("u6: EMAIL denegada -> DENY", pol.decide("u6-x", ["EMAIL"])["verb"] == pol.DENY)

    print("== integración: el firewall respeta la política del tenant ==")
    out5 = json.loads(fw.sanitize(json.dumps({"email": "a@b.com"}), "u5-x")["sanitized"])
    check("u5: email -> [REDACTED:email] (por override)", "REDACTED" in out5["email"], out5["email"])
    out9 = json.loads(fw.sanitize(json.dumps({"email": "a@b.com"}), "u9-x")["sanitized"])
    check("u9: email -> sintético (default)", "@example.invalid" in out9["email"], out9["email"])

    TMP.unlink(missing_ok=True)
    _reset()
    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
