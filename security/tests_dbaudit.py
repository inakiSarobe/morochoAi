"""tests_dbaudit.py — Análisis de vulnerabilidad de datos en reposo (Fase 7 reenfocada).
Ejecutar: python -m security.tests_dbaudit"""
from __future__ import annotations

import json

from security import dbaudit, firewall as fw, tokenizer

ENG = "u99010-dbtest"
_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def _classes(findings):
    return {f["vuln_class"] for f in findings}


def run():
    tokenizer.init()
    with tokenizer._conn() as c:
        c.execute("DELETE FROM firewall_tokens WHERE engagement=?", (ENG,))

    print("== password en TEXTO PLANO ==")
    f = dbaudit.analyze({"username": "admin", "password": "hunter2", "role": "admin"}, ENG)
    check("detecta cleartext-password-storage", "cleartext-password-storage" in _classes(f), _classes(f))
    check("severidad critical", any(x["severity"] == "critical" for x in f))
    check("no incluye el valor real 'hunter2'", "hunter2" not in json.dumps(f), f)

    print("== hash DÉBIL (md5) vs FUERTE (bcrypt) ==")
    fw_md5 = dbaudit.analyze({"password_hash": "5f4dcc3b5aa765d61d8327deb882cf99"}, ENG)   # md5('password')
    check("md5 -> weak-password-hash", "weak-password-hash" in _classes(fw_md5), _classes(fw_md5))
    fb = dbaudit.analyze({"password_hash": "$2b$12$abcdefghijklmnopqrstuv"}, ENG)
    check("bcrypt -> SIN hallazgo", fb == [], fb)
    fa = dbaudit.analyze({"password_hash": "$argon2id$v=19$m=65536,t=3,p=4$abc$def"}, ENG)
    check("argon2 -> SIN hallazgo", fa == [], fa)

    print("== lista de registros: agrega el conteo ==")
    dump = [{"id": i, "password": "clave" + str(i)} for i in range(5)]
    f = dbaudit.analyze(dump, ENG)
    pt = [x for x in f if x["vuln_class"] == "cleartext-password-storage"]
    check("cuenta 5 passwords planos", pt and pt[0]["count"] == 5, pt)

    print("== exposición financiera y PII ==")
    f = dbaudit.analyze([{"card": "4111111111111111", "email": "a@b.com", "dni": "30123456"}], ENG)
    check("financiero -> critical", "sensitive-financial-exposure" in _classes(f), _classes(f))
    check("PII -> exposure", "sensitive-data-exposure" in _classes(f), _classes(f))

    print("== volcado en TEXTO (mysqldump/sqlite) ==")
    f = dbaudit.analyze_text("INSERT INTO users VALUES(1,'admin','password=miClaveSecreta');", ENG)
    check("texto: detecta password plano", "cleartext-password-storage" in _classes(f), _classes(f))

    print("== NO falsos positivos ==")
    check("solo role/status -> sin hallazgos", dbaudit.analyze({"role": "admin", "status": "active"}, ENG) == [])

    print("== integración firewall: hallazgo + valores REDACTADOS ==")
    r = fw.sanitize(json.dumps({"user": "juan", "password": "hunter2", "email": "juan@corp.com"}), ENG)
    sa = r["report"].get("security_analysis")
    check("report trae security_analysis", bool(sa), sa)
    check("output NO tiene el password real", "hunter2" not in r["sanitized"], r["sanitized"])
    check("output redacta el password", "REDACTED" in r["sanitized"] or "[REDACTED" in r["sanitized"])
    check("email sintetizado", "@example.invalid" in r["sanitized"])

    with tokenizer._conn() as c:
        c.execute("DELETE FROM firewall_tokens WHERE engagement=?", (ENG,))
    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
