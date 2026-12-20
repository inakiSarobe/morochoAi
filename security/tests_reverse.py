"""tests_reverse.py — Tokenización REVERSIBLE para el reporte (pasada inversa del firewall).
Ejecutar: python -m security.tests_reverse"""
from __future__ import annotations

import json

from security import firewall as fw, tokenizer

EA = "u99020-rev-a"
EB = "u99021-rev-b"
_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def _clean():
    tokenizer.init()
    with tokenizer._conn() as c:
        c.execute("DELETE FROM firewall_tokens WHERE engagement LIKE 'u9902%'")


def run():
    _clean()

    print("== tokenizer.reverse: token -> valor real ==")
    t = tokenizer.token(EA, "PERSON", "Juan Pérez")
    check("reverse recupera el original", tokenizer.reverse(EA, t) == "Juan Pérez", tokenizer.reverse(EA, t))
    check("token desconocido -> None", tokenizer.reverse(EA, "PERSON_999") is None)

    print("== aislamiento: no se revierte desde otro engagement ==")
    check("token de EA no es reversible desde EB", tokenizer.reverse(EB, t) is None)

    print("== vault cifrado: la tabla NO guarda el valor en claro ==")
    with tokenizer._conn() as c:
        rows = c.execute("SELECT * FROM firewall_tokens WHERE engagement=?", (EA,)).fetchall()
    blob = " ".join(str(dict(r)) for r in rows)
    check("no hay 'Juan Pérez' en claro (está cifrado)", "Juan Pérez" not in blob, blob[:120])

    print("== firewall.detokenize: repone identidades en el reporte ==")
    email_tok = tokenizer.synthetic_email(EA, "juan.perez@corp.com")
    report = f"El usuario {t} ({email_tok}) es admin."
    back = fw.detokenize(report, EA)
    check("nombre real repuesto", "Juan Pérez" in back, back)
    check("email real repuesto", "juan.perez@corp.com" in back, back)

    print("== roundtrip completo: la IA ve tokens, el reporte muestra reales, el secreto NO vuelve ==")
    rec = {"name": "María Gómez", "email": "maria@corp.com", "password": "hunter2", "role": "admin"}
    san = json.loads(fw.sanitize(json.dumps(rec), EA)["sanitized"])
    check("la IA recibió token de nombre", san["name"].startswith("PERSON_"), san["name"])
    check("la IA recibió password REDACTADO", "REDACTED" in san["password"], san["password"])
    ai_report = (f"Confirmo: la cuenta {san['name']} ({san['email']}) con rol {san['role']} "
                 f"guarda la contraseña en texto plano ({san['password']}).")
    final = fw.detokenize(ai_report, EA)
    check("reporte final: nombre real", "María Gómez" in final, final)
    check("reporte final: email real", "maria@corp.com" in final, final)
    check("reporte final: password NO se revierte (sigue redactado)", "hunter2" not in final and "REDACTED" in final, final)

    _clean()
    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
