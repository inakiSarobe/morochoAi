"""tests_free_api.py — Capa de APIs free (apoyo con rotación) + cascada de tiers local→free→Claude.

Self-contained y determinista (sin red): usa una DB temporal y mockea la capa HTTP del cliente free.
Verifica: cifrado de keys, rotación ante 429, enfriamiento largo por cupo/auth, gating por validador
(nunca se usa una respuesta que no valida), orden de tiers configurable, y el juez con JSON.
Corre con: python security/tests_free_api.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_N = {"n": 0, "fail": 0}


def check(name: str, cond: bool, detail: object = "") -> None:
    _N["n"] += 1
    if cond:
        print(f"  [OK] {name}")
    else:
        _N["fail"] += 1
        print(f"  [FAIL] {name}  ::  {detail}")


def run() -> bool:
    from auth import store
    store.DB = Path(tempfile.mkdtemp()) / "t.db"
    store._INITED = False
    store.ensure_owner()

    from orchestrator import free_api_client as fa
    from orchestrator import support_ai as sa
    import orchestrator.ollama_client as oc

    def reset():
        fa._cooldown.clear()
        fa._fails.clear()
        fa._rr_index = 0

    # cifrado de keys: vista pública sin key en claro; interna descifra
    store.set_free_api_enabled(True)
    p1 = store.free_api_add_provider("P1", "https://p1/v1", "k1", "m1")
    p2 = store.free_api_add_provider("P2", "https://p2/v1", "k2", "m2")
    pub = store.free_api_providers()
    check("vista pública oculta la key", all("key_enc" not in p and "api_key" not in p for p in pub)
          and all(p["has_key"] for p in pub), pub)
    internal = {p["id"]: p for p in store.free_api_providers_internal()}
    check("vista interna descifra la key", internal[p1]["api_key"] == "k1"
          and internal[p2]["api_key"] == "k2")

    # Rotación ante 429: P1 429 -> cae a P2, y P1 queda enfriando
    reset()
    calls: list[str] = []

    def fake_429(p, prompt, system, fmt_json, timeout_s, max_tokens):
        calls.append(p["name"])
        if p["name"] == "P1":
            raise fa._RateLimited("429 P1")
        return ("respuesta de P2", 10, 5)
    fa._call_provider = fake_429
    out = fa.generate("hola", system="s", tag="t")
    check("rotación ante 429 usa el siguiente proveedor", out == "respuesta de P2", out)
    check("429 enfría al proveedor que falló", fa._cooldown.get(p1, 0) > time.time())

    # Cupo/auth: enfriamiento largo
    reset()

    def fake_quota(p, *a, **k):
        if p["name"] == "P1":
            raise fa._QuotaOrAuth("401 P1")
        return ("ok2", 1, 1)
    fa._call_provider = fake_quota
    check("cupo/auth cae al siguiente", fa.generate("x") == "ok2")
    check("cupo/auth enfría largo (>1000s)", fa._cooldown.get(p1, 0) - time.time() > 1000)

    # Cascada support_ai: local responde mal (vacío) -> free responde bien
    reset()
    oc._enabled = lambda: True
    oc._raw_generate = lambda *a, **k: ""                       # local no valida
    fa._call_provider = lambda p, *a, **k: ("Resumen correcto.", 3, 3)
    store.set_free_api_routing({"summarize": ["local", "free"]})
    check("cascada: local-malo -> free-bueno", sa.summarize("texto", 50) == "Resumen correcto.")

    # Validador: una etiqueta fuera del set NUNCA se usa (escala/None)
    reset()
    oc._enabled = lambda: False
    store.set_free_api_routing({"classify": ["free"]})
    fa._call_provider = lambda p, *a, **k: ("banana", 1, 1)
    check("validador: etiqueta fuera-de-set -> None", sa.classify("hola", ["sqli", "xss"]) is None)
    fa._call_provider = lambda p, *a, **k: ("claramente xss", 1, 1)
    check("validador: etiqueta válida -> se usa", sa.classify("hola", ["sqli", "xss"]) == "xss")

    # Juez (complete fmt_json): prosa no valida; JSON sí
    reset()
    store.set_free_api_routing({"judge": ["free"]})
    fa._call_provider = lambda p, *a, **k: ("no es json", 1, 1)
    check("juez: prosa -> None (escala)", sa.complete("p", system="s", fmt_json=True, tag="judge") is None)
    fa._call_provider = lambda p, *a, **k: ('{"veredicto":"ok"}', 1, 1)
    got = sa.complete("p", system="s", fmt_json=True, tag="judge")
    check("juez: JSON -> se usa", bool(got) and json.loads(got)["veredicto"] == "ok", got)

    # Todos 429 -> None (el llamador cae a Claude)
    reset()
    store.set_free_api_enabled(True)

    def all_429(p, *a, **k):
        raise fa._RateLimited("429")
    fa._call_provider = all_429
    check("todos 429 -> None (cae a Claude)", fa.generate("x") is None)

    # Capa apagada -> None aunque haya proveedores
    store.set_free_api_enabled(False)
    check("capa free apagada -> enabled() False", fa.enabled() is False)
    check("capa free apagada -> generate None", fa.generate("x") is None)

    # routing limpia tiers inválidos
    store.set_free_api_routing({"analyze": ["free", "local"], "x": ["bogus"]})
    r = store.free_api_routing()
    check("routing conserva tiers válidos y descarta basura",
          r.get("analyze") == ["free", "local"] and "x" not in r, r)

    print(f"\n==== free_api: {_N['n']-_N['fail']}/{_N['n']} PASS ====",
          "TODO OK" if _N["fail"] == 0 else f"{_N['fail']} FALLOS")
    return _N["fail"] == 0


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
