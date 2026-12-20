"""tests del grafo de ataque. Ejecutar: python -m graph.tests"""
from __future__ import annotations

from graph import store as g

_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def run():
    ENG = "u9999-graphtest"
    # limpiar corridas previas
    from memory.store import _conn
    g._init()
    with _conn() as c:
        c.execute("DELETE FROM graph_nodes WHERE engagement=?", (ENG,))
        c.execute("DELETE FROM graph_edges WHERE engagement=?", (ENG,))

    print("== construir una cadena de ataque ==")
    # IDOR en /api/orders expone un token de reset -> autentica como userB -> userB tiene rol admin
    g.link(ENG, "finding:F-1-idor", "exposes", "token:reset-abc", "GET /api/orders/1002 leaks reset token")
    g.link(ENG, "token:reset-abc", "authenticates_as", "user:userB", "reset token -> set new password")
    g.link(ENG, "user:userB", "grants", "role:admin", "userB is in admins group")
    g.link(ENG, "finding:F-1-idor", "belongs_to", "endpoint:/api/orders/{id}")
    check("nodos creados", g.graph(ENG)["nodes"] and len(g.graph(ENG)["nodes"]) >= 5, len(g.graph(ENG)["nodes"]))
    check("aristas creadas", len(g.graph(ENG)["edges"]) == 4, len(g.graph(ENG)["edges"]))

    print("== encontrar el camino IDOR -> admin ==")
    ps = g.paths(ENG, source="finding:F-1-idor", target="role:admin")
    check("hay un camino a admin", len(ps) >= 1, ps)
    if ps:
        chain = " -> ".join(f"[{s['relation']}]{s['node']}" if s['relation'] else s['node'] for s in ps[0])
        print("    cadena:", chain)
        nodes = [s["node"] for s in ps[0]]
        check("la cadena pasa por el token", "token:reset-abc" in nodes)
        check("la cadena termina en admin", nodes[-1] == "role:admin")

    print("== target por TIPO (cualquier role) + source vacío ==")
    ps2 = g.paths(ENG, target="role")
    check("encuentra algún camino a un role (source libre)", len(ps2) >= 1, len(ps2))

    print("== dedup / idempotencia de aristas ==")
    g.link(ENG, "user:userB", "grants", "role:admin", "dup")
    check("no duplica la arista", len(g.graph(ENG)["edges"]) == 4, len(g.graph(ENG)["edges"]))

    print("== aislamiento por engagement ==")
    check("otro engagement no ve el grafo", len(g.graph("u1234-otro")["nodes"]) == 0)

    print("== summary ==")
    s = g.summary(ENG)
    check("summary trae nodos/aristas/chains", s["nodes"] >= 5 and s["edges"] == 4 and len(s["chains"]) >= 1, s["by_type"])

    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
