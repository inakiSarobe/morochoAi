"""tests_flows.py — Fase 1 (hallazgos con recibo): flows request/response atados a findings.

Self-contained: usa una DB temporal, no toca la real. Corre con: python security/tests_flows.py
"""
from __future__ import annotations

import os
import sys
import tempfile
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
    tmp = Path(tempfile.mkdtemp()) / "test_flows.db"
    store.DB = tmp
    store._INITED = False
    store.init(force=True)

    fid = store.record_flow("eng1", "GET", "https://t/api/1",
                            "GET /api/1 HTTP/1.1\nCookie: s=abc", "HTTP/1.1 200 OK\n{\"id\":2}", 200, 0)
    check("record_flow devuelve id", isinstance(fid, int) and fid > 0, fid)

    f = store.get_flow(fid)
    check("get_flow trae el recibo", f is not None and f["url"] == "https://t/api/1", f)
    check("guarda method y status", bool(f) and f["method"] == "GET" and f["status"] == 200)
    check("guarda request y response crudos", bool(f) and "Cookie" in f["request"] and "200 OK" in f["response"])

    store.link_flow_to_finding(fid, 42)
    f2 = store.get_flow(fid)
    check("link_flow_to_finding ata al finding", bool(f2) and f2["finding_id"] == 42)

    store.record_flow("eng1", "POST", "https://t/api/2", "POST /api/2", "HTTP/1.1 500", 500, 42)
    store.record_flow("eng2", "GET", "https://otro/x", "", "", 200, 0)

    byfinding = store.list_flows("eng1", 42)
    check("list_flows filtra por finding_id", len(byfinding) == 2, len(byfinding))

    byeng = store.list_flows("eng1")
    check("list_flows filtra por engagement", len(byeng) == 2, len(byeng))
    check("el listado trae previews (no cuerpos enteros)", all("request_preview" in x for x in byeng))

    try:
        os.remove(tmp)
    except Exception:
        pass

    print(f"\n==== flows: {_N['n']-_N['fail']}/{_N['n']} PASS ====",
          "TODO OK" if _N["fail"] == 0 else f"{_N['fail']} FALLOS")
    return _N["fail"] == 0


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
