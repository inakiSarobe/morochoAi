"""tests_depscan.py — Análisis de vulnerabilidad de dependencias. python -m codeanalysis.tests_depscan"""
from __future__ import annotations

from codeanalysis import depscan

_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def _issues(f):
    return {x["issue"] for x in f}


def run():
    print("== typosquatting ==")
    f = depscan.scan([{"ecosystem": "pypi", "name": "reqeusts", "version": "1.0", "file": "requirements.txt"}])
    check("detecta typosquat de requests", "possible-typosquatting" in _issues(f), f)
    check("severidad high", any(x["severity"] == "high" for x in f))

    print("== paquete popular real NO es typosquat ==")
    f2 = depscan.scan([{"ecosystem": "pypi", "name": "requests", "version": "2.31.0"}])
    check("requests no marca typosquat", "possible-typosquatting" not in _issues(f2), f2)

    print("== supply-chain: version sin fijar / remota ==")
    f3 = depscan.scan([{"ecosystem": "npm", "name": "express", "version": "*"}])
    check("version '*' -> unpinned", "unpinned-or-remote-dependency" in _issues(f3), f3)
    f4 = depscan.scan([{"ecosystem": "npm", "name": "x", "version": "git+https://evil/repo"}])
    check("git+ url -> unpinned/remota", "unpinned-or-remote-dependency" in _issues(f4), f4)

    print("== findings sin valores sensibles ==")
    import json
    check("no hay tokens/paths raros", "password" not in json.dumps(f).lower())

    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
