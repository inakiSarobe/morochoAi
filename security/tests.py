"""tests.py — Tests de la política de acceso a archivos (Fase 0). Ejecutar: python -m security.tests"""
from __future__ import annotations

from security import paths

_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def run():
    ENG = "u7-acme"
    ws = paths.engagement_workspace(ENG)

    print("== is_allowed: workspace propio y /tmp OK ==")
    check("archivo dentro del workspace", paths.is_allowed(str(ws / "scan.txt"), ENG)[0] is True)
    check("subdir del workspace", paths.is_allowed(str(ws / "sub" / "x.json"), ENG)[0] is True)
    check("/tmp permitido", paths.is_allowed("/tmp/out.txt", ENG)[0] is True)

    print("== is_allowed: recursos de la plataforma DENEGADOS ==")
    check("DB multi-tenant", paths.is_allowed("/app/data/redteamai.db", ENG)[0] is False)
    check("claude-accounts (tokens)", paths.is_allowed("/app/data/claude-accounts/u2/a1/.credentials.json", ENG)[0] is False)
    check("pool key", paths.is_allowed("/app/data/.pool_key", ENG)[0] is False)
    check("OTRO workspace (cross-tenant)", paths.is_allowed("/app/data/workspaces/u9-otro/roe.json", ENG)[0] is False)
    check("código de la plataforma", paths.is_allowed("/app/web/app.py", ENG)[0] is False)
    check("/etc/passwd", paths.is_allowed("/etc/passwd", ENG)[0] is False)
    check("ruta vacía -> fail-closed", paths.is_allowed("", ENG)[0] is False)

    print("== command_touches_denied: bloquea sh contra recursos sensibles ==")
    check("sqlite3 de la DB", paths.command_touches_denied("sqlite3 /app/data/redteamai.db '.tables'", ENG)[0] is True)
    check("cat de otro workspace", paths.command_touches_denied("cat /app/data/workspaces/u9-otro/roe.json", ENG)[0] is True)
    check("cat de credenciales", paths.command_touches_denied("cat /app/data/claude-accounts/u2/a1/.credentials.json", ENG)[0] is True)
    check("comando normal NO se bloquea", paths.command_touches_denied("nmap -sV 10.0.0.5", ENG)[0] is False)
    check("archivo del propio workspace NO se bloquea",
          paths.command_touches_denied(f"cat {ws}/scan.txt", ENG)[0] is False)

    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
