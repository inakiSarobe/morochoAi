"""tests_exec_sandbox.py — Fase 1: el ejecutor aislado saca los secretos del entorno del comando.

Self-contained (no red/DB). Corre con: python security/tests_exec_sandbox.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from security import exec_sandbox  # noqa: E402

_N = {"n": 0, "fail": 0}


def check(name: str, cond: bool, detail: object = "") -> None:
    _N["n"] += 1
    if not cond:
        _N["fail"] += 1
    status = "PASS" if cond else "FAIL"
    line = f"  [{status}] {name}"
    if not cond and detail != "":
        line += f"  -> {detail!r}"
    print(line)


def run() -> bool:
    os.environ["ANTHROPIC_API_KEY"] = "sk-ant-SECRET"
    os.environ["AWS_SECRET_ACCESS_KEY"] = "AKIA-SECRET"
    os.environ["RTAI_ROE_FILE"] = "/app/roe.json"
    os.environ["SOME_API_TOKEN"] = "tok-123"

    e = exec_sandbox.safe_env(home="/tmp/ws")
    check("no filtra ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY" not in e)
    check("no filtra AWS_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY" not in e)
    check("no filtra RTAI_ROE_FILE", "RTAI_ROE_FILE" not in e)
    check("no filtra SOME_API_TOKEN", "SOME_API_TOKEN" not in e)
    check("mantiene PATH", bool(e.get("PATH")))
    check("HOME apunta al workspace", e.get("HOME") == "/tmp/ws")

    allow = {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ", "TMPDIR", "HOME"}
    check("solo claves de la allowlist", set(e.keys()) <= allow, sorted(e.keys()))

    e2 = exec_sandbox.safe_env(extra={"RTAI_WORKSPACE": "/tmp/ws"})
    check("extra agrega solo lo pasado", e2.get("RTAI_WORKSPACE") == "/tmp/ws")
    check("extra no reintroduce ANTHROPIC", "ANTHROPIC_API_KEY" not in e2)

    # En dev (no root / sin runner) el drop de privilegios es no-op (fallback seguro).
    check("drop_privs_preexec es None en dev", exec_sandbox.drop_privs_preexec() is None)
    check("runner_active False en dev", exec_sandbox.runner_active() is False)

    print(f"\n==== exec_sandbox: {_N['n']-_N['fail']}/{_N['n']} PASS ====",
          "TODO OK" if _N["fail"] == 0 else f"{_N['fail']} FALLOS")
    return _N["fail"] == 0


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
