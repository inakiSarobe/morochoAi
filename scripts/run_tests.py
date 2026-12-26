#!/usr/bin/env python3
"""run_tests.py — corre la suite de tests de Morocho y reporta. Exit != 0 si algo falla.

Cada modulo de test expone `run()` y hace `sys.exit(0 if run() else 1)`.

Uso:
  python scripts/run_tests.py          # suite CORE: determinista, sin red/DB/servicios (la que corre el CI)
  python scripts/run_tests.py --all    # ademas los tests que pueden necesitar servicios (DB, red, embeddings)
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Tests deterministas, sin dependencias de servicios externos -> corren en CI.
CORE = [
    "security/tests_firewall.py",
    "security/tests_output_firewall.py",
    "security/tests_policy.py",
    "security/tests_enforce.py",
    "security/tests_dbaudit.py",
    "security/tests_reverse.py",
    "security/tests_exec_sandbox.py",
    "security/tests_flows.py",
    "security/tests_plan.py",
    "security/tests_plan_ui.py",
    "security/tests_report.py",
    "security/tests_free_api.py",
]

# Necesitan el layout /app, servicios (DB, red, embeddings, ollama) o modulos del motor:
# fuera del CI por defecto. Correlos dentro del contenedor.
EXTRA = [
    "security/tests.py",            # asume _WS_ROOT=/app/data/workspaces
    "security/tests_injection.py",  # importa web/claude_cmd
    "security/tests_proxy.py",      # abre /app/mcp/proxy_server.py (async MCP)
    "codeanalysis/tests.py",
    "codeanalysis/tests_ai_gateway.py",
    "codeanalysis/tests_depscan.py",
    "codeanalysis/tests_pipeline.py",
    "graph/tests.py",
    "intel/tests.py",
    "pool/tests.py",
    "session_resume/tests.py",
    "claude_account/tests.py",
]


def run_one(rel: str) -> bool:
    p = ROOT / rel
    if not p.exists():
        print(f"[SKIP] {rel} (no existe)")
        return True
    print(f"\n######## {rel} ########")
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    try:
        r = subprocess.run([sys.executable, str(p)], cwd=str(ROOT), env=env, timeout=300)
        return r.returncode == 0
    except subprocess.TimeoutExpired:
        print(f"[TIMEOUT] {rel}")
        return False


def main() -> int:
    which = list(CORE)
    if "--all" in sys.argv:
        which += EXTRA
    failed = [t for t in which if not run_one(t)]
    print("\n" + "=" * 56)
    if failed:
        print(f"FALLARON {len(failed)}/{len(which)}:")
        for t in failed:
            print(f"  - {t}")
        return 1
    print(f"TODO OK: {len(which)}/{len(which)} suites pasaron")
    return 0


if __name__ == "__main__":
    sys.exit(main())
