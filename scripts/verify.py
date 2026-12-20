"""Verificacion de integracion: reproduce lo que hace claude_cmd.build_job usando el ROOT real,
para probar que las piezas componen y que se escriben los archivos del job. (claude_cmd.py y app.py
viven en el scratchpad hasta que el operador los copie; aca validamos su LOGICA con los modulos reales.)"""
import json, os, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# --- imports que usan app.py y claude_cmd.py ---
import fastapi                                        # noqa
from bridge import BridgeManager                      # noqa
from bridge.bridgepass import TERMINAL_STATES         # noqa
from roe import store as roe_store
from roe.model import categories_catalog
from roe.prompt import render_roe_block
from memory import store as mem_store, vmemory        # noqa
from orchestrator import router, context_builder, ollama_client  # noqa
from tools_forge import forge                         # noqa
print("[+] todos los imports de app.py/claude_cmd.py resuelven")

CONFIG = json.loads((ROOT / "config.json").read_text())
ENG = "acme-demo"
MSG = "Revisá /api/v2/orders por IDOR con user1, sin tocar producción; después encadená con SSRF."

# replica build_job
ws = ROOT / "data" / "workspaces" / ENG
ws.mkdir(parents=True, exist_ok=True)
roe = roe_store.get_or_default(ENG)
(ws / "roe.json").write_text(json.dumps(roe.to_dict(), ensure_ascii=False), encoding="utf-8")
plan = router.plan_turn(MSG, CONFIG["engine"]["claude_model"], CONFIG["engine"]["claude_model_heavy"], k=4)
methodology = (ROOT / "commands" / "redteam.md").read_text()
sysprompt = methodology + "\n\n" + render_roe_block(roe)
ctx = context_builder.build_context(ENG, MSG)

argv = [CONFIG["engine"]["claude_bin"], "-p", "--output-format", "stream-json", "--verbose",
        "--model", plan["model"], "--append-system-prompt", "<omitido>",
        "--mcp-config", str(ws/"mcp_config.json"), "--settings", str(ws/"settings.json"),
        "--add-dir", str(ROOT), "--permission-mode", "bypassPermissions",
        "--dangerously-skip-permissions", "<prompt>"]

print("[+] modelo elegido:", plan["model"])
print("[+] agentes RAG:", [a["agent"] for a in plan["agents"]])
assert "REGLAS DE COMPROMISO" in sysprompt and "app.acme.com" in sysprompt, "RoE no inyectada"
assert "record_finding" in methodology and "reproduce" in methodology, "metodologia sin findings"
print("[+] system prompt inyecta RoE + scope + metodologia de findings  (len=%d)" % len(sysprompt))
print("[+] contexto compacto (%d chars):" % len(ctx))
print("    " + ctx.replace("\n", "\n    ")[:400])
print("[+] argv listo:", " ".join(argv[:8]), "...")
print("\nOK — la logica de build_job compone correctamente.")
