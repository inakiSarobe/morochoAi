"""Prueba el motor de consola en vivo (bridge real + parser) con un 'claude falso' que emite
stream-json. Valida el camino que usa la SSE de app.py sin gastar tokens ni atacar nada."""
import asyncio, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from bridge import BridgeManager
from bridge.bridgepass import TERMINAL_STATES

# 'claude falso': imprime lineas stream-json como las de `claude -p --output-format stream-json`
FAKE = r'''
import json,sys,time
def emit(o): print(json.dumps(o),flush=True)
emit({"type":"system","subtype":"init","session_id":"fake123"})
emit({"type":"assistant","message":{"content":[{"type":"text","text":"[[RT_PHASE:recon:active]] Empiezo recon de app.acme.com."}]}})
emit({"type":"assistant","message":{"content":[{"type":"tool_use","name":"Bash","input":{"command":"httpx -u https://app.acme.com"}}]}})
emit({"type":"user","message":{"content":[{"type":"tool_result","content":"200 OK nginx  /api/v2/orders detectado"}]}})
emit({"type":"assistant","message":{"content":[{"type":"text","text":"[[RT_PHASE:recon:success]] [[RT_FINDING:high:IDOR en /api/v2/orders]] Confirmado."}]}})
emit({"type":"result","subtype":"success","total_cost_usd":0.01,"usage":{"input_tokens":1200,"output_tokens":300}})
'''

async def main():
    mgr = BridgeManager(jobs_dir=ROOT / "logs" / "jobs")
    job = mgr.create_job("test-bridge", [sys.executable, "-c", FAKE], str(ROOT))
    q = mgr.subscribe(job)
    mgr.start_job(job)
    seen = []
    while True:
        try:
            ev = await asyncio.wait_for(q.get(), timeout=10)
        except asyncio.TimeoutError:
            break
        seen.append(ev)
        t = ev.get("type")
        label = t
        if t == "ai_token": label = f"ai_token: {ev['text'][:50]}"
        elif t == "tool": label = f"tool[{ev.get('action')}]: {(ev.get('detail') or ev.get('partial') or '')[:50]}"
        elif t == "phase": label = f"phase: {ev['phase']}->{ev['status']}"
        elif t == "result": label = f"FINDING: {ev['finding']}"
        elif t == "status": label = f"status: {ev.get('status')}"
        print(" •", label)
        if t == "status" and ev.get("job_id") and ev.get("status") in TERMINAL_STATES:
            break
    types = {e["type"] for e in seen}
    need = {"status", "ai_token", "tool", "phase", "result"}
    print("\ntipos vistos:", sorted(types))
    assert need.issubset(types), f"faltan tipos: {need - types}"
    fnd = [e for e in seen if e["type"] == "result"]
    assert fnd and fnd[0]["finding"]["severity"] == "high", "finding no parseado"
    print("OK — bridge + parser + eventos SSE funcionan (fases, tool, hallazgo, estado final).")

asyncio.run(main())
