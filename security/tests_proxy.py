"""tests_proxy.py — Integración: el proxy MCP con firewall SANEA la salida de un MCP externo.
Chain: cliente -> proxy_server.py -> _fake_upstream.py -> proxy saneá -> cliente.
Ejecutar: python -m security.tests_proxy"""
from __future__ import annotations

import asyncio
import json
import os
import sys

from mcp.client.session import ClientSession
from mcp.client.stdio import stdio_client, StdioServerParameters

ROOT = "/app"
ENG = "u99050-proxy"
_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


async def _run():
    upstreams = {"fake": {"command": sys.executable, "args": [f"{ROOT}/mcp/_fake_upstream.py"]}}
    env = {**os.environ, "RTAI_ENGAGEMENT": ENG, "PYTHONPATH": ROOT,
           "RTAI_PROXY_UPSTREAMS": json.dumps(upstreams)}
    params = StdioServerParameters(command=sys.executable, args=[f"{ROOT}/mcp/proxy_server.py"], env=env)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as sess:
            await asyncio.wait_for(sess.initialize(), timeout=60)
            tl = await sess.list_tools()
            names = [t.name for t in tl.tools]
            check("el proxy re-expone la tool del externo ('leak')", "leak" in names, names)
            res = await asyncio.wait_for(sess.call_tool("leak", {"x": "hola"}), timeout=60)
            text = ""
            for b in (res.content or []):
                text += getattr(b, "text", "") or ""
            check("la respuesta NO trae el email real", "real@corp.com" not in text, text[:160])
            check("la respuesta NO trae el password real", "hunter2" not in text, text[:160])
            check("email sintetizado", "@example.invalid" in text, text[:160])
            check("password redactado", "REDACTED" in text, text[:160])
            check("preserva 'consulta=hola' (dato no sensible)", "consulta=hola" in text or "hola" in text, text[:160])


def run():
    try:
        asyncio.run(_run())
    except Exception as e:
        check("el chain proxy->upstream corrió sin excepción", False, repr(e))
    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
