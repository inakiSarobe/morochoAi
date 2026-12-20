#!/usr/bin/env python3
"""proxy_server.py — MCP PROXY con firewall para los MCP EXTERNOS (Burp/Caido/Playwright).

Cierra el ULTIMO camino de datos crudos al modelo: en vez de que Claude hable directo con los MCP externos
(cuyo resultado entraria al contexto SIN sanear), Claude habla con ESTE proxy. El proxy:
  1) se conecta como CLIENTE a cada MCP externo habilitado,
  2) re-expone sus tools a Claude (mismos nombres + schemas),
  3) al invocarse una tool, reenvia la llamada al externo real, SANEA el texto del resultado (firewall) y
     lo devuelve saneado.

Config por env: RTAI_PROXY_UPSTREAMS = JSON {name: spec} (como rtai_common.external_mcp_servers());
RTAI_ENGAGEMENT para el tokenizer del firewall. Best-effort: si un externo no esta, se saltea (no rompe).
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
from contextlib import AsyncExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import mcp.types as types                              # noqa: E402
from mcp.server.lowlevel import Server                 # noqa: E402
from mcp.server.stdio import stdio_server              # noqa: E402
from mcp.client.session import ClientSession           # noqa: E402
from mcp.client.stdio import stdio_client, StdioServerParameters  # noqa: E402
from mcp.client.sse import sse_client                  # noqa: E402

from security import firewall as fw                    # noqa: E402

ENGAGEMENT = os.environ.get("RTAI_ENGAGEMENT", "default")
try:
    UPSTREAMS = json.loads(os.environ.get("RTAI_PROXY_UPSTREAMS", "{}")) or {}
except Exception:
    UPSTREAMS = {}

server = Server("redteamai-proxy")
_TOOLS: list[types.Tool] = []                          # tools re-expuestas (nombre + schema originales)
_ROUTE: dict[str, ClientSession] = {}                  # tool_name -> sesion del upstream que la sirve


def _sanitize_content(content, source: str):
    """SANEA el texto de cada bloque del resultado del externo (firewall). Imagenes/otros pasan tal cual."""
    out = []
    for block in content or []:
        if isinstance(block, types.TextContent):
            safe = fw.sanitize_str(block.text or "", ENGAGEMENT, source=source)
            out.append(types.TextContent(type="text", text=safe))
        else:
            out.append(block)
    return out


@server.list_tools()
async def _list_tools():
    return _TOOLS


@server.call_tool()
async def _call_tool(name: str, arguments: dict):
    sess = _ROUTE.get(name)
    if sess is None:
        return [types.TextContent(type="text",
                                  text=json.dumps({"ok": False, "error": f"tool desconocida: {name}"}))]
    try:
        res = await sess.call_tool(name, arguments or {})
    except Exception as e:  # noqa: BLE001
        return [types.TextContent(type="text",
                                  text=json.dumps({"ok": False, "error": f"el MCP externo fallo: {e}"}))]
    return _sanitize_content(getattr(res, "content", None), source="mcp_ext")


async def _connect_upstream(stack: AsyncExitStack, name: str, spec: dict) -> None:
    """Abre la sesion a un upstream y registra sus tools. Best-effort: si falla, se saltea (no rompe)."""
    try:
        if spec.get("command"):                        # stdio (ej: playwright)
            params = StdioServerParameters(command=spec["command"], args=spec.get("args", []),
                                           env={**os.environ, **(spec.get("env") or {})})
            read, write = await stack.enter_async_context(stdio_client(params))
        elif spec.get("url"):                          # sse/http (ej: burp, caido)
            read, write = await stack.enter_async_context(sse_client(spec["url"]))
        else:
            return
        session = await stack.enter_async_context(ClientSession(read, write))
        await asyncio.wait_for(session.initialize(), timeout=45)
        tl = await asyncio.wait_for(session.list_tools(), timeout=30)
        for t in tl.tools:
            try:   # quitamos outputSchema: devolvemos texto SANEADO (no structured), no cumpliria el schema
                t = t.model_copy(update={"outputSchema": None})
            except Exception:
                pass
            _TOOLS.append(t)
            _ROUTE[t.name] = session                   # si dos externos comparten nombre, gana el ultimo
        sys.stderr.write(f"[proxy] '{name}': {len(tl.tools)} tools re-expuestas (saneadas)\n")
    except Exception as e:  # noqa: BLE001
        sys.stderr.write(f"[proxy] upstream '{name}' no disponible (se saltea): {e}\n")


async def main() -> None:
    async with AsyncExitStack() as stack:
        for nm, spec in UPSTREAMS.items():
            await _connect_upstream(stack, nm, spec)
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
