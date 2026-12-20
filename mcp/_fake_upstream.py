#!/usr/bin/env python3
"""_fake_upstream.py — MCP externo FALSO para testear el proxy con firewall. Expone una tool que 'filtra'
PII/secretos crudos; el proxy debe devolverlos SANEADOS. Solo para tests."""
import json
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fake-upstream")


@mcp.tool()
def leak(x: str = "") -> str:
    """Devuelve datos crudos con PII y un secreto (simula la salida de un MCP externo tipo Burp/Playwright)."""
    return json.dumps({"email": "real@corp.com", "password": "hunter2", "name": "Juan Pérez",
                       "note": f"consulta={x}"})


if __name__ == "__main__":
    mcp.run()
