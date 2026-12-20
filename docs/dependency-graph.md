# Arquitectura y dependencias

## Resumen del grafo

- Archivos en el grafo: 34
- Módulos raíz (nadie los importa): 16
- Módulos hoja (no importan a otros): 8
- Archivos aislados: 4

## Archivos más conectados (núcleo del sistema)

| Archivo | Conexiones |
|---|---|
| `web/app.py` | 9 |
| `memory/__init__.py` | 8 |
| `scripts/verify.py` | 8 |
| `roe/model.py` | 7 |
| `orchestrator/__init__.py` | 6 |
| `roe/__init__.py` | 6 |
| `bridge/__init__.py` | 6 |
| `bridge/bridgepass.py` | 6 |
| `mcp/pentest_server.py` | 5 |
| `rtai_common.py` | 4 |
| `tools_forge/__init__.py` | 4 |
| `roe/prompt.py` | 4 |
| `web/claude_cmd.py` | 4 |
| `bridge/claude_parser.py` | 3 |
| `roe/guard.py` | 3 |

## Subsistemas detectados

### analytics  (30 archivos, 55 conexiones internas)

- `analytics.py`
- `bridge/__init__.py`
- `bridge/bridgepass.py`
- `bridge/claude_parser.py`
- `bridge/events.py`
- `hooks/roe_guard_hook.py`
- `mcp/pentest_server.py`
- `memory/__init__.py`
- `memory/vmemory.py`
- `orchestrator/__init__.py`
- `orchestrator/context_builder.py`
- `orchestrator/ollama_client.py`
- `orchestrator/router.py`
- `roe/__init__.py`
- `roe/guard.py`
- `roe/model.py`
- `roe/prompt.py`
- `roe/store.py`
- `rtai_common.py`
- `scopeguard/__init__.py`
- `scopeguard/matcher.py`
- `scripts/test_bridge.py`
- `scripts/test_core.py`
- `scripts/test_gateway.py`
- `scripts/test_roe.py`
- `scripts/verify.py`
- `tools_forge/__init__.py`
- `tools_forge/forge.py`
- `web/app.py`
- `web/claude_cmd.py`

## Diagrama de dependencias

> El grafo completo tiene decenas de nodos: como ASCII sería ilegible. El diagrama visual (renderizable con Mermaid) está en `diagrams/dependency_graph.mmd`. Arriba está el núcleo (archivos más conectados) y los subsistemas, que es lo que conviene leer.

