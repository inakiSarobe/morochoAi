# Arquitectura — Visión general del sistema

> Dos etapas separadas: (1) CI/CD / análisis estático defensivo y (2) pentest autorizado ofensivo. Detalle, modelos y la frontera de PoC/CVP: ver [ETAPAS.md](ETAPAS.md).

> RedTeamAI es una plataforma web de **pentest autorizado para un solo operador**. El pentester define las Reglas de Compromiso (RoE) desde el navegador, escribe una orden en lenguaje natural, y el sistema lanza a **Claude** (vía `claude -p`) para que ataque el objetivo **dentro de los límites**, mostrando todo en una consola en vivo. La IA local (Ollama) hace tareas baratas y cerradas; Claude hace el razonamiento y la explotación.

## Para entender rápido (nivel jr)

Pensalo como una **cabina de mando para un hacker ético**:

- **El tablero (web)**: cargás a quién podés atacar y a quién no (el "scope"), con qué credenciales, qué está prohibido, y escribís qué querés que haga.
- **El motor (Claude)**: es el "hacker" real. Recibe tus reglas + tu orden y trabaja solo, usando herramientas (curl, nuclei, un navegador, etc.).
- **El guardia (RoE)**: antes de que el motor toque nada, un guardia revisa que la acción esté permitida por tus reglas. Si no, la bloquea.
- **La radio en vivo (SSE)**: ves en tiempo real lo que el motor va haciendo, paso a paso.
- **El ayudante barato (Ollama)**: un modelo local y gratis que se ocupa de tareas simples (resumir, clasificar, leer archivos grandes) para no gastar el "motor caro".
- **La libreta (memoria)**: todo lo aprendido del objetivo queda guardado, así el próximo ataque arranca sabiendo lo de antes.

## Para entender técnico (nivel sr)

RedTeamAI es un backend **FastAPI + SSE** que orquesta ejecuciones **stateless** de `claude -p`. Cada turno de ataque re-inyecta todo el contexto (no hay estado en Claude entre turnos): metodología + bloque de RoE + subagentes seleccionados por un RAG liviano + un contexto compacto de memoria. El aislamiento por capas es deliberado: el `bridge/` (ejecución + streaming) no conoce a `app`, y la IA local nunca decide ataques.

Piezas y responsabilidades:

| Capa | Módulo | Responsabilidad |
|---|---|---|
| **Web / API** | `web/app.py` | FastAPI: config de RoE, engagements, lanzar ataques, stream SSE, findings, tools, stats. |
| **Constructor de turno** | `web/claude_cmd.py` | Arma la invocación `claude -p` (argv/cwd/env): system prompt, workspace, `--allowedTools`, `--agents`, ruteo de modelo, tope de presupuesto. |
| **Orquestación** | `orchestrator/router.py`, `agent_router.py`, `context_builder.py` | Elige subagentes (RAG) y modelo; arma el contexto compacto por turno. |
| **IA local** | `orchestrator/ollama_client.py` | Tareas cerradas (clasificar/resumir/rutear/leer) con validador; si no valida → `None` → cae a Claude. |
| **Ejecución + streaming** | `bridge/bridgepass.py`, `claude_parser.py`, `events.py` | Corre el proceso, traduce el `stream-json` de Claude a eventos tipados, los persiste (JSONL) y los transmite por SSE. |
| **Reglas de Compromiso** | `roe/model.py`, `store.py`, `guard.py`, `prompt.py`, `scopeguard/matcher.py` | Definen, persisten, **hacen cumplir** y explican las RoE. |
| **Enforcement mecánico** | `hooks/roe_guard_hook.py` | Hook `PreToolUse` que bloquea Bash/WebFetch/WebSearch fuera de las RoE. |
| **Tools estructuradas** | `mcp/pentest_server.py` | Servidor MCP: `record_finding`, `forge_*`, `recall`, `roe_*`, `kb_*`, `cache_*`, `local_*`. |
| **Memoria** | `memory/store.py`, `vector_store.py`, `vmemory.py` | SQLite (findings/turns/digests/recon/cache/jobs) + índice semántico. |
| **Arsenal** | `tools_forge/forge.py` | Fabricar/guardar/ejecutar/buscar herramientas propias. |
| **Métricas** | `analytics.py` | Costo/duración/tokens/tools por turno; estadísticas. |
| **Comunes** | `rtai_common.py` | URL de Ollama, MCP externos (Burp/Caido/Playwright), gateway. |

## Diagrama de contexto (quién habla con quién)

```
        👤 Pentester (un operador)
                 │ navegador
                 ▼
 ┌──────────────────────────────────────────────────┐
 │                RedTeamAI · FastAPI                │
 │                                                  │
 │   web/app.py  ──►  claude_cmd  ──►  orchestrator │
 │   (API + SSE)      (arma turno)    (RAG+contexto)│
 │       │                                  │        │
 │       │                                  ▼        │
 │       ▼                             Ollama local  │
 │   bridge                            (qwen·gratis) │
 │   (ejecuta+streamea)                              │
 │       │                                           │
 │   memoria (SQLite + vectores)  ◄── mcp/pentest_server
 └───────┼───────────────────────────────┬──────────┘
         │ claude -p                      │ usa tools
         ▼                                ▼
   ┌──────────────┐               ┌───────────────────┐
   │  Claude CLI  │──stream-json──►│  (vuelve al bridge)│
   │ motor ataque │               └───────────────────┘
   └──────┬───────┘
          │  cada Bash/Web pasa por el HOOK RoE (PreToolUse)
          │  y sólo entonces ataca dentro de scope
          ├───────────────► 🎯 Objetivo autorizado
          └───────────────► Burp / Caido / Playwright (MCP externos)
```

## Los 3 principios de diseño que explican todo lo demás

1. **Claude es stateless.** No hay conversación persistente en Claude: cada turno se arma desde cero re-inyectando metodología + RoE + agentes + contexto. La "memoria" vive en el servidor (SQLite + vectores), no en el modelo. Ver [attack-turn-flow](attack-turn-flow.md) y [memory-and-context](memory-and-context.md).

2. **La seguridad no depende de que Claude "se porte bien".** Las RoE se hacen cumplir **mecánicamente** con un hook `PreToolUse` que corre en todos los modos, más chequeos en el MCP. Es defensa en profundidad. Ver [roe-enforcement](roe-enforcement.md).

3. **Plata donde cuenta.** El razonamiento duro va a un modelo caro (Opus); el recon/lectura va a modelos baratos (Haiku) o a la IA local gratis (Ollama). Ver [model-routing](model-routing.md).
