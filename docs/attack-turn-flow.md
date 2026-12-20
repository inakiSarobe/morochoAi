# Flujo de un turno de ataque

> Qué pasa, exactamente, desde que el pentester aprieta "atacar" hasta que ve la respuesta en la consola y el turno queda guardado en la memoria. Este es el flujo central de RedTeamAI.

## Para entender rápido (nivel jr)

1. Escribís una orden (ej: *"probá IDOR en el flujo de pago"*) y le das enviar.
2. El sistema revisa que tus reglas (RoE) sean válidas.
3. Arma un "paquete" para Claude: tu orden + las reglas + qué especialistas usar + un resumen de lo que ya se sabe del objetivo.
4. Lanza a Claude como un programa aparte y **te va mostrando en vivo** lo que hace (cada texto, cada herramienta que usa, cada resultado).
5. Cuando termina, guarda la respuesta, calcula cuánto costó, y hace un mini-resumen del turno para el futuro.

## Diagrama de secuencia (el camino completo)

```
  Pentester
     │  (1) POST /api/attack {engagement, message, model?}
     ▼
 ┌──────────────┐  (2) RoE.is_valid()  ── si no ──► 400
 │  web/app.py  │
 └──────┬───────┘
        │ (3) build_job()
        ▼
 ┌──────────────┐  (4) escribe workspace: roe.json, settings.json+hook, mcp_config.json
 │  claude_cmd  │  (5) router.plan_turn() ──► modelo + subagentes (RAG)
 └──────┬───────┘  (6) devuelve {argv, cwd, env, plan}
        │ (7) add_turn(user) + add_job(running)  ──► memoria
        ▼
 ┌──────────────┐  (8) create_job + start_job
 │    bridge    │──(9) subprocess: claude -p --output-format stream-json──┐
 └──────┬───────┘                                                        │
        │                                                                ▼
        │                                                        ┌──────────────┐
        │   ┌────────  BUCLE por cada línea de stdout  ────────┐ │  claude -p   │
        │   │ (10) línea stream-json  ◄───────────────────────── │  (motor)     │
        │   │ (11) claude_parser → eventos (ai_token/tool/       │ └──────────────┘
        │   │      phase/finding/status)                         │
        │   │ (12) persistir en <job>.jsonl                      │
        │   │ (13) publicar a suscriptores                       │
        │   │ (14) SSE data:{...} ──► consola en vivo (Pentester)│
        │   └────────────────────────────────────────────────────┘
        ▼
 (15) exit code → status final (success/failed/cancelled) → SSE final
 (16) on_complete(job):
        · set_job_status + add_turn(assistant)      ──► memoria
        · summarize(turno) con Ollama → digest (UNA vez)
        · analytics.record_job_metrics (costo/tokens/tools)
```

## Para entender técnico (nivel sr)

### 1. Recepción y validación — `POST /api/attack` (`web/app.py:112`)
Se valida que haya mensaje y que la RoE del engagement sea válida (`roe.is_valid()`); si no, `400`. Nada se ejecuta con una RoE inválida.

### 2. Construcción del turno — `claude_cmd.build_job` (`web/claude_cmd.py:178`)
Se corre en un thread (`asyncio.to_thread`) porque hace I/O y CPU. Prepara el **workspace del engagement** en `data/workspaces/<eng>/`:
- `roe.json` — las reglas serializadas.
- `settings.json` — registra el hook `PreToolUse` que hace cumplir las RoE (ver [roe-enforcement](roe-enforcement.md)).
- `mcp_config.json` — el servidor MCP interno `redteamai` + los MCP externos habilitados (Burp/Caido/Playwright).

Luego arma:
- **system prompt** = metodología (`commands/redteam.md`) + bloque RoE + menú de subagentes RAG.
- **user prompt** = contexto compacto de memoria + el mensaje del pentester.
- **argv** de `claude -p` con `--output-format stream-json`, `--allowedTools` (pre-aprobadas, sin bypass de permisos porque corre como root), `--agents` (subagentes con su modelo ruteado), `--model`, y `--max-budget-usd` como válvula anti-runaway.

### 3. Ejecución + streaming — `bridge/bridgepass.py`
`BridgeManager` corre el proceso con `asyncio.create_subprocess_exec` (stderr unido a stdout) y **lee línea por línea**. Cada línea se traduce con `parse_claude_line` a eventos tipados, que se **persisten** en `<job_id>.jsonl` y se **publican** a los suscriptores SSE. Un solo event loop → sin locks. Si un consumidor SSE es lento y su cola se llena, se descartan eventos (el frontend reconstruye desde el archivo y deduplica).

### 4. Traducción del stream — `bridge/claude_parser.py`
Función **pura** `parse_claude_line`: convierte el `stream-json` de Claude en eventos (`ai_token`, `tool`, `phase`, `result/finding`, `status`). Lección aprendida de un proyecto anterior (H1): **nunca** renderizar a texto y re-parsear; se estructura una sola vez. Además detecta marcadores que Claude imprime en su texto —`[[RT_PHASE:...]]` (mueve la barra de etapas) y `[[RT_FINDING:...]]` (registra hallazgo)— y los saca del texto visible.

### 5. Consola en vivo — SSE `GET /api/events/{job_id}` (`web/app.py:185`)
Primero hace **backfill** de los eventos ya persistidos (reconexión segura), luego streamea en vivo desde una `asyncio.Queue`, con keep-alives cada 15 s. Cierra cuando llega un `status` terminal.

### 6. Cierre del turno — callback `on_complete` (`web/app.py:134`)
Cuando el job termina, el bridge invoca `on_complete` (desacoplado: el bridge no sabe qué hace). Ahí el backend:
- marca el estado final del job (`set_job_status`),
- registra métricas del turno (`analytics.record_job_metrics`),
- **absorbe el turno**: junta el texto de Claude y lo guarda como `assistant`,
- dispara en un thread un **digest** del turno con Ollama (`summarize`) — computado **una sola vez**, sin re-comprimir, para que el resumen rodante no se degrade exponencialmente.

## Por qué así (decisiones clave)
- **Stateless + re-inyección** → reproducible, sin arrastrar estado corrupto entre turnos.
- **Persistir eventos en JSONL** → la consola sobrevive a recargar la página y a reconexiones (backfill).
- **Digest una vez** → memoria compacta sin degradación (no se resume el resumen del resumen).
- **`on_complete` desacoplado** → el bridge es una capa baja reutilizable y testeable con un "claude falso".
