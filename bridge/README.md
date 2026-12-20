# bridge/ — Motor de ejecución y streaming (bridgepass)

El bridge es el componente que **ejecuta cosas y las transmite en vivo**: corre `claude -p`
(stateless), lanza las herramientas MCP y los procesos, parsea su salida (stream-json) y la
convierte en el **stream de eventos tipados** que consume el frontend por SSE.

## Origen y aislamiento
Copia **propia** de PASS, con base en el patrón `JobManager` + SSE de `D:\Python\AI H1 WebSite\
server.py` (que conozco a fondo). Archivo principal: `bridgepass.py` — **nunca** `bridge.py`
compartido con H1 (ver ADR 0002).

## Qué hace
- Arranca un "job" por turno de auditoría y le asigna un log propio.
- Ejecuta `claude -p` con el comando `/pass` y el contexto compacto de la IA local.
- Captura el stream **como JSON tipado** (sin renderizar a texto — la lección del bug de H1) y
  lo publica a los suscriptores (SSE) y a un log por job.
- Emite eventos `ai_token`, `phase`, `tool`, `memory`, `status`, `result` (ver `docs/REALTIME.md`).
- Aplica el **scope-guard** antes de ejecutar cualquier herramienta.

## Diferencia con el bridge de H1
H1 usaba el bridge para cruzar Windows↔WSL (la web corría en Docker). PASS vive entero en WSL,
así que el bridge es un **motor de ejecución/streaming interno**, no un proxy entre sistemas.

> Se implementa en la **Fase 3**.
