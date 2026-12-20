"""eval/ — Sistema de observabilidad + evaluación de agentes IA (AI Quality Center).

Capa de instrumentación/evaluación POR ENCIMA del motor (no lo modifica). Deriva del stream que ya
captura `lab/capture` (tabla `iolog`) + `jobs`, normaliza a un modelo de eventos/trazas con event_type
y trace_id, redacta secretos, y corre evaluadores en capas (regla → heurística → LLM judge → ground
truth). Todo scopeado por tenant (user_id de la clave `u{id}-`).

Módulos:
  util.py       → parseo tenant/conversación de la clave scopeada.
  redact.py     → redacción de secretos/PII (credenciales RoE, tokens, passwords, api keys).
  store.py      → tablas obs_events + evaluations (misma redteamai.db; índices para volumen).
  normalize.py  → iolog+jobs → obs_events (event_type/trace_id, contenido redactado).
  detectors.py  → Capa 1/2 determinística (hallucination AI-claim-vs-evento, loops, errores…).
  pipeline.py   → process_job(): normaliza + evalúa (se llama en on_complete y en backfill).
"""
