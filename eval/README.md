# AI Quality Center — Observabilidad + Evaluación de agentes IA

Capa **por encima** del motor (no lo modifica). Convierte el stream que ya captura `lab/capture`
(tabla `iolog`) en un modelo de eventos/trazas normalizado, redacta secretos, y corre evaluadores en
capas. Todo scopeado por tenant. Dashboard admin-only en **`/quality`**.

## Estado por fases (plan del prompt original)
- **Fase 0** — Auditoría ✅
- **Fase 1** — Instrumentación evento/trace + detectores determinísticos ✅
- **Fase 2** — Analítica determinística ✅ (reusa `lab/analyzer` + detectores)
- **Fase 3** — Evaluation engine (capas rule/heuristic/llm_judge/ground_truth) ✅
- **Fase 4** — LLM Judge (Ollama) ✅
- **Fase 5** — Ground truth + P/R/F1 + regresión (`eval/metrics.py`) ✅
- **Fase 6** — Dashboard ampliado: latencia p50/p95/p99, tendencias, comparación tool/modelo
  (`eval/analytics.py`) ✅
- **Fase 7** — Revisión humana completa: cola priorizada + progreso + acuerdo (`store.review_queue/stats`) ✅
- **Fase 8** — Suite de regresión: datasets gold + gate pass/fail + historial (`eval/regression.py`) ✅
- **Fase 9** — Alertas por umbral + detección de anomalías (`eval/alerts.py`) ✅

## Modelo de datos (misma `redteamai.db`, SQLite; migrable a Postgres — capa de acceso agnóstica)
- **`obs_events`** — evento normalizado: `event_type` (user_message|agent_message|llm_request|
  llm_response|tool_call|tool_result|tool_error|finding_created|conversation_finished), `tenant`,
  `conversation` (engagement), `trace_id` (job), `turn_idx`, `source`, `tool_name`, `duration_ms`,
  `tokens`, `is_error`, `content` (**REDACTADO**), `metadata`. Índices por (tenant,ts), trace, conv, tipo.
- **`evaluations`** — resultado de un evaluador: `layer` (rule|heuristic|llm_judge|ground_truth),
  `evaluator`+`evaluator_version`, `category`, `label` (ok|problem|unknown), `severity`
  (critical|high|medium|low|info), `score`, `confidence`, `reason`, `evidence` (JSON, para drill-down),
  `status`/`failure_reason`/`retry_count`, y columnas de **human review** (`human_label`, `human_reviewer`,
  `review_status`, `review_comment`, `reviewed_at`).

## Mapeo del stream → eventos (equivalencia, sin trace/span nuevo)
- **conversación** = engagement (secuencia de ataques con un cliente).
- **traza** = un job (`/api/attack` = una corrida de `claude -p`).
- **evento** = cada tool_call / llm_call / agent_message de esa traza.
`iolog` → `obs_events` en `eval/normalize.py` (`(claude,out,text)→agent_message`,
`(tool,in,X)→tool_call`, `(tool,out,X)→tool_result/tool_error`, `(ollama,*)→llm_request/response`).

## Detectores determinísticos (Capa 1/2 — sin LLM)
En `eval/detectors.py`, cada hallazgo lleva **evidencia + confianza** (nunca "error=true" a secas):
- **ClaimConsistency** → `possible_hallucinated_action`: el agente afirma usar una herramienta
  (nmap/sqlmap/…) pero **no hay tool_call** que la ejecute. También `unsubstantiated_finding_claim`:
  afirma vuln confirmada sin `record_finding`.
- **LoopDetector** → `tool_loop`: mismo tool_call (herramienta+comando) repetido ≥3×.
- **ToolErrorRate** → `high_tool_error_rate`: proporción alta de tool_error.

## LLM Judge (Capa 3 — `eval/judge.py` + `eval/judge_prompts.py`)
Evaluación **semántica** con **Ollama local (qwen3:8b), NO Claude** (el safeguard corta contenido
ofensivo de pentest). Es la Capa 3: **solo problemas que las reglas no pueden ver**.
- **Cascada de costo (#28)**: `select_traces()` prioriza las trazas **flageadas por reglas** + una
  **muestra** (`judge_sample_rate`) del resto, salta las ya juzgadas, y corta en `judge_max_per_run`.
- **Una llamada por traza** devuelve **4 dimensiones** (correctness, hallucination, tool_consistency,
  completeness) → 1 evaluación por dimensión (`layer='llm_judge'`, `evaluator=<Dim>Evaluator`). Controla
  costo/latencia (vs N llamadas).
- **Digest de evidencia** (`build_digest`): orden + tool_calls + muestras de tool_results + texto del
  agente + findings, **redactado y capado** (`digest_max_chars`) para entrar en el ctx de ollama.
- **Output estructurado + schema (#39)**: `format=json` + `validate()` (coerciona tipos, clampa scores a
  [0,1], label ∈ ok/problem/unknown, dimensión faltante → unknown). `judge_min_score_problem` pisa un
  label optimista con score bajo.
- **Prompts versionados (#17)**: `judge_prompts.py` (`PROMPT_VERSION`) exige evaluar solo la evidencia,
  no inventar, separar hechos de inferencias, citar evidencia, usar `unknown` si no alcanza.
  `evaluator_version = "{JUDGE_VERSION}/{PROMPT_VERSION}/{model}"`.
- **Fallbacks (#38)**: si ollama no responde / JSON inválido (reintenta 1×) / schema inválido → una
  evaluación `status='failed'` + `failure_reason` (reintentable). NO se pierde nada.
- **Self-observability (#37)**: cada llamada del judge queda en `iolog` (tag `judge`) con latencia/tokens.
- **NO es verdad absoluta (#41)**: es la capa más baja de la jerarquía; ground truth / tool_result /
  system event / human review mandan por encima.

Corrida: `POST /api/quality/judge/run` (async, hilo) · estado `GET /api/quality/judge/status` ·
o `python -c "from eval import judge; judge.run()"`. Latencia ~70-100s/traza en la GTX 1060 (costo $0).

## Ground truth + precisión (Fase 5 — `eval/metrics.py`)
Mide qué tan bien aciertan los evaluadores comparándolos contra la **verdad de referencia** (`ground_truth`):
- **Origen de la verdad**: la revisión humana en el dashboard (👤) escribe ground truth automáticamente
  (`true_positive`→problem, `false_positive`→ok en esa traza+categoría). `seed_ground_truth_from_reviews`
  convierte todas las reviews ya hechas en un dataset de arranque. También se puede etiquetar a mano
  (`POST /api/quality/groundtruth`). Datasets nombrados (`dataset`, default `'default'`).
- **Métrica**: cada `(capa, categoría)` es una detección binaria sobre las trazas con verdad para esa
  categoría → TP/FP/FN/TN → **precision / recall / F1** (micro global + por grupo). Recall < 1 = el
  evaluador se pierde problemas reales (FN); precision < 1 = flaggea de más (FP). `recall = —` cuando no
  hay positivos en la verdad todavía (0/0, no es un error).
- **Regresión** (`metric_snapshots`): `snapshot(label)` congela las métricas actuales como baseline;
  `regression(baseline)` compara contra el estado actual y **marca REGRESIÓN** si el F1 de un grupo baja
  más que `REGRESSION_F1_DROP` (0.05). También hay desglose **por `evaluator_version`** para comparar
  prompts/detectores viejos vs nuevos. Stdlib puro (sin numpy). Verificado contra confusiones calculadas a
  mano (dataset sintético controlado 2/1/1/2 → P=R=F1=2/3).

## Analítica: latencia, tendencias, comparación (Fase 6 — `eval/analytics.py`)
Todo derivado de `obs_events` (redactado) + `evaluations`, percentiles en stdlib puro:
- **Latencia p50/p95/p99** de: la **traza** (ataque entero, `conversation_finished.duration_ms`) y el
  **LLM** (`llm_response.duration_ms`, ollama). Ambas con datos reales verificados (traza ~380s p50,
  LLM ~55s p50). Desglose por tipo de evento y por source.
- **Comparación por tool**: llamadas, errores y **tasa de error** por herramienta (datos reales; ej.
  `browser_click` 21% vs `Bash` 4%). **Duración por tool INSTRUMENTADA** (`bridgepass.py` escribe un
  sidecar `<job>.timings.jsonl` con un wall-clock por línea del stream; `lab/capture.py` empareja
  `tool_use`→`tool_result` por `tool_use_id` y computa `duration_ms` = resultado − pedido, que va a la
  fila de salida del iolog → obs_events). `tool_dur_instrumented` es dinámico: aparece p50/p95 por tool
  en cuanto hay ataques nuevos. Las trazas históricas NO la tienen (su stream crudo ya se borró).
- **Comparación por modelo** (nivel traza, `metadata.model`): trazas, tasa de problemas, latencia p95,
  costo y tokens promedio.
- **Tendencias por día**: trazas, problemas, tool calls, tasa de error, latencia p95.
- **Por agente/subagente**: NO disponible (la captura no etiqueta el agente por evento) — se documenta en
  `agent_note` en vez de inventarlo.

## Revisión humana (Fase 7 — `store.review_queue` / `review_stats`, pestaña «Revisión»)
- **Cola priorizada** de evaluaciones pendientes (sin `human_label`), ordenada por severidad y recientes.
  Marca **⚑ desacuerdo entre capas** (misma traza flageada por reglas Y por el judge = alto valor de
  revisión). Filtros por severidad/capa/categoría.
- **Progreso + acuerdo**: pendientes / revisadas / **acuerdo = precisión de la máquina sobre lo revisado**
  (TP/(TP+FP)). Cada ✔/✘ escribe `human_label` **y** ground truth (Fase 5) en una sola acción.
- Está por encima de la jerarquía del LLM judge: la revisión humana manda.

## Suite de regresión (Fase 8 — `eval/regression.py`, dentro de «Precisión»)
El **gate de calidad**: corré la suite después de tocar un prompt/detector.
- **Datasets gold** = etiquetas de `ground_truth` bajo un nombre (`dataset`). `datasets_overview()` lista
  tamaño/balance.
- `run_suite(dataset, baseline, reprocess)`: (1) opcional **reprocesa** los detectores determinísticos
  sobre las trazas del dataset (para cambios de CÓDIGO; respeta reviews; el judge NO se re-corre acá),
  (2) mide P/R/F1, (3) compara contra el baseline → **PASS/FAIL** (falla si algún grupo regresó F1 más
  que el umbral). Se persiste en `regression_runs` (historial pass/fail). Verificado: baseline perfecto →
  PASS; al borrar una predicción (recall ↓) → FAIL con ΔF1=−0.33 y el grupo marcado REGRESIÓN.

## Alertas + anomalías (Fase 9 — `eval/alerts.py`, pestaña «Alertas»)
`evaluate()` corre sobre datos reales de una ventana y crea filas en `alerts` (sin IA → barato; se llama
en `_on_complete` tras cada ataque y con `POST /api/quality/alerts/check`). Dos tipos:
- **threshold**: `problem_rate` global, `tool_error_rate` por tool, `judge_failure_rate`, `latency_p95`
  de la traza superan un límite de `config.json → alerts`.
- **anomaly**: **z-score** del último día contra la media/desvío histórico de la serie (problemas/día,
  tasa de error/día); dispara si supera `anomaly_z`. Requiere `anomaly_min_history` días; si no hay
  historia **lo dice y NO inventa** (`"sin historia suficiente"`).
- **Dedup por fingerprint** (`kind|category|scope`) mientras la alerta siga `active` → no spamea.
  Estados: active → ack → resolved. Verificado: z-score a mano (z=21.21), dedup (2ª corrida crea 0),
  y con la config honesta por defecto disparó 2 reales (problem_rate 67% > 50%, anomalía problems z=4.86).

## Memory Bench & Audit (`eval/membench.py`, página `/membench`, admin-only)
Mide y audita **TODO el sistema de memoria** de RedTeamAI. Dos partes:
- **`audit()`** — inventario read-only de cada capa (no muta nada): vectorial (`vmemory` recall semántico +
  KB `vector_store`), SQLite (findings/turns/summary/recon/cache/tools/patterns/vulndb/iolog), desglose
  por tenant `u{id}-`, tamaños en disco y **salud** (avisa fastembed↓hashing, KB sin construir, items
  scoped sin engagement → riesgo de fuga entre tenants).
- **`benchmark(k, use_llm)`** — experimento CONTROLADO de memoria **selectiva / olvido / fuga**, con
  información señuelo. Escenarios: recall selectivo simétrico, consulta ambigua, contaminación a escala,
  olvido (memoria negativa), olvido por similitud, **fuga indirecta** (reconstrucción de un dato borrado)
  y **aislamiento multi-tenant**. Métricas: Recall@k, Precision@k, MRR, **separación de ranking**
  (selectividad k-independiente), False Memory Rate, MLR (leakage), **FML** (fuga prohibida), Forget
  Accuracy, contaminación cross-topic, reducción de tokens, latencia.
- **3 NIVELES**: N1 retriever (qué recupera) · N2 prompt (qué se le manda al LLM) · N3 LLM (qué responde
  Ollama) → caza la fuga aunque el retriever aísle bien (ej: no reconstruir "ORION-47" desde memorias
  relacionadas tras borrar la del nombre).
- **Fidelidad + seguridad**: el retriever del bench usa el MISMO embedder de producción
  (`vector_store.embed`) y replica EXACTA la lógica de `vmemory.search` (coseno top-k + aislamiento por
  engagement), en un índice EN MEMORIA → mide la calidad real sin tocar el índice on-disk. El nivel LLM
  usa Ollama (NO Claude). API: `GET /api/membench/audit`, `POST /api/membench/run {k, use_llm}`.
- **`repair()`** (`POST /api/membench/repair`, botón «Reparar») — corrige los hallazgos de la auditoría,
  idempotente y seguro: (A) rellena el `engagement` faltante en items scoped de vmemory (findings) desde
  SQLite → cierra el hueco de aislamiento; (B) indexa el conocimiento compartido que faltaba
  (patterns/vulndb) en vmemory para que `kb_search` lo recupere. Solo escribe en `/app/memory/index`
  (volumen rw, con backup `items.jsonl.bak`); NO toca `observability/kb` (read-only y legacy: nadie lo
  consume — el KB semántico EN USO es vmemory).

## Redacción (`eval/redact.py`)
Antes de guardar/evaluar: credenciales de la RoE (valores exactos), JWT, Bearer/tokens, API keys (AWS +
genéricas), `password=`/`token=`/`secret=`, claves privadas. Preserva estructura para no romper la
evaluación (#25).

## Jerarquía de verdad (configurable, #41)
`ground_truth / evidencia objetiva > tool_result > system event > human_review > LLM judge > heurística`.
El LLM judge (Fase 4) **nunca** es verdad absoluta.

## Pipeline
`eval/pipeline.process_job(job_id)` = normaliza (`normalize.persist_job`) + detecta (`detectors.detect`)
+ persiste. Se llama:
- en `web/app.py:_on_complete` (async, por ataque — no bloquea al usuario, #27).
- en `pipeline.backfill()` (histórico) / `POST /api/quality/backfill`.
Idempotente: reemplaza obs_events y evals de capa `rule` de la traza; **respeta reviews humanas**.

## API (admin-only; gate en el middleware, prefijo `/api/quality`)
- `GET /api/quality/summary?days=N` — conteos por categoría/severidad/label/layer (todos los tenants = operador).
- `GET /api/quality/evaluations?category=&severity=&label=&trace_id=&limit=` — lista filtrable.
- `GET /api/quality/evaluation/{id}` — evaluación + **traza reconstruida** (obs_events) para drill-down.
- `POST /api/quality/backfill` — reprocesa todo (normaliza + reglas).
- `POST /api/quality/judge/run` — corre el LLM Judge (Ollama) en cascada (async). `GET .../judge/status`.
- `POST /api/quality/review` — revisión humana (machine vs human label) → **también fija ground truth**.
- `GET /api/quality/metrics?dataset=&baseline=` — P/R/F1 por grupo + micro + snapshots (+ regresión si
  se pasa `baseline`). (Fase 5)
- `POST /api/quality/groundtruth` — etiqueta manual `{trace_id, category, gt_label}`. (Fase 5)
- `POST /api/quality/groundtruth/seed` — deriva verdad de las reviews ya hechas. (Fase 5)
- `POST /api/quality/snapshot` — congela métricas como baseline de regresión. (Fase 5)
- `GET /api/quality/analytics?days=N` — latencia p50/p95/p99, tendencias, comparación tool/modelo. (Fase 6)
- `GET /api/quality/review/queue` · `GET /api/quality/review/stats` — cola priorizada + progreso. (Fase 7)
- `GET /api/quality/datasets` · `POST /api/quality/regression/run` — datasets gold + suite pass/fail. (Fase 8)
- `GET /api/quality/alerts` · `POST /api/quality/alerts/check` · `POST /api/quality/alerts/ack` — alertas. (Fase 9)
Dashboard: **`/quality`** (admin-only).

## Cómo extender
- **Nuevo detector determinístico**: agregá una función en `eval/detectors.py:detect()` que devuelva
  dicts vía `_mk(...)`. Se persiste solo.
- **Nuevo event_type**: mapealo en `eval/normalize.py:_event_type()`.
- **Nueva dimensión del LLM judge**: agregala a `DIMENSIONS` en `judge_prompts.py` (subí `PROMPT_VERSION`).
- **Nueva regla de alerta**: agregá un `fire(...)` en `eval/alerts.py:evaluate()` + su umbral en config.

## Config
- `config.json → evaluation`: LLM Judge (modelo, timeout, cascada, umbrales de detectores loop/tool_error).
- `config.json → alerts`: reglas de alerta (problem_rate/tool_error/judge_failure/latencia), z-score de
  anomalía e historia mínima. Bajá los umbrales para más sensibilidad.

## Multi-tenancy / seguridad
`obs_events`/`evaluations` llevan `tenant`. Endpoints de cliente aíslan por tenant; el Quality Center es
**vista de operador (admin)** → ve todos los tenants (observabilidad de la plataforma), y está gateado a
admin. Contenido redactado. No se guardan secretos.

## Escala
SQLite con índices aguanta millones de filas en 1 nodo. Para multi-nodo/100M+ eventos: **migrar a
PostgreSQL** (la capa de acceso usa solo SQL estándar + params → migración acotada). Documentado, no hecho.
