# Memoria y contexto (cómo Claude "recuerda" sin ser stateful)

> Claude es **stateless**: no arrastra conversación entre turnos. Toda la memoria vive en el servidor y se re-inyecta, comprimida, en cada turno. Esto es lo que hace que los ataques sucesivos sean más baratos y más inteligentes.

## Para entender rápido (nivel jr)

Claude arranca cada turno **sin recordar nada**. Para que no empiece de cero, el sistema guarda todo en una libreta (una base de datos) y, antes de cada turno, le pasa un **resumen corto** de lo importante: qué se descubrió del objetivo, qué encontró antes, qué herramientas ya se fabricaron. Así no re-descubre lo mismo (y no gasta plata de más).

## De dónde sale la memoria

```
  ┌─────────────────────────────┐        ┌───────────────────────────┐
  │  SQLite · memory/store.py   │        │  vector memory            │
  │  ├─ findings (hallazgos)    │        │  vmemory + vector_store   │
  │  ├─ turns (user/asst/digest)│        │  (embeddings)             │
  │  ├─ recon (mapa objetivo)   │◄──────►│  recall semántico         │
  │  ├─ cache (scans)           │        └────────────┬──────────────┘
  │  ├─ jobs (sesión+métricas)  │                     │
  │  ├─ patterns · tools/arsenal│                     │
  └──────────────┬──────────────┘                     │
                 │  lee                                │ lee
                 ▼                                     ▼
        ┌──────────────────────────────────────────────────┐
        │  context_builder.build_context()                 │
        │  = recon + digests + últimos turnos +            │
        │    recall de findings + arsenal                  │
        └────────────────────────┬─────────────────────────┘
                                 │ inyecta CONTEXTO COMPACTO en el user prompt
                                 ▼
                          ┌──────────────┐
                          │  claude -p   │
                          └──────┬───────┘
     escribe mientras trabaja:   │
       record_finding ─► findings │   kb_note ─► recon
       cache_put ─► cache         │   forge_save ─► tools
                                 │
       al terminar el turno ─► digest (UNA vez, con Ollama) ─► turns
```

## Para entender técnico (nivel sr)

### Almacén transaccional — `memory/store.py` (SQLite, stdlib)
Tablas y su rol:

| Tabla | Para qué |
|---|---|
| `findings` | Hallazgos con `reproduce` + `fix` + evidencia + severidad. |
| `turns` | Conversación: filas `user` / `assistant` / `digest`. |
| `summary` | Resumen rodante por engagement. |
| `recon` | **Mapa del objetivo** (endpoint/auth/tech/surface/…), upsert por `(engagement,kind,key)`. Se reutiliza entre ataques. |
| `cache` | Resultados de scans caros (nuclei/httpx/…) con TTL, para no re-ejecutar. |
| `jobs` | Un registro por turno: prompt, estado y **métricas** (costo/tokens/tools). Migración suave de columnas. |
| `patterns` | Patrones reutilizables por clase de vuln. |
| `tools` | Registro del arsenal (forge): nombre, lang, descripción, usos. |

### Memoria vectorial — `memory/vmemory.py` + `memory/vector_store.py`
Índice semántico (embeddings) sobre findings/recon/patterns. Permite `recall`/`kb_search`: encontrar conocimiento previo **aunque esté redactado distinto** ("¿qué sé del flujo de pago?"). Es opcional (best-effort): si no está disponible, el sistema sigue con keyword/SQL.

### El armador de contexto — `orchestrator/context_builder.py`
`build_context(engagement, message)` produce el bloque compacto que va en el user prompt, en este orden:
1. **Mapa del objetivo** (`build_recon_map`) — recon acumulado, agrupado por tipo (auth/tech/endpoint/surface/…). *Esto es lo que evita re-reconocer.*
2. **Digests de turnos previos** — cada turno resumido **una sola vez**.
3. **Últimos intercambios** (4 turnos) — continuidad inmediata.
4. **Recall semántico** de findings parecidos al mensaje actual.
5. **Herramientas ya fabricadas** — para reutilizar en vez de recrear.

### El principio del "digest una vez" (anti-degradación)
Al terminar un turno (`on_complete` en `web/app.py`), se guarda el texto de Claude como `assistant` y se genera **un digest del turno con Ollama, computado una sola vez**. Nunca se resume el resumen del resumen → el contexto no se degrada exponencialmente con la longitud de la sesión. Es una decisión explícita contra el clásico "telephone game" de los resúmenes rodantes.

### El bucle que abarata todo
Claude **escribe** a la memoria mientras trabaja, vía tools MCP: `record_finding`, `kb_note` (recon), `cache_put` (scans), `forge_save` (arsenal). En el siguiente turno, `context_builder` **lee** eso y se lo devuelve comprimido. Resultado: cada ataque a un objetivo recurrente arranca sabiendo lo de antes y gasta mucho menos.

## Por qué así
- **Stateless + memoria externa** → reproducibilidad y control (se ve y se edita qué "recuerda" el sistema).
- **Compactar antes de inyectar** → menos tokens = menos plata, sin perder lo esencial.
- **Escribir estructurado (MCP) y leer comprimido (context_builder)** → el conocimiento se acumula y se reutiliza en vez de re-descubrirse.
