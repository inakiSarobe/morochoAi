# Datos y recursos (cobertura 100%)

> Los archivos del proyecto que **no son código** (datos, índices generados, binarios, diccionarios y config de build). No se analizan "línea por línea" porque son datos o se generan solos, pero acá está qué es cada uno y por qué existe — para que la cobertura del proyecto sea completa.

## Para entender rápido (nivel jr)

Además del código, el proyecto tiene archivos que **guardan cosas** o que **el sistema usa como insumo**: la base de datos donde queda todo lo aprendido, los registros (logs) de cada ataque, un índice para la búsqueda "por significado", listas de palabras para probar rutas/parámetros, y un par de archivos de configuración de instalación. No hay que "leerlos" como código: son la memoria y los materiales del sistema.

## Mapa de datos y recursos

```
                 ┌───────────────────────────┐
                 │    Pentester / Operador    │
                 └──────────────┬─────────────┘
                                │ aporta
                                ▼
                 ┌───────────────────────────┐
                 │  Insumos                   │
                 │  wordlists/*.txt           │
                 │  data/roe/*.json  (RoE)    │
                 └──────────────┬─────────────┘
                                │ usa / carga
                                ▼
                 ┌───────────────────────────┐
                 │  SISTEMA EN EJECUCIÓN      │
                 │  web/app.py · mcp · bridge │
                 │  memory · agent_router ·   │
                 │  claude_cmd                │
                 └──────────────┬─────────────┘
                                │ escribe / genera  (NO editar a mano)
        ┌──────────┬───────────┼───────────┬──────────────┐
        ▼          ▼           ▼           ▼              ▼
  ┌──────────┐┌──────────┐┌──────────┐┌───────────┐┌──────────────┐
  │ SQLite   ││ logs/    ││ memory/  ││ knowledge/││ data/        │
  │ redteam  ││ jobs/    ││ index/   ││ agent_    ││ workspaces/  │
  │ ai.db    ││ *.jsonl  ││ items +  ││ index     ││ <eng>/       │
  │ (memoria)││ (eventos)││ vectors  ││ .json     ││ roe/settings │
  └──────────┘└──────────┘└──────────┘└───────────┘└──────────────┘

  Config de build (aparte):   requirements.txt (deps)  ·  .dockerignore (excluir del build)
```

## Para entender técnico (nivel sr) — archivo por archivo

### Generados (estado del sistema; se recrean solos)
| Archivo / carpeta | Qué es | Quién lo escribe | Formato |
|---|---|---|---|
| `data/redteamai.db` | Base **SQLite** con toda la memoria transaccional (findings, turns, summary, patterns, recon, cache, jobs). | `memory/store.py` | Binario SQLite |
| `logs/jobs/<job_id>.jsonl` | Un evento JSON por línea de cada ataque; permite el **backfill** al reconectar la consola. | `bridge/bridgepass.py::_emit` | JSONL |
| `memory/index/items.jsonl` + `vectors.npy` | **Índice vectorial** (metadatos + embeddings numpy) para el recall semántico. | `memory/vector_store.py` (fastembed/all-MiniLM) | JSONL + binario numpy |
| `knowledge/agent_index.json` | Índice del **RAG de agentes** (keywords/señales por agente) para elegir subagentes. | `orchestrator/agent_router.py::build_index` | JSON |
| `data/workspaces/<eng>/…` | Workspace por engagement escrito **en cada turno**: `roe.json`, `settings.json` (hook), `mcp_config.json`. | `web/claude_cmd.py::_write_job_files` | JSON |

> Estos NO se editan a mano: si los borrás, el sistema los regenera (perdés el historial guardado en la DB, ojo).

### Insumos (entrada que vos aportás)
| Archivo | Qué es | Uso |
|---|---|---|
| `wordlists/params.txt`, `api-endpoints.txt`, `common.txt`, `raft-medium-dirs.txt` | **Diccionarios** de fuzzing/recon (parámetros, endpoints, directorios). | Los usan las herramientas durante el ataque (ffuf/curl/etc.). Son datos, no código. |
| `data/roe/*.json` | Reglas de Compromiso **guardadas** (ej: `acme-demo.json`). | Las carga/edita la UI; su estructura está en `roe/model.py`. |

### Config de build
| Archivo | Qué es |
|---|---|
| `requirements.txt` | Dependencias Python del proyecto (lo instala el `docker/Dockerfile`). |
| `.dockerignore` | Qué archivos/carpetas se excluyen al construir la imagen (build más chico y limpio). |

## Riesgos y puntos de atención
- ⚠️ `data/redteamai.db` es el **único lugar** con la memoria persistente: hacé backup antes de borrarlo o migrar.
- ⚠️ `logs/jobs/*.jsonl` pueden crecer con el tiempo (un archivo por ataque); conviene una rotación/limpieza periódica.
- ⚠️ `memory/index/vectors.npy` está atado al modelo de embeddings; si cambiás el modelo, hay que **reindexar** para que las dimensiones coincidan.
- ⚠️ Las `wordlists` grandes pueden hacer scans largos; respetá los límites de estabilidad de las RoE.

## Glosario
- **JSONL:** un archivo de texto con un objeto JSON por línea; fácil de ir agregando y releer.
- **embedding / vector:** una representación numérica de un texto que permite buscar "por significado".
- **wordlist:** una lista de palabras/rutas que se prueban una por una durante recon/fuzzing.
- **SQLite:** una base de datos que es un solo archivo, sin servidor.
