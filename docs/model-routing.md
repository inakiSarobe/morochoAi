# Ruteo de modelos (plata donde cuenta)

> Todo el ruteo es **dentro de Claude 5**: Opus 5 (`claude_model_heavy`) para el razonamiento duro, Sonnet 5 (`claude_model`) como default del turno y para las clases estándar, y Haiku 5 (`claude_model_cheap`) para recon/lectura/fingerprint. Elegir tier es por **costo/capacidad**, nunca para evadir el clasificador. Los IDs están en `config.json → engine`.

> No todo requiere el modelo más caro. RedTeamAI usa un modelo potente (Opus) sólo para el razonamiento duro, modelos baratos para el trabajo mecánico, y la IA local (gratis) para tareas cerradas. Así el costo por ataque baja sin perder capacidad donde importa.

## Para entender rápido (nivel jr)

Es como un taller con tres tipos de trabajador:
- **El experto caro** (Opus): sólo lo llamás para lo difícil (encadenar bugs, lógica de negocio, decidir el ataque).
- **El obrero barato** (Haiku/Sonnet): hace lo repetitivo (reconocer, leer, fingerprint, clases estándar).
- **El pasante gratis** (Ollama local): tareas simples y cerradas (resumir, clasificar, leer un archivo grande).

Cada tarea va al más barato que la pueda hacer bien.

## Los niveles

```
                    ┌───────────────────────────┐
                    │   Turno / subtarea         │
                    └─────────────┬─────────────┘
                                  │ ¿qué tipo de trabajo?
      ┌───────────────┬──────────┴──────────┬────────────────────┐
      ▼               ▼                     ▼                    ▼
 razonamiento    recon / lectura /     clases estándar      tarea cerrada
 duro            fingerprint           (sqli/idor/ssrf/xss)  (resumir/clasificar/leer)
 (chain-builder, (recon-agent,          │                    │
 businesslogic,  js-analyzer,           │                    │
 correlation)    secrets, param-miner)  │                    │
      │               │                 │                    │
      ▼               ▼                 ▼                    ▼
 ┌──────────┐   ┌──────────┐      ┌──────────┐      ┌────────────────────┐
 │ PRINCIPAL│   │  CHEAP   │      │   MID    │      │ Ollama local (qwen) │
 │  Opus    │   │  Haiku   │      │  Sonnet  │      │ GRATIS + validador  │
 │ caro y   │   │ el más   │      │ barato-  │      └──────────┬─────────┘
 │ capaz    │   │ barato   │      │ capaz    │                 │ no valida
 └──────────┘   └──────────┘      └──────────┘                 ▼
                                                          cae a Claude

  + tope de gasto por ataque:  --max-budget-usd  (corta al llegar al límite)
```

## Para entender técnico (nivel sr)

### Ruteo por rol de subagente — `web/claude_cmd.py::_agent_model`
Cada subagente seleccionado por el RAG recibe un modelo según su **rol**, no según lo que pidió su `.md`:
- **`_CHEAP_AGENTS`** (recon, service-recon, tech-stack, attack-surface, recon-ranker, param-miner, secrets, js-analyzer, source-audit) → **Haiku**. Puro descubrimiento/lectura: no necesita razonar ataques.
- **`_REASON_AGENTS`** (chain-builder, lateral-thinking, businesslogic, skeptic, correlation, cspt) → **el modelo principal** (Opus). Acá es donde el poder rinde: encadenar bugs, lógica de negocio, correlación.
- **Resto** (clases estándar sqli/idor/ssrf/xss/…) → **Sonnet** (MID, barato-capaz). Con override: si el `.md` pide explícitamente un modelo válido, se respeta; si menciona "haiku"/"opus" se mapea al tier correspondiente.

El modelo ruteado se anota en el plan para que la UI lo muestre, y se inyecta en el JSON de `--agents`.

### El modelo principal del turno — `orchestrator/router.py::plan_turn`
Elige el modelo del turno (normal vs "heavy" de `config.json`) y los subagentes a cargar (RAG). El pentester puede forzar un modelo desde la UI (`model_override`); si no, decide el router.

### La IA local como primer recurso gratis — `orchestrator/ollama_client.py`
Filosofía explícita: **la IA local sólo hace lo que puede al 100%** (clasificar, resumir, rutear, extraer JSON, lectura barata). Toda salida pasa por un **validador**; si no valida → `None` → el llamador **cae a Claude**. La IA local **nunca decide ataques**. Se expone a Claude vía MCP como `local_read` / `local_summarize` (gratis, no gastan tokens de Claude).

### Válvula de gasto
`claude_cmd.build_job` agrega `--max-budget-usd` (de `config.json → limits.max_budget_usd`) como corte anti-runaway: Claude frena al llegar al tope.

## El resultado
Tres decisiones combinadas — **Opus sólo para razonar, barato para el trabajo pesado, local/gratis para lo cerrado, y un tope de presupuesto** — hacen que el costo por ataque sea controlable y predecible, que es lo que vuelve viable una plataforma de pentest continuo operada por una sola persona.
