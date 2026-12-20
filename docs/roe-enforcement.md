# Enforcement de las RoE (defensa en profundidad)

> Las **Reglas de Compromiso** (Rules of Engagement) definen a quién se puede atacar y cómo. La clave de diseño: **no se confía en que Claude "se porte bien"** — las reglas se hacen cumplir mecánicamente, en varias capas, y ante la duda se DENIEGA.

## Para entender rápido (nivel jr)

Imaginá tres cercos alrededor del hacker:

1. **El instructivo**: a Claude se le dice, en su prompt, cuáles son las reglas. (Útil, pero un instructivo se puede ignorar.)
2. **El guardia en la puerta**: cada vez que Claude quiere correr un comando que toca la red (curl, nuclei, abrir una URL…), un guardia lo intercepta, mira el objetivo y la acción, y **lo bloquea si viola las reglas**. Este guardia no se puede saltear.
3. **El autochequeo**: Claude tiene un botón para preguntar "¿esto está permitido?" antes de actuar.

Si el objetivo no está claramente dentro de lo permitido → **no se hace**.

## Las capas

```
  Capa 1 · ADVISORY (orienta, no garantiza)
     system prompt (render_roe_block · roe/prompt.py)  ──informa──► Claude
  Capa 3 · AUTOCHEQUEO (opcional, antes de actuar)
     Claude ──puede consultar──► MCP roe_status / roe_check

  ──────────────  Capa 2 · CONTROL REAL (no se puede saltear)  ──────────────

              ┌──────────────────────────┐
              │  Claude quiere actuar     │
              └────────────┬─────────────┘
                           ▼
                 ¿Qué tipo de acción?
              ┌────────────┴───────────────────────────┐
     Read/Write/Grep/Glob/Edit                Bash / WebFetch / WebSearch
     (no tocan la red)                                  │
              │                                         ▼
              ▼                        ┌────────────────────────────────────┐
          ✅ permitir                  │  HOOK PreToolUse (roe_guard_hook.py)│
                                       │  MECÁNICO — corre en TODOS los modos│
                                       └───────────────┬────────────────────┘
                             ┌─────────────────────────┴───────────────┐
                             ▼                                          ▼
                 guard.check_action                         extraer objetivos (URL/host/IP)
                 (categorías prohibidas + estabilidad)      guard.check_target (scopeguard)
                             │                                          │
              ┌──────────────┴─────┐                    ┌──────────────┴──────────────┐
           viola │             ok  │                    │ fuera de scope        en scope│
              ▼                    ▼                    ▼                              ▼
   ┌────────────────────┐   ✅ exit 0 · ejecuta   ┌────────────────────┐        ✅ exit 0 · ejecuta
   │ ❌ exit 2 + motivo  │                         │ ❌ exit 2 + motivo  │
   │ Claude lo ve y NO  │                         │ Claude lo ve y NO  │
   │ ejecuta            │                         │ ejecuta            │
   └────────────────────┘                         └────────────────────┘
```

## Para entender técnico (nivel sr)

### Capa 1 — Advisory (system prompt)
`roe/prompt.py::render_roe_block` inserta las reglas en el `--append-system-prompt`. Orienta a Claude, pero **no es una garantía**: un prompt es persuasión, no un control.

### Capa 2 — Hook `PreToolUse` (control real) — `hooks/roe_guard_hook.py`
Registrado en el `settings.json` del workspace (lo escribe `claude_cmd._write_job_files`) con matcher `Bash|WebFetch|WebSearch`. Claude Code lo invoca **antes** de cada una de esas tools, pasándole `{tool_name, tool_input}` por stdin. El hook:

1. Extrae el comando/URL y la RoE activa desde `$RTAI_ROE_FILE`.
2. **`guard.check_action`** — aplica aunque no haya objetivo claro: firmas de categorías prohibidas + estabilidad (métodos que mutan estado si `no_prod_writes`, flags de concurrencia/rate sobre los topes).
3. **`guard.check_target`** — extrae hosts con tres regex (`URL_RE`, `HOSTFLAG_RE` sobre `-u/--url/--target/--host`, `BAREHOST_RE`), descarta infra/paquetes (`github.com`, `pypi.org`, `localhost`, …) y falsos positivos con pinta de archivo, y valida cada host contra el scope.
4. **Decisión**: si algo viola → `exit 2` + motivo por stderr (Claude lo lee y **no ejecuta**). Si OK → `exit 0`.

Detalles finos que importan:
- **Corre en TODOS los modos**, por eso el sistema usa `--allowedTools` (tools pre-aprobadas) y **no** `bypassPermissions`/`--dangerously-skip-permissions` (ambos bloqueados al correr como root en el contenedor).
- **Fail-open acotado**: sólo no bloquea si no hay payload válido que evaluar; ante un objetivo reconocible fuera de scope, **deniega**.
- Se evitan flags ambiguas (`-t` = templates en nuclei / threads en ffuf; `-h` = help) para no confundir "objetivo" con "opción".

### Capa 3 — Autochequeo (MCP) — `mcp/pentest_server.py`
`roe_status` devuelve las reglas vigentes; `roe_check(target, command, method)` responde si una acción estaría permitida **antes** de intentarla. Le permite a Claude planificar sin chocar contra el hook.

### El motor de decisión — `roe/guard.py` + `scopeguard/matcher.py`
- `guard.check(roe, …)` = `check_target` (scope primero) y luego `check_action` (categorías + estabilidad), devolviendo un `Decision{allow, reason, category}`.
- `scopeguard/matcher.py` es **lógica pura** (sin dependencias del backend, testeable sin DB): `normalize_host` (saca esquema/puerto/path), y `match_scope` soporta `domain` (+ subdominios), wildcard `*.x` (sin apex), `ip`, `cidr` (con `ipaddress`) y `url`. **Ante la duda, no autoriza.**

### El modelo de reglas — `roe/model.py`
`RoE` agrupa: `scope_in` (dominios/IP/CIDR/API autorizados), `scope_out` (exclusiones), `credentials` (enmascaradas al frontend con `public_dict`), `forbidden` (ids de categorías del catálogo `rules/roe_categories.json`), `stability` (`max_rps`, `max_concurrency`, `no_stress`, `no_prod_writes`, `quiet_hours`) y `audit_recs` (pistas dirigidas del pentester). `is_valid()` exige al menos un scope autorizado — sin eso, `/api/attack` corta con `400`.

## Por qué así
Un sistema que le da herramientas de ataque a un LLM **no puede** depender de la buena voluntad del modelo. El control efectivo es el hook mecánico (capa 2); las otras capas reducen fricción y errores, pero la seguridad la sostiene el cerco que no se puede saltear.
