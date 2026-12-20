# Worker Pool — Task Resilience + Session Handoff + Context Management

Capa provider-agnóstica para que una **tarea sobreviva al cambio de worker**. El worker (cuenta de IA)
es intercambiable; la tarea vive en la DB, no en el contexto del modelo.

```
TASK  (objetivo, fase, findings, acciones, decisiones, next_action)   ← estado persistente (DB)
  │
  ├── Context Snapshot v1, v2, … vN   (foto versionada del estado)
  │
  └── Session  (una ejecución)
          │  status: ACTIVE → HANDOFF_PENDING → HANDED_OFF
          │
          └── Worker Account A  ──HANDOFF──▶  Session' ── Worker Account B
                (credencial CIFRADA)          (mismo TASK, nuevo worker, contexto inyectado)
```

## Disparador del handoff (LÍNEA DURA)
El handoff se dispara por **RESILIENCIA**: `SESSION_FAILED`, `TIMEOUT`, `RESTART`, `MANUAL`,
`ACCOUNT_ERROR`. **NO** se dispara por “% de uso cerca del límite”. Si el motivo es límite de uso
(`USAGE_LIMIT`/`LIMIT_REACHED`/`QUOTA`/…), el controlador **REHÚSA** rotar: marca la tarea `WAITING` y la
cuenta `LIMIT_REACHED`, y **no** cambia de cuenta para seguir pasando el tope. Rotar cuentas para exceder
el límite del proveedor sería **evasión** y no está implementado (ver el final).

## Componentes (`pool/`)
- `config.py` — configuración CENTRALIZADA (bloque `pool` de `config.json`): thresholds, concurrencia,
  retry, tope de handoffs, motivos permitidos.
- `crypto.py` — **secret management**: credenciales cifradas con Fernet. Clave desde `RTAI_SECRET_KEY`
  (env) o keyfile `data/.pool_key` (0600). Nunca en claro, nunca a la API, nunca a logs.
- `store.py` — persistencia (misma `redteamai.db`, `journal_mode=DELETE`). Tablas + CRUD + auditoría +
  dashboard. Vista pública de cuentas SIN `credential_ref` (expone `has_credential`).
- `usage.py` — abstracción de uso. **Sin fuente real → `UNKNOWN`** (no se inventan porcentajes).
- `selector.py` — **AccountSelector**: elige la mejor cuenta DISPONIBLE del usuario. Determinístico,
  multi-tenant estricto, concurrencia (reservas), anti-loop.
- `adapter.py` — **ProviderAdapter** (interfaz), `FakeAdapter` (tests) y helpers seguros para aplicar
  cuentas Claude Code al entorno del proceso (`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`,
  `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_PROFILE`). No se escriben ni intercambian archivos de credenciales.
- `service.py` — orquestación: Task State, `snapshot_task`, `start_task`, y el **Handoff Controller**
  (idempotente, retry, anti-loop, `WAITING`, transaccional) con la refusal encodeada.
- `tests.py` — `python -m pool.tests` (45 checks: selección, filtros, thresholds, sesión, snapshot,
  handoff, idempotencia, falla, sin-cuenta, aislamiento, concurrencia, crypto).

## Modelo de datos
| tabla | qué |
|---|---|
| `worker_accounts` | cuentas/workers por usuario. `credential_ref` **cifrado**. estados, prioridad, concurrencia, uso (UNKNOWN por defecto). |
| `pool_sessions` | ejecución ligada a `task_id` + `account_id`. `status`, `context_version`, `reserved_until`. |
| `context_snapshots` | foto versionada del task state. `UNIQUE(task_id, version)`. |
| `handoffs` | transición. `UNIQUE(source_session_id)` → **idempotencia**. `accounts_used` → anti-loop. |
| `pool_audit` | eventos (ACCOUNT_ADDED, SESSION_CREATED, HANDOFF_STARTED/COMPLETED/FAILED/REFUSED, …). Sin secretos. |

## Seguridad
- **Multi-tenancy**: el selector SOLO ve cuentas del `user_id`; jamás las de otro usuario. Reforzado en
  queries + validación de pertenencia en update/delete.
- **Autorización**: `/api/admin/*` y `/admin` gateados a admin en el **middleware** (backend), no solo en
  el frontend. `/api/me/accounts/status` resuelve el usuario de la **sesión server-side**, nunca del
  cliente.
- **Credenciales**: cifradas (Fernet). La API nunca devuelve `credential_ref`; nunca se loguean.

## Configuración
- `config.json → pool`: `enabled`, `require_account_for_attack`, thresholds,
  `max_concurrent_sessions_per_account`, `handoff_retry_limit`, `max_handoffs_per_task`,
  `allowed_handoff_reasons`, etc.
- **Env**: `RTAI_SECRET_KEY` (Fernet key). Si no está, se genera `data/.pool_key` (volumen `rtai_data`).

## API
`GET /api/admin/pool/dashboard` · `GET/POST /api/admin/accounts` · `GET/PATCH/DELETE /api/admin/accounts/{id}`
· `GET /api/admin/accounts/{id}/stats` · `GET /api/admin/accounts/{id}/sessions`
· `GET /api/admin/accounts/{id}/handoffs` · `GET /api/admin/sessions` · `GET /api/admin/handoffs`
· `GET /api/me/accounts/status` · `GET /api/tasks/{engagement}/state`
· `GET /api/tasks/{engagement}/sessions`.
Panel: **`/admin`** (sección “Cuentas de IA · Worker Pool”).

## Integración con el motor de ataques
`POST /api/attack` ahora reserva una cuenta con `pool_service.start_task()` antes de lanzar `claude -p`.
Si no hay cuenta disponible y `require_account_for_attack=true`, la tarea queda en `WAITING` y el proceso
no se inicia. Si hay cuenta, el backend descifra la credencial solo en memoria y aplica el provider al
`env` del subprocess con `pool_service.apply_session_env()`. El `job` lleva `RTAI_POOL_SESSION_ID` y, al
terminar, el callback marca la sesión `COMPLETED`, `CANCELLED` o dispara `handoff(..., SESSION_FAILED)`.

## Flujo de handoff (resiliencia)
```
Detectar falla/timeout  →  marcar HANDOFF_PENDING  →  snapshot(vN)  →  seleccionar cuenta (excluye usadas)
   →  crear sesión destino + inyectar contexto (retry)  →  reencolar `claude -p` con la cuenta destino
   →  éxito: source=HANDED_OFF, handoff=COMPLETED
   →  sin cuenta: WAITING (nada se pierde)   →  falla adapter: source recuperable, handoff=FAILED
```

## Portar a otro proveedor
Implementá `pool/adapter.py:ProviderAdapter` (`start_session`, `health`) para tu proveedor y registralo
con `adapter.set_default(...)`. El resto del núcleo no cambia.

## Providers Claude Code soportados
- `anthropic_api_key` / `claude_code_api_key`: guarda una API key y la inyecta como `ANTHROPIC_API_KEY`.
- `anthropic_auth_token`: guarda un bearer token de gateway y lo inyecta como `ANTHROPIC_AUTH_TOKEN`.
- `claude_code_oauth_token`: guarda un token de CI y lo inyecta como `CLAUDE_CODE_OAUTH_TOKEN`.
- `anthropic_profile`: usa la credencial o `account_identifier` como `ANTHROPIC_PROFILE` para perfiles ya
  presentes en la máquina.
- `generic`: compatibilidad; si tiene credencial simple, se trata como API key.

---

## Lo que NO se implementa (y por qué)
Del pedido original, estos puntos **no** se implementan porque constituyen **evasión de los límites del
proveedor** (y el propio pedido decía “no implementes mecanismos para evadir controles/límites del
proveedor”):

1. **Rotación automática de cuentas al llegar a un `usage % / handoff_threshold` para continuar la MISMA
   tarea más allá del límite.** El mecanismo de handoff existe, pero **solo** para falla/timeout/reinicio;
   por motivo de límite de uso **rehúsa** (→ `WAITING`). Rotar para pasar el tope es la evasión y no está.
2. **`usage_percentage / usage_limit / usage_reset_at` reales de una suscripción de Claude Code.** No hay
   API del proveedor que los exponga → se representan como **`UNKNOWN`** (no se inventan). La abstracción
   `usage.py` queda lista por si un proveedor SÍ expone uso real (p. ej. una API de facturación por tokens).
3. **Swapping de `~/.claude/.credentials.json` entre cuentas** para seguir corriendo tras un rate-limit.
   No implementado. La integración Claude Code usa variables de entorno soportadas por el CLI y deja los
   archivos de login existentes intactos.

Todo lo demás del pedido (pool, selector, usage-monitor como abstracción, session manager, task state,
snapshots, handoff controller, retry, idempotencia, anti-loop, multi-tenancy, autorización, audit,
dashboard admin, estadísticas, migración de tablas, tests, docs, credenciales cifradas) **sí** está.
