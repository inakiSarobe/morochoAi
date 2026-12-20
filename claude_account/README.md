# Claude Code — login oficial, POR USUARIO · MULTI-CUENTA

Interfaz administrativa alrededor del **login oficial de Claude Code** (OAuth por navegador, suscripción).
**Un usuario de la plataforma puede tener VARIAS cuentas** (a1, a2, …), cada una en su propio
`CLAUDE_CONFIG_DIR` aislado. Sirven para correr **tareas distintas en paralelo** (recon en una, auditoría en
otra). Sin API key, sin `setup-token`, sin pegar tokens internos. **NO es rotación por límite de uso**: cada
cuenta corre su propia tarea; el motor por defecto usa la cuenta **★ primaria** del usuario.

## Comandos reales del CLI (verificados en 2.1.197)
- `claude auth login --claudeai` — inicia el login de **suscripción**. Imprime una URL de OAuth y **espera
  un código** ("Paste code here") → ideal para contenedor headless + navegador en la máquina del admin.
- `claude auth status --json` — `{"loggedIn":bool,"authMethod":...,"subscriptionType":...,"email":...}`.
  Es la **verificación real** (no se confía en el exit code).
- `claude auth logout` — cierra sesión.
- `CLAUDE_CONFIG_DIR=<dir>` — Claude usa ESE directorio en vez del `~/.claude` global (verificado: crea su
  propio `.claude.json`/`.credentials.json` ahí).

## Dónde vive el config dir (persistente)
Por **cuenta**: **`data/claude-accounts/u<id>/a<n>/`** (base configurable con `config.json →
engine.account_base_dir`). En `u<id>/` viven además `.rtai_primary` (id de la primaria) y `.rtai_maxid`
(high-water mark: los ids son **monótonos**, un id borrado no se reusa).
- Ruta en el contenedor: `/app/data/claude-accounts/u<id>/a<n>/`
- Ruta real en el host (volumen `rtai_data`):
  `/var/lib/docker/volumes/redteamai_rtai_data/_data/claude-accounts/u<id>/a<n>/`

La auth **sobrevive a reinicios** mientras exista el volumen. **Ya NO se depende del `~/.claude` global**
(se quitó su bind del `docker-compose.yml`).

**Migración automática:** un login del layout viejo (archivos directo en `u<id>/`) se mueve solo a
`u<id>/a1/` la primera vez que se listan las cuentas (idempotente, sin romper la sesión existente).

## Máquina de estados
```
NOT_AUTHENTICATED ──"Conectar"──▶ AUTHENTICATING ──URL capturada──▶ WAITING_FOR_BROWSER
       ▲                                                                    │  (admin pega el código)
       │                                                                    ▼
   LOGOUT ◀── AUTHENTICATED ◀──verify `auth status --json`──── (proceso completa OAuth)
                                     └── si no quedó logged in ──▶ AUTHENTICATION_FAILED
```

## Modelo multi-cuenta (`claude_account/__init__.py`)
- `config_dir_for_account(uid, aid)` → `data/claude-accounts/u{uid}/a{aid}`.
- `list_account_ids(uid)` → ids de las cuentas (migra el layout viejo si hace falta).
- `create_account(uid, label)` → crea una cuenta (dir aislado), id monótono; devuelve el `account_id`.
  **No** inicia login (eso es aparte).
- `delete_account(uid, aid)` → cierra su login (best-effort) + borra su dir; re-apunta la primaria si hacía falta.
- `primary_account_id(uid)` / `set_primary(uid, aid)` → la cuenta que usa el motor por defecto.
- `for_account(uid, aid)` → instancia `ClaudeCodeAccount(uid, aid)` estable (registro en memoria).
- `for_user(uid)` → back-compat: la cuenta **primaria** del usuario.
- `ClaudeCodeAccount(user_id, account_id=None, config_dir=None)`:
  1. `login_start(email?, label?)` — `pty.fork()` + `claude auth login --claudeai` con el `CLAUDE_CONFIG_DIR`
     del usuario. Lee la salida hasta capturar la URL (regex) → `WAITING_FOR_BROWSER`. Proceso VIVO esperando.
  2. `login_code(code)` — escribe el código al PTY, espera el intercambio OAuth y **verifica con
     `auth status --json`**. Solo si `loggedIn` → `AUTHENTICATED` (+ escribe marcador `.rtai_connected`).
  3. `login_cancel()` — mata el proceso (no queda abandonado).
  4. `logout()` — `claude auth logout` + borra el marcador.
  5. `status()` — estado real; sincroniza el marcador; devuelve también `user_id`, `label`, `config_dir`.
  6. `get_label()/set_label()` — etiqueta libre por usuario (archivo `.rtai_label`).

## Integración con el motor
`web/claude_cmd.py:build_job()` agrega `env.update(engine_env_overrides_for_engagement(eng))`. El engagement
interno empieza con `u<id>-`, así que el motor corre `claude -p` con el `CLAUDE_CONFIG_DIR` **de ese usuario**.
Como ya no hay `~/.claude` global, **SIEMPRE** se fija ese dir: si el usuario todavía no se logueó, ese dir
está sin auth y `claude -p` falla con "no autenticado" hasta que el admin conecte la cuenta desde `/admin`.

## Uso real de Claude (`/usage`) — `usage()`
Claude **no** expone el uso por CLI/JSON (`claude auth status --json` no lo trae; no hay `claude usage`
headless). El único origen es el panel **`/usage` de la TUI interactiva**. `usage()` lo lee así:
1. Siembra en el `.claude.json` los flags que saltean el onboarding (`hasCompletedOnboarding`, `theme`,
   trust del proyecto) — merge idempotente, **no** toca `oauthAccount`/credenciales.
2. Abre la TUI bajo **PTY** con winsize fijo (dir del usuario), confirma el trust dialog si aparece, espera
   a que el prompt esté listo (**tolerante a la UI de cada versión del CLI**: `for shortcuts` / `auto mode` /
   `shift+tab` / `❯` — el pie cambió en 2.1.258 y por eso se dejó de depender solo de `for shortcuts`),
   manda `/usage`, captura el panel ~6s y lo mata.
3. Parsea **sesión (ventana 5h)** y **semana**, cada una con `pct` + `resets` (hora de reset).
   `/usage` **no consume tokens del modelo** (solo consulta límites del servidor; el panel reporta $0.0000).

Cacheado: `USAGE_TTL` (300s) en memoria **y** en disco (`.rtai_usage.json` en el dir del usuario) → el TTL
sobrevive reinicios del contenedor. Si el scrape falla pero hay un último-bueno, se devuelve `stale:true`.
Un solo scrape a la vez por cuenta (lock no bloqueante). Devuelve `{ok, authenticated, label, email,
session:{pct,resets}, week:{pct,resets}, ts, stale, cached}`. Ventanas: **no** hay "% diario" calendario —
Claude da "sesión 5h" y "semana"; se muestran tal cual con su hora de reset.

## API (admin-only, por cuenta)
Gestión de cuentas: `GET /api/admin/claude/accounts?user_id=` (lista con estado rápido) ·
`POST /api/admin/claude/accounts` (`{user_id,label}` → crea) ·
`POST /api/admin/claude/accounts/delete` (`{user_id,account_id}`) ·
`POST /api/admin/claude/accounts/primary` (`{user_id,account_id}`).
Login/estado (todas aceptan `account_id`; si se omite → **primaria**):
`GET /api/admin/claude/status?user_id=&account_id=` · `POST …/login/start` (`{user_id,account_id,email?,label?}`) ·
`POST …/login/code` (`{user_id,account_id,code}`) · `POST …/login/cancel` (`{user_id,account_id}`) ·
`POST …/logout` (`{user_id,account_id}`) · `GET …/usage?user_id=&account_id=&refresh=0|1` (uso real).
`_claude_acc(uid, aid)` valida el usuario contra `auth_store` y que la cuenta exista. UI: secciones
**"Claude Code · por usuario"** (lista de cuentas + agregar/gestionar/eliminar/primaria + login) y
**"Uso de cuentas · Claude"** (tabla Usuario/Cuenta/Sesión/Semana) en `/admin`.

## Seguridad
- **Nunca** se devuelven ni loguean tokens/credenciales. La API expone solo estado + email/plan/org de la
  propia cuenta (no son secretos) + la URL de login **temporal** (no se persiste en DB).
- Aislamiento estricto: cada usuario, su `config_dir`. El `user_id` de los endpoints admin lo valida el
  server contra `auth_store.get_user`.
- Audit (reusa `pool_store.audit`, sin secretos, con `user_id`): `CLAUDE_LOGIN_STARTED`,
  `CLAUDE_LOGIN_URL_CREATED`, `CLAUDE_LOGIN_COMPLETED`, `CLAUDE_LOGIN_FAILED`, `CLAUDE_LOGIN_CANCELLED`,
  `CLAUDE_LOGOUT`, `CLAUDE_AUTH_STATUS_CHECKED`.
- El `.credentials.json` queda dentro del `CLAUDE_CONFIG_DIR`; el código nunca lo lee/expone.

## Tests
`python -m claude_account.tests` (36 checks: env del config_dir, estado inicial, seguridad sin-tokens,
etiqueta persistente, regex de URL, `engine_env_overrides_for_engagement` fijando la **primaria** del
dueño del engagement, aislamiento entre usuarios, persistencia tras "reinicio", integración real
`login_start` capturando una URL del CLI, y **multi-cuenta**: crear/listar/primaria/borrar, ids monótonos,
y migración del layout viejo a `a1`). Verificado además in-process con TestClient: la migración del login
real **no rompe** la autenticación existente.
