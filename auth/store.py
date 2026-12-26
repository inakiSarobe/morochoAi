"""store.py — Persistencia en la MISMA redteamai.db (fuente única).

Instalación de UN solo usuario y SIN login: el dueño es siempre el uid 1 (`ensure_owner()` lo crea si
falta). Tablas: users, user_prompts, user_settings, engagements, api_keys (las API keys son la única
credencial que queda: autentican a /api/v1 para CI/CD).
TODO parametrizado (nada de string-building en SQL). FKs ON.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "data" / "redteamai.db"      # MISMA DB que usa el resto del sistema (fuente única)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  user          TEXT NOT NULL,
  correo        TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  numero        TEXT,
  is_admin      INTEGER NOT NULL DEFAULT 0,
  is_active     INTEGER NOT NULL DEFAULT 1,
  created_at    TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at    TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS user_prompts (
  user_id        INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  prompt_general TEXT NOT NULL DEFAULT '',
  updated_at     TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS user_settings (
  user_id       INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  settings_json TEXT NOT NULL DEFAULT '{}',
  updated_at    TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS engagements (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(user_id, name)
);
CREATE INDEX IF NOT EXISTS ix_eng_user ON engagements(user_id);
CREATE TABLE IF NOT EXISTS api_keys (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name       TEXT NOT NULL DEFAULT '',
  prefix     TEXT NOT NULL,
  key_hash   TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_used  REAL,
  revoked    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_apikeys_prefix ON api_keys(prefix);
CREATE INDEX IF NOT EXISTS ix_apikeys_user ON api_keys(user_id);
"""

_INITED = False


def _conn() -> sqlite3.Connection:
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA busy_timeout=30000")
        c.execute("PRAGMA journal_mode=DELETE")   # confiable en volúmenes Docker (NO WAL)
        c.execute("PRAGMA synchronous=FULL")
        c.execute("PRAGMA foreign_keys=ON")       # que las FK se hagan cumplir
    except Exception:
        pass
    return c


def init(force: bool = False) -> None:
    global _INITED
    if _INITED and not force:
        return
    with _conn() as c:
        c.executescript(SCHEMA)
        # migración suave: agrega is_admin a DBs creadas antes de esta columna
        cols = {r["name"] for r in c.execute("PRAGMA table_info(users)").fetchall()}
        if "is_admin" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")
    _INITED = True


def _row(r: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(r) if r is not None else None


# ---------------- usuarios ----------------
_PUBLIC_COLS = "id, user, correo, numero, is_admin, is_active, created_at, updated_at"  # SIN hash


OWNER_ID = 1                       # el único usuario de la instalación
_OWNER_NAME = "operador"
_OWNER_MAIL = "operador@localhost"
_NO_LOGIN = "!sin-login"            # no es un hash válido: nadie puede "entrar" con contraseña


def ensure_owner() -> dict[str, Any]:
    """Garantiza que exista el dueño (uid 1, admin, activo) y devuelve sus datos públicos. Idempotente.
    Sin login: no hay contraseña; el middleware le asigna este usuario a todo request local."""
    init()
    with _conn() as c:
        c.execute("INSERT OR IGNORE INTO users(id, user, correo, password_hash, is_admin, is_active)"
                  " VALUES(?,?,?,?,1,1)", (OWNER_ID, _OWNER_NAME, _OWNER_MAIL, _NO_LOGIN))
        if not c.execute("SELECT 1 FROM users WHERE id=?", (OWNER_ID,)).fetchone():
            # el correo por defecto ya lo usa otra fila (DB vieja): uno único para no chocar el UNIQUE
            c.execute("INSERT INTO users(id, user, correo, password_hash, is_admin, is_active)"
                      " VALUES(?,?,?,?,1,1)",
                      (OWNER_ID, _OWNER_NAME, f"operador-{secrets.token_hex(4)}@localhost", _NO_LOGIN))
        c.execute("UPDATE users SET is_admin=1, is_active=1, updated_at=datetime('now')"
                  " WHERE id=? AND (is_admin=0 OR is_active=0)", (OWNER_ID,))
        c.execute("INSERT OR IGNORE INTO user_prompts(user_id) VALUES(?)", (OWNER_ID,))
        c.execute("INSERT OR IGNORE INTO user_settings(user_id) VALUES(?)", (OWNER_ID,))
    return get_user(OWNER_ID)  # type: ignore[return-value]


def get_user(uid: int) -> dict[str, Any] | None:
    """Datos PÚBLICOS del usuario (sin hash). Para la API/sesión."""
    init()
    with _conn() as c:
        return _row(c.execute(f"SELECT {_PUBLIC_COLS} FROM users WHERE id=?", (int(uid),)).fetchone())


def list_users() -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        return [dict(r) for r in c.execute(
            f"SELECT {_PUBLIC_COLS} FROM users ORDER BY id").fetchall()]


def update_profile(uid: int, user: str | None = None, numero: str | None = None) -> None:
    """Actualiza SOLO campos de perfil no-sensibles (nunca correo/hash por acá)."""
    init()
    fields, args = [], []
    if user is not None:
        fields.append("user=?"); args.append(user)
    if numero is not None:
        fields.append("numero=?"); args.append(numero)
    if not fields:
        return
    args.append(int(uid))
    with _conn() as c:
        c.execute(f"UPDATE users SET {', '.join(fields)}, updated_at=datetime('now') WHERE id=?", args)


# ---------------- prompt general / settings ----------------
def get_prompt(uid: int) -> str:
    init()
    with _conn() as c:
        row = c.execute("SELECT prompt_general FROM user_prompts WHERE user_id=?", (int(uid),)).fetchone()
        return row["prompt_general"] if row else ""


def set_prompt(uid: int, prompt_general: str) -> None:
    init()
    with _conn() as c:
        c.execute("INSERT INTO user_prompts(user_id, prompt_general, updated_at)"
                  " VALUES(?,?,datetime('now'))"
                  " ON CONFLICT(user_id) DO UPDATE SET prompt_general=excluded.prompt_general,"
                  " updated_at=datetime('now')",
                  (int(uid), (prompt_general or "")[:20000]))


def get_settings(uid: int) -> dict[str, Any]:
    init()
    with _conn() as c:
        row = c.execute("SELECT settings_json FROM user_settings WHERE user_id=?", (int(uid),)).fetchone()
    try:
        return json.loads(row["settings_json"]) if row and row["settings_json"] else {}
    except Exception:
        return {}


def set_settings(uid: int, settings: dict[str, Any]) -> None:
    init()
    with _conn() as c:
        c.execute("INSERT INTO user_settings(user_id, settings_json, updated_at)"
                  " VALUES(?,?,datetime('now'))"
                  " ON CONFLICT(user_id) DO UPDATE SET settings_json=excluded.settings_json,"
                  " updated_at=datetime('now')",
                  (int(uid), json.dumps(settings or {}, ensure_ascii=False)[:20000]))


# ---------------- toggle de IA local (persistido, writable aunque config.json sea read-only) ----------
# config.json se monta read-only en Docker, así que el interruptor "usar IA local sí/no" y los ajustes
# que el usuario edite desde el panel viven acá, en los settings del dueño (DB, en el volumen de datos).
def local_ai_enabled(default: bool = True) -> bool:
    """¿Está activada la IA local? None/ausente -> `default` (lo que diga config.json)."""
    v = get_settings(OWNER_ID).get("local_ai_enabled")
    return bool(v) if isinstance(v, bool) else bool(default)


def set_local_ai_enabled(on: bool) -> None:
    s = get_settings(OWNER_ID)
    s["local_ai_enabled"] = bool(on)
    set_settings(OWNER_ID, s)


def local_ai_overrides() -> dict[str, Any]:
    """Ajustes de IA local que el usuario editó en el panel (model/num_ctx/timeout_s). Pisan config.json."""
    v = get_settings(OWNER_ID).get("local_ai") or {}
    return v if isinstance(v, dict) else {}


def set_local_ai_overrides(over: dict[str, Any]) -> None:
    s = get_settings(OWNER_ID)
    clean: dict[str, Any] = {}
    if over.get("model"):
        clean["model"] = str(over["model"])[:80]
    for k in ("num_ctx", "timeout_s"):
        if over.get(k) is not None:
            try:
                clean[k] = max(1, int(over[k]))
            except (TypeError, ValueError):
                pass
    s["local_ai"] = clean
    set_settings(OWNER_ID, s)


# ---------------- Free APIs (capa de apoyo: endpoints OpenAI-compatibles, con rotación de keys) --------
# Igual que la IA local, vive en los settings del dueño (DB, volumen rw) porque config.json es :ro.
# Las API keys se guardan CIFRADAS (pool.crypto / Fernet); NUNCA se devuelven en claro por la API.
def _free_api_cfg() -> dict[str, Any]:
    v = get_settings(OWNER_ID).get("free_api")
    return v if isinstance(v, dict) else {}


def _set_free_api_cfg(cfg: dict[str, Any]) -> None:
    s = get_settings(OWNER_ID)
    s["free_api"] = cfg
    set_settings(OWNER_ID, s)


def free_api_enabled(default: bool = False) -> bool:
    """¿Está activada la capa de APIs free? Ausente -> `default` (apagada por defecto)."""
    v = _free_api_cfg().get("enabled")
    return bool(v) if isinstance(v, bool) else bool(default)


def set_free_api_enabled(on: bool) -> None:
    cfg = _free_api_cfg()
    cfg["enabled"] = bool(on)
    _set_free_api_cfg(cfg)


def _fa_enc(plaintext: str) -> str:
    from pool import crypto  # import diferido (evita ciclos en el arranque)
    return crypto.encrypt(plaintext or "")


def _fa_dec(token: str) -> str | None:
    from pool import crypto
    return crypto.decrypt(token or "")


def _provider_public(p: dict[str, Any]) -> dict[str, Any]:
    """Vista SEGURA (sin key en claro): para la API/UI."""
    from pool import crypto
    key_enc = p.get("key_enc") or ""
    return {
        "id": p.get("id"),
        "name": p.get("name", ""),
        "base_url": p.get("base_url", ""),
        "model": p.get("model", ""),
        "enabled": bool(p.get("enabled", True)),
        "has_key": bool(key_enc),
        "key_fp": crypto.fingerprint(key_enc) if key_enc else "",
        "added_at": p.get("added_at"),
    }


def free_api_providers() -> list[dict[str, Any]]:
    """Proveedores en vista SEGURA (sin keys en claro). Para la API/UI."""
    provs = _free_api_cfg().get("providers")
    provs = provs if isinstance(provs, list) else []
    return [_provider_public(p) for p in provs if isinstance(p, dict)]


def free_api_providers_internal() -> list[dict[str, Any]]:
    """USO INTERNO (cliente): incluye la api_key DESCIFRADA, en el orden guardado (= prioridad).
    Solo los habilitados y con key. NUNCA exponer por la API."""
    provs = _free_api_cfg().get("providers")
    provs = provs if isinstance(provs, list) else []
    out: list[dict[str, Any]] = []
    for p in provs:
        if not isinstance(p, dict) or not p.get("enabled", True):
            continue
        key = _fa_dec(p.get("key_enc") or "")
        if not key:
            continue
        out.append({
            "id": p.get("id"),
            "name": p.get("name", ""),
            "base_url": (p.get("base_url") or "").strip(),
            "model": (p.get("model") or "").strip(),
            "api_key": key,
        })
    return out


def free_api_add_provider(name: str, base_url: str, api_key: str, model: str = "") -> str:
    cfg = _free_api_cfg()
    provs = cfg.get("providers")
    provs = provs if isinstance(provs, list) else []
    pid = secrets.token_hex(6)
    provs.append({
        "id": pid,
        "name": (name or "")[:80],
        "base_url": (base_url or "").strip()[:300],
        "model": (model or "").strip()[:120],
        "key_enc": _fa_enc(api_key or ""),
        "enabled": True,
        "added_at": time.time(),
    })
    cfg["providers"] = provs
    _set_free_api_cfg(cfg)
    return pid


def free_api_update_provider(pid: str, patch: dict[str, Any]) -> bool:
    cfg = _free_api_cfg()
    provs = cfg.get("providers") or []
    hit = False
    for p in provs:
        if isinstance(p, dict) and p.get("id") == pid:
            if "name" in patch:
                p["name"] = str(patch["name"])[:80]
            if "base_url" in patch:
                p["base_url"] = str(patch["base_url"]).strip()[:300]
            if "model" in patch:
                p["model"] = str(patch["model"]).strip()[:120]
            if "enabled" in patch:
                p["enabled"] = bool(patch["enabled"])
            if patch.get("api_key"):                      # solo si mandan una key nueva
                p["key_enc"] = _fa_enc(str(patch["api_key"]))
            hit = True
            break
    if hit:
        cfg["providers"] = provs
        _set_free_api_cfg(cfg)
    return hit


def free_api_delete_provider(pid: str) -> bool:
    cfg = _free_api_cfg()
    provs = cfg.get("providers") or []
    new = [p for p in provs if not (isinstance(p, dict) and p.get("id") == pid)]
    if len(new) != len(provs):
        cfg["providers"] = new
        _set_free_api_cfg(cfg)
        return True
    return False


def free_api_routing() -> dict[str, Any]:
    """Orden de tiers por tarea que el usuario configuró (parcial; el consumidor mergea con defaults)."""
    v = _free_api_cfg().get("routing")
    return v if isinstance(v, dict) else {}


def set_free_api_routing(routing: dict[str, Any]) -> None:
    cfg = _free_api_cfg()
    clean: dict[str, Any] = {}
    for task, order in (routing or {}).items():
        if isinstance(order, list):
            seq = [str(t) for t in order if t in ("local", "free")]
            if seq:
                clean[str(task)] = seq
    cfg["routing"] = clean
    _set_free_api_cfg(cfg)


# ---------------- engagements (dueño por usuario) ----------------
def engagement_touch(user_id: int, name: str) -> None:
    """Registra que este engagement (nombre visible) pertenece a este usuario. Idempotente."""
    init()
    with _conn() as c:
        c.execute("INSERT OR IGNORE INTO engagements(user_id, name) VALUES(?,?)", (int(user_id), name))


def engagement_list(user_id: int) -> list[str]:
    """Nombres VISIBLES de los engagements del usuario (solo los suyos)."""
    init()
    with _conn() as c:
        return [r["name"] for r in c.execute(
            "SELECT name FROM engagements WHERE user_id=? ORDER BY name", (int(user_id),)).fetchall()]


def engagement_owned(user_id: int, name: str) -> bool:
    init()
    with _conn() as c:
        return c.execute("SELECT 1 FROM engagements WHERE user_id=? AND name=?",
                         (int(user_id), name)).fetchone() is not None


def engagement_delete(user_id: int, name: str) -> None:
    init()
    with _conn() as c:
        c.execute("DELETE FROM engagements WHERE user_id=? AND name=?", (int(user_id), name))


# ---------------- API keys (integración CI/CD) ----------------
def _hash_key(k: str) -> str:
    return hashlib.sha256((k or "").encode("utf-8")).hexdigest()


def api_key_create(user_id: int, name: str = "") -> tuple[str, dict[str, Any]]:
    """Crea una API key. Devuelve (clave_en_claro_UNA_VEZ, metadatos). Se guarda solo el hash."""
    init()
    prefix = secrets.token_hex(4)                 # 8 hex, va en claro (para buscar sin desanonimizar)
    full = f"mor_{prefix}_{secrets.token_urlsafe(24)}"
    with _conn() as c:
        cur = c.execute("INSERT INTO api_keys(user_id, name, prefix, key_hash) VALUES(?,?,?,?)",
                        (int(user_id), (name or "")[:80], prefix, _hash_key(full)))
        kid = int(cur.lastrowid)
    return full, {"id": kid, "name": name, "prefix": prefix}


def api_key_verify(full: str) -> dict[str, Any] | None:
    """Valida una API key en claro → devuelve el usuario PÚBLICO (con is_admin) o None."""
    if not full or not full.startswith("mor_") or full.count("_") < 2:
        return None
    prefix = full.split("_", 2)[1]
    init()
    with _conn() as c:
        row = c.execute("SELECT id, user_id, key_hash FROM api_keys WHERE prefix=? AND revoked=0",
                        (prefix,)).fetchone()
        if not row or not secrets.compare_digest(str(row["key_hash"]), _hash_key(full)):
            return None
        c.execute("UPDATE api_keys SET last_used=? WHERE id=?", (time.time(), int(row["id"])))
        uid = int(row["user_id"])
    return get_user(uid)


def api_key_list(user_id: int) -> list[dict[str, Any]]:
    init()
    with _conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT id, name, prefix, created_at, last_used, revoked FROM api_keys "
            "WHERE user_id=? ORDER BY id DESC", (int(user_id),)).fetchall()]


def api_key_revoke(user_id: int, key_id: int) -> bool:
    init()
    with _conn() as c:
        cur = c.execute("UPDATE api_keys SET revoked=1 WHERE id=? AND user_id=?",
                        (int(key_id), int(user_id)))
        return cur.rowcount > 0
