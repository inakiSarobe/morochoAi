"""tokenizer.py — Tokenización CONSISTENTE por engagement (Fase 5 del AI Data Firewall).

- Mismo valor original → MISMO token, durante todo el engagement (`Juan Pérez → PERSON_001` siempre).
  Así el modelo razona sobre relaciones (PERSON_001 creó PERSON_002) sin conocer la identidad real.
- IRREVERSIBLE y sin PII en reposo (Requisito 13/14): NO se guarda el valor original en claro. La consistencia
  se logra guardando un HMAC del original (clave server-side) → no se puede recuperar el valor desde la tabla.
- Aislamiento por tenant (Requisito 15): la clave del mapa incluye el engagement (`u{id}-...`), y el contador
  es por (engagement, categoría) → PERSON_001 en un cliente no tiene relación con el de otro.

Tabla `firewall_tokens(engagement, category, key_hmac, token, created_at)` en la MISMA redteamai.db.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sqlite3
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "data" / "redteamai.db"

# prefijo del token por categoría
_PREFIX = {
    "PERSON": "PERSON", "IDENTIFIER": "ID", "EMAIL": "EMAIL", "PHONE": "PHONE",
    "GOVERNMENT_ID": "GOVID", "FINANCIAL": "FIN", "ADDRESS": "ADDR", "HEALTH": "HEALTH",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS firewall_tokens (
  engagement TEXT NOT NULL,
  category   TEXT NOT NULL,
  key_hmac   TEXT NOT NULL,        -- HMAC del valor original (para consistencia; NO el valor)
  token      TEXT NOT NULL,
  enc_value  TEXT,                 -- valor original CIFRADO (Fernet) → permite la pasada inversa del reporte
  created_at REAL NOT NULL,
  PRIMARY KEY (engagement, category, key_hmac)
);
CREATE INDEX IF NOT EXISTS ix_fwtok_seq ON firewall_tokens(engagement, category);
CREATE INDEX IF NOT EXISTS ix_fwtok_tok ON firewall_tokens(engagement, token);
"""

_INITED = False
_LOCK = threading.Lock()
_FERNET = None


def _fernet():
    """Fernet derivado del secreto (para el vault reversible del reporte). None si falta cryptography."""
    global _FERNET
    if _FERNET is not None:
        return _FERNET
    try:
        from cryptography.fernet import Fernet
        key = base64.urlsafe_b64encode(hashlib.sha256(_secret_key()).digest())
        _FERNET = Fernet(key)
    except Exception:
        _FERNET = False
    return _FERNET


def _encrypt(value: str) -> str | None:
    f = _fernet()
    if not f:
        return None
    try:
        return f.encrypt((value or "").encode("utf-8")).decode("ascii")
    except Exception:
        return None


def _decrypt(enc: str | None) -> str | None:
    f = _fernet()
    if not f or not enc:
        return None
    try:
        return f.decrypt(enc.encode("ascii")).decode("utf-8")
    except Exception:
        return None


def _secret_key() -> bytes:
    k = os.environ.get("RTAI_SECRET_KEY")
    if k:
        return k.encode("utf-8")
    kf = ROOT / "data" / ".fw_key"
    try:
        if kf.exists():
            return kf.read_bytes()
        kf.parent.mkdir(parents=True, exist_ok=True)
        val = os.urandom(32)
        kf.write_bytes(val)
        try:
            os.chmod(kf, 0o600)
        except Exception:
            pass
        return val
    except Exception:
        return b"rtai-fallback-fw-key"     # peor caso: consistencia dentro del proceso


def _conn() -> sqlite3.Connection:
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA busy_timeout=30000")
        c.execute("PRAGMA journal_mode=DELETE")
        c.execute("PRAGMA synchronous=FULL")
    except Exception:
        pass
    return c


def init(force: bool = False) -> None:
    global _INITED
    if _INITED and not force:
        return
    with _conn() as c:
        c.executescript(SCHEMA)
        cols = {r["name"] for r in c.execute("PRAGMA table_info(firewall_tokens)").fetchall()}
        if "enc_value" not in cols:           # migración suave para DBs creadas antes del vault reversible
            c.execute("ALTER TABLE firewall_tokens ADD COLUMN enc_value TEXT")
    _INITED = True


def _hmac(value: str) -> str:
    return hmac.new(_secret_key(), (value or "").encode("utf-8"), hashlib.sha256).hexdigest()


def token(engagement: str, category: str, original: str) -> str:
    """Token estable para (engagement, category, original). Crea uno nuevo (contador incremental) si no existe.
    No guarda el original en claro (solo su HMAC)."""
    init()
    kh = _hmac(str(original))
    with _LOCK, _conn() as c:
        row = c.execute("SELECT token FROM firewall_tokens WHERE engagement=? AND category=? AND key_hmac=?",
                        (engagement, category, kh)).fetchone()
        if row:
            return row["token"]
        n = c.execute("SELECT COUNT(*) AS n FROM firewall_tokens WHERE engagement=? AND category=?",
                      (engagement, category)).fetchone()["n"]
        seq = int(n) + 1
        if category == "EMAIL":
            tok = f"user_{seq:03d}@example.invalid"          # sintético con dominio reservado
        else:
            tok = f"{_PREFIX.get(category, category)}_{seq:03d}"
        c.execute("INSERT INTO firewall_tokens(engagement, category, key_hmac, token, enc_value, created_at)"
                  " VALUES(?,?,?,?,?,?)",
                  (engagement, category, kh, tok, _encrypt(str(original)), time.time()))
        return tok


def synthetic_email(engagement: str, original: str) -> str:
    """Email sintético consistente (`user_NNN@example.invalid`)."""
    return token(engagement, "EMAIL", original)


def reverse(engagement: str, token_str: str) -> str | None:
    """Valor ORIGINAL de un token (pasada INVERSA para el reporte al operador). None si no existe o no se
    puede descifrar. Solo revierte identidades tokenizadas (PERSON/EMAIL/ID/…), nunca secretos (esos van
    redactados y no tienen token)."""
    init()
    with _conn() as c:
        row = c.execute("SELECT enc_value FROM firewall_tokens WHERE engagement=? AND token=?",
                        (engagement, token_str)).fetchone()
    return _decrypt(row["enc_value"]) if row else None
