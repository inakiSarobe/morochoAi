"""crypto.py — Secret management para las credenciales de las cuentas (worker_accounts.credential_ref).

Las credenciales se guardan CIFRADAS (Fernet / AES-128-CBC + HMAC). Nunca en texto plano, nunca se
devuelven por la API, nunca se loguean. La clave sale de:
  1) env RTAI_SECRET_KEY (Fernet key urlsafe-base64), o
  2) un keyfile `data/.pool_key` (se genera una vez, permisos 0600).

Si la clave cambia/pierde, las credenciales viejas no se pueden descifrar (por diseño: son secretos).
"""
from __future__ import annotations

import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

ROOT = Path(__file__).resolve().parents[1]
KEYFILE = ROOT / "data" / ".pool_key"

_fernet: Fernet | None = None


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is not None:
        return _fernet
    key = os.environ.get("RTAI_SECRET_KEY")
    if key:
        _fernet = Fernet(key.encode() if isinstance(key, str) else key)
        return _fernet
    # keyfile en el volumen data/ (rw). Se crea una vez con permisos restrictivos.
    KEYFILE.parent.mkdir(parents=True, exist_ok=True)
    if KEYFILE.exists():
        key_bytes = KEYFILE.read_bytes().strip()
    else:
        key_bytes = Fernet.generate_key()
        KEYFILE.write_bytes(key_bytes)
        try:
            os.chmod(KEYFILE, 0o600)
        except Exception:
            pass
    _fernet = Fernet(key_bytes)
    return _fernet


def encrypt(plaintext: str) -> str:
    """Cifra un secreto → token urlsafe. '' → '' (sin credencial)."""
    if not plaintext:
        return ""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt(token: str) -> str | None:
    """Descifra. Devuelve None si el token es inválido/no descifrable. USO INTERNO ONLY (nunca a la API)."""
    if not token:
        return None
    try:
        return _get_fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, Exception):  # noqa: BLE001
        return None


def fingerprint(token: str) -> str:
    """Huella corta NO reversible de una credencial (para mostrar 'tiene credencial' sin exponerla)."""
    if not token:
        return ""
    import hashlib
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:8]
