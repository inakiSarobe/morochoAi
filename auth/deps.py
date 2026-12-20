"""deps.py — Quién es el usuario de cada request (instalación de UN solo usuario, SIN login).

No hay sesiones ni cookies: morochoAi corre solo en tu PC (escucha en localhost) y todo request local es
del dueño, el uid 1 (`store.ensure_owner()`). La única credencial que queda es la API key de /api/v1
(CI/CD), que se valida en el middleware de web/app.py.
"""
from __future__ import annotations

from fastapi import Request

from auth import store


def owner() -> dict:
    """Datos públicos del dueño (uid 1, admin). Si la fila no existe todavía, la crea."""
    return store.get_user(store.OWNER_ID) or store.ensure_owner()


def is_secure(request: Request) -> bool:
    """True si la conexión (o un proxy TLS delante) es HTTPS → se agrega HSTS."""
    return request.headers.get("x-forwarded-proto", "").lower() == "https" or \
        request.url.scheme == "https"
