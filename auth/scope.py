"""scope.py — Aislamiento por usuario: la clave interna de engagement lleva SIEMPRE el user_id.

El backend NUNCA usa el nombre de engagement crudo del cliente para acceder a datos: computa
`scoped_engagement(user_id_de_la_sesion, nombre)` y esa clave scopeada es la que viaja a store/RoE/
workspaces/claude_cmd. Como el user_id sale de la sesión server-side (no del request), un usuario no
puede escapar de su prefijo ni colisionar con otro → aislamiento imposible de saltear.
"""
from __future__ import annotations

import re

_MAX = 64


def safe_name(name: str) -> str:
    """Nombre de engagement VISIBLE saneado: solo [a-z0-9-_.], sin '..', sin bordes raros, con tope."""
    n = (name or "default").strip().lower().replace(" ", "-")
    n = re.sub(r"[^a-z0-9\-_.]", "", n)     # descarta cualquier cosa peligrosa (/, :, .., espacios…)
    while ".." in n:
        n = n.replace("..", ".")
    n = n.strip(".-_") or "default"
    return n[:_MAX]


def scoped_engagement(user_id: int, name: str) -> str:
    """Clave INTERNA de engagement, scopeada por usuario. Ej: (5, 'Google') -> 'u5-google'.
    Sobrevive los `_safe()` existentes (solo usa [a-z0-9-]) y no se puede escapar del prefijo."""
    return f"u{int(user_id)}-{safe_name(name)}"


def unscope(scoped: str, user_id: int) -> str:
    """Devuelve el nombre visible a partir de la clave interna (quita el prefijo 'u{id}-')."""
    pref = f"u{int(user_id)}-"
    return scoped[len(pref):] if scoped.startswith(pref) else scoped
