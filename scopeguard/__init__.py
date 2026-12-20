"""
scopeguard — Guardián del alcance autorizado (paquete compartido backend + MCP).

    from scopeguard import ScopeEntry, match_scope, is_in_scope, normalize_host
"""

from scopeguard.matcher import (
    ScopeEntry, normalize_host, match_scope, is_in_scope,
)

__all__ = ["ScopeEntry", "normalize_host", "match_scope", "is_in_scope"]
