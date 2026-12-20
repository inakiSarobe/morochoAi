"""rtai_common.py — utilidades compartidas (gateway configurable + MCP externos).

__GATEWAY__ permite que la MISMA config funcione en el host (127.0.0.1) y dentro del
contenedor (host.docker.internal), sin duplicar archivos. Se resuelve con la env RTAI_GATEWAY.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def gateway() -> str:
    """IP/host para alcanzar servicios del host (Ollama, Burp). host:127.0.0.1 / contenedor:host.docker.internal."""
    return os.environ.get("RTAI_GATEWAY", "127.0.0.1")


def apply_gateway(value: str) -> str:
    return (value or "").replace("__GATEWAY__", gateway())


def load_config() -> dict:
    try:
        return json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def ollama_url() -> str:
    """URL de Ollama con gateway aplicado; la env OLLAMA_URL tiene prioridad."""
    env = os.environ.get("OLLAMA_URL")
    if env:
        return env
    cfg = load_config().get("local_ai", {})
    return apply_gateway(cfg.get("ollama_url", "http://__GATEWAY__:11434"))


def external_mcp_servers() -> dict:
    """Devuelve los MCP externos HABILITADOS, listos para mcp_config.json (gateway aplicado)."""
    out: dict[str, dict] = {}
    for name, spec in (load_config().get("mcp_servers", {}) or {}).items():
        if name.startswith("_") or not isinstance(spec, dict):
            continue
        if not spec.get("enabled"):
            continue
        entry: dict = {}
        if "type" in spec:      # SSE / HTTP (ej: burp, caido)
            entry["type"] = spec["type"]
            entry["url"] = apply_gateway(spec.get("url", ""))
        if "command" in spec:   # stdio (ej: playwright)
            entry["command"] = spec["command"]
            entry["args"] = spec.get("args", [])
            if spec.get("env"):
                entry["env"] = spec["env"]
        if entry:
            out[name] = entry
    return out


def _sse_reachable(url: str, timeout: float = 2.0) -> bool:
    """True si el endpoint SSE/HTTP responde algo (aunque sea 404 → el server está arriba)."""
    import urllib.request
    import urllib.error
    try:
        with urllib.request.urlopen(url, timeout=timeout):
            return True
    except urllib.error.HTTPError:
        return True          # respondió (404/405/etc) → está escuchando
    except Exception:
        return False


def external_mcp_status() -> list[dict]:
    """Para /api/health: nombre, si está habilitado, y (para SSE) si está realmente arriba."""
    res = []
    for name, spec in (load_config().get("mcp_servers", {}) or {}).items():
        if name.startswith("_") or not isinstance(spec, dict):
            continue
        enabled = bool(spec.get("enabled"))
        entry = {"name": name, "enabled": enabled}
        if enabled and spec.get("type") in ("sse", "http") and spec.get("url"):
            entry["up"] = _sse_reachable(apply_gateway(spec["url"]))
        elif enabled and spec.get("command"):
            entry["up"] = True    # stdio: se lanza por-ataque (siempre disponible)
        res.append(entry)
    return res
