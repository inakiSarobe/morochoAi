"""openapi.py — Ingesta de specs OpenAPI 3 / Swagger 2 → lista de endpoints (superficie de ataque).

Idea (de Deep Eye): en un pentest de API, en vez de descubrir endpoints a mano, se ingiere el spec y se
obtiene la superficie COMPLETA (método + path + parámetros + si pide auth + si tiene body). Determinístico,
sin red (el spec se pasa como texto o como archivo local). Soporta JSON y YAML.
"""
from __future__ import annotations

import json
from typing import Any, Optional

_METHODS = ("get", "post", "put", "patch", "delete", "options", "head")


def load(text: str) -> Optional[dict]:
    """Parsea un spec desde TEXTO (JSON o YAML). None si no se puede."""
    if not text or not text.strip():
        return None
    t = text.strip()
    try:
        return json.loads(t)
    except Exception:
        pass
    try:
        import yaml
        d = yaml.safe_load(t)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def _oas3_base(spec: dict) -> str:
    servers = spec.get("servers") or []
    if servers and isinstance(servers[0], dict):
        return (servers[0].get("url") or "").rstrip("/")
    return ""


def _params(raw: list) -> list[dict]:
    out = []
    for p in raw or []:
        if not isinstance(p, dict):
            continue
        # $ref sin resolver → lo dejamos como pista
        if "$ref" in p:
            out.append({"name": p["$ref"].split("/")[-1], "in": "ref", "required": False})
            continue
        out.append({"name": p.get("name", "?"), "in": p.get("in", "query"),
                    "required": bool(p.get("required", False))})
    return out


def _has_body(op: dict, swagger2: bool) -> bool:
    if swagger2:
        return any(isinstance(p, dict) and p.get("in") == "body" for p in (op.get("parameters") or []))
    return bool(op.get("requestBody"))


def _join(base: str, path: str) -> str:
    if not base:
        return path
    return base.rstrip("/") + "/" + path.lstrip("/")


def parse(spec: Any) -> dict:
    """Dado un spec (dict ya parseado), devuelve {title, version, kind, count, endpoints:[...]}.
    Cada endpoint: {method, path, params:[{name,in,required}], body, auth, summary}."""
    if isinstance(spec, str):
        spec = load(spec)
    if not isinstance(spec, dict):
        return {"error": "spec inválido o vacío", "count": 0, "endpoints": []}
    swagger2 = "swagger" in spec and "openapi" not in spec
    base = spec.get("basePath", "") if swagger2 else _oas3_base(spec)
    info = spec.get("info") or {}
    global_sec = spec.get("security")
    endpoints: list[dict] = []
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        common = item.get("parameters") or []
        for method in _METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params = _params(common) + _params(op.get("parameters") or [])
            sec = op.get("security", global_sec)
            endpoints.append({
                "method": method.upper(),
                "path": _join(base, str(path)),
                "params": params,
                "body": _has_body(op, swagger2),
                "auth": sec is not None and sec != [],
                "summary": (op.get("summary") or op.get("operationId") or "")[:120],
            })
    return {
        "title": info.get("title", ""),
        "version": info.get("version", ""),
        "kind": "swagger2" if swagger2 else "openapi3",
        "count": len(endpoints),
        "endpoints": endpoints,
    }


def summarize(parsed: dict, max_lines: int = 200) -> str:
    """Vista compacta para el operador/motor: una línea por endpoint (método + path + auth + params)."""
    if parsed.get("error"):
        return "spec inválido: " + parsed["error"]
    L = [f"{parsed.get('title','(sin título)')} · {parsed.get('kind')} · {parsed['count']} endpoints"]
    for e in parsed.get("endpoints", [])[:max_lines]:
        ps = ",".join(f"{p['name']}({p['in']}{'*' if p['required'] else ''})" for p in e["params"][:8])
        flags = []
        if e["auth"]:
            flags.append("auth")
        if e["body"]:
            flags.append("body")
        tail = ("  [" + " ".join(flags) + "]") if flags else ""
        L.append(f"  {e['method']:6} {e['path']}{('  params: ' + ps) if ps else ''}{tail}")
    return "\n".join(L)
