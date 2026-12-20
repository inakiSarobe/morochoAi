"""forge.py — La IA fabrica herramientas, las guarda y las reutiliza (arsenal creciente).

Cada herramienta = un archivo ejecutable en tools_forge/registry/ + registro en la memoria
(SQLite) + indice vectorial (para recall semantico "¿ya tengo algo para esto?").
Reutilizar > refabricar: el context_builder lista lo disponible y el recall lo prioriza.

Lenguajes soportados: python, bash, node. Ejecucion con timeout (uso autorizado del operador).
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from memory import store, vmemory  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
REG = ROOT / "tools_forge" / "registry"

EXT = {"python": "py", "bash": "sh", "node": "js"}
RUNNER = {"python": [sys.executable], "bash": ["bash"], "node": ["node"]}


def _safe_name(name: str) -> str:
    keep = "-_.abcdefghijklmnopqrstuvwxyz0123456789"
    n = (name or "").strip().lower().replace(" ", "_")
    return "".join(ch for ch in n if ch in keep) or "tool"


def save_tool(name: str, lang: str, description: str, code: str, tags: str = "") -> dict[str, Any]:
    """Guarda/actualiza una herramienta fabricada por la IA."""
    lang = (lang or "python").lower()
    if lang not in EXT:
        return {"ok": False, "error": f"lang no soportado: {lang} (usa python|bash|node)"}
    REG.mkdir(parents=True, exist_ok=True)
    name = _safe_name(name)
    path = REG / f"{name}.{EXT[lang]}"
    path.write_text(code, encoding="utf-8")
    if lang == "bash":
        path.chmod(0o755)
    store.upsert_tool(name, lang, description, tags, str(path))
    vmemory.add(f"tool:{name}", "tool", f"{name} {description} {tags}",
                {"name": name, "lang": lang})
    return {"ok": True, "name": name, "path": str(path), "lang": lang}


def run_tool(name: str, args: list[str] | None = None, timeout: int = 120,
             cwd: str | None = None) -> dict[str, Any]:
    """Ejecuta una herramienta guardada. Devuelve stdout/stderr/rc (recortado)."""
    name = _safe_name(name)
    meta = store.get_tool(name)
    if not meta:
        return {"ok": False, "error": f"herramienta '{name}' no existe en el arsenal"}
    path = Path(meta["path"])
    if not path.exists():
        return {"ok": False, "error": f"archivo perdido: {path}"}
    cmd = RUNNER[meta["lang"]] + [str(path)] + list(args or [])
    try:
        from security import exec_sandbox   # Fase 1: ejecutor aislado (env allowlist + user sin privilegios)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd,
                              env=exec_sandbox.safe_env(home=cwd),
                              preexec_fn=exec_sandbox.drop_privs_preexec())
        store.bump_tool(name)
        out = (proc.stdout or "")[:8000]
        err = (proc.stderr or "")[:2000]
        return {"ok": True, "name": name, "rc": proc.returncode, "stdout": out, "stderr": err}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"timeout ({timeout}s) ejecutando {name}"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def find_tools(query: str, k: int = 5) -> list[dict[str, Any]]:
    """Busca en el arsenal por similitud semantica (¿ya tengo algo para esto?)."""
    hits = vmemory.search(query, k=k, kind="tool") if vmemory.available() else []
    out = []
    for h in hits:
        meta = store.get_tool(h.get("meta", {}).get("name", ""))
        if meta:
            out.append({"name": meta["name"], "lang": meta["lang"],
                        "description": meta["description"], "uses": meta["uses"],
                        "score": h["score"]})
    if not out:  # fallback: los mas usados
        out = [{"name": t["name"], "lang": t["lang"], "description": t["description"],
                "uses": t["uses"], "score": None} for t in store.list_tools(limit=k)]
    return out


def list_all() -> list[dict[str, Any]]:
    return store.list_tools(limit=500)
