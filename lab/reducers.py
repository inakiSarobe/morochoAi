"""reducers.py — Reductores DETERMINÍSTICOS de contexto (sin IA — "como la calculadora").

Dos problemas que dominan el gasto de tokens (medido en el Observatorio: ~71% del contexto son
salidas de tools):
  1) salidas de comandos enormes (bash: grep -r, cat, find, logs) → reduce_output()
  2) leer archivos grandes enteros (un .js de 20k líneas) → code_map()

La idea: primero REGLAS determinísticas (rápidas, exactas, gratis). La IA local (ollama) queda para
cuando de verdad hace falta comprensión semántica, no para "entender" 20k líneas y equivocarse.
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Any


# ---------------- salidas de comandos / texto grande ----------------
def reduce_output(text: str, focus: str = "", max_raw: int = 6000,
                  head: int = 80, tail: int = 40, cap: int = 10000) -> dict[str, Any]:
    """Reduce una salida grande. Si es chica, la devuelve tal cual. Si es grande:
    cabeza + cola + (si hay `focus`) líneas que matchean + líneas repetidas frecuentes.
    Determinístico: NO usa IA. Devuelve dict con la salida reducida y metadatos."""
    text = text or ""
    n_chars = len(text)
    if n_chars <= max_raw:
        return {"reduced": False, "chars": n_chars, "output": text}

    lines = text.splitlines()
    n_lines = len(lines)
    parts: list[str] = []
    parts.append(f"[reducido: {n_lines} líneas, {n_chars} chars — mostrando cabeza/cola"
                 + (f" + coincidencias de «{focus}»" if focus else "") + "]")
    parts.append("── HEAD ──")
    parts.extend(lines[:head])

    if focus:
        try:
            rx = re.compile(focus, re.IGNORECASE)
        except re.error:
            rx = re.compile(re.escape(focus), re.IGNORECASE)
        hits = [f"{i+1}: {ln}" for i, ln in enumerate(lines) if rx.search(ln)]
        if hits:
            parts.append(f"── COINCIDENCIAS «{focus}» ({len(hits)}) ──")
            parts.extend(hits[:120])

    # líneas repetidas (ruido típico: mismos warnings/paths) → señal de redundancia
    counts = Counter(ln.strip() for ln in lines if ln.strip())
    rep = [(ln, c) for ln, c in counts.most_common(6) if c >= 5]
    if rep:
        parts.append("── LÍNEAS MÁS REPETIDAS ──")
        parts.extend(f"{c}× {ln[:160]}" for ln, c in rep)

    parts.append("── TAIL ──")
    parts.extend(lines[-tail:])

    out = "\n".join(parts)
    if len(out) > cap:
        out = out[:cap] + f"\n…[cortado a {cap} chars]"
    return {"reduced": True, "chars": n_chars, "lines": n_lines, "output": out}


# ---------------- mapa estructural de código (AST-lite por regex) ----------------
_LANG_BY_EXT = {
    ".js": "js", ".jsx": "js", ".ts": "ts", ".tsx": "ts", ".mjs": "js", ".cjs": "js",
    ".py": "py", ".rb": "rb", ".go": "go", ".php": "php", ".java": "java",
}

_PATTERNS = {
    "js": {
        "functions": [r"^\s*(?:async\s+)?function\s+([A-Za-z_$][\w$]*)",
                      r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(",
                      r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?function",
                      r"^\s*([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{"],
        "classes": [r"^\s*(?:export\s+)?class\s+([A-Za-z_$][\w$]*)"],
        "exports": [r"^\s*export\s+(?:default\s+)?(?:const|function|class|let|var)?\s*([A-Za-z_$][\w$]*)?",
                    r"module\.exports"],
        "imports": [r"^\s*import\s .*", r"require\(['\"][^'\"]+['\"]\)"],
        "routes": [r"\b(?:app|router)\.(?:get|post|put|delete|patch|use)\s*\(\s*['\"]([^'\"]+)['\"]",
                   r"\bfetch\s*\(\s*['\"`]([^'\"`]+)"],
    },
    "py": {
        "functions": [r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)"],
        "classes": [r"^\s*class\s+([A-Za-z_]\w*)"],
        "exports": [],
        "imports": [r"^\s*import\s+.*", r"^\s*from\s+\S+\s+import\s+.*"],
        "routes": [r"@\w+\.(?:route|get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]"],
    },
}
_PATTERNS["ts"] = _PATTERNS["js"]


def detect_lang(path: str) -> str:
    p = path.lower()
    for ext, lang in _LANG_BY_EXT.items():
        if p.endswith(ext):
            return lang
    return "generic"


def code_map(text: str, lang: str, focus: str = "", max_items: int = 60) -> dict[str, Any]:
    """Extrae la ESTRUCTURA de un archivo de código (funciones/clases/imports/exports/rutas) con nº de
    línea, sin cargar el archivo entero. Si hay `focus`, agrega las líneas relevantes con contexto.
    Determinístico (regex). Si el lenguaje no se reconoce, cae a head/tail + focus."""
    lines = text.splitlines()
    n = len(lines)
    pats = _PATTERNS.get(lang)
    result: dict[str, Any] = {"lang": lang, "lines": n}

    if pats:
        buckets: dict[str, list] = {}
        for cat, regexes in pats.items():
            found: list[dict] = []
            compiled = [re.compile(r) for r in regexes]
            seen = set()
            for i, ln in enumerate(lines):
                for rx in compiled:
                    m = rx.search(ln)
                    if m:
                        name = (m.group(1) if m.groups() else None) or ln.strip()[:60]
                        key = (name, i)
                        if key in seen:
                            continue
                        seen.add(key)
                        found.append({"line": i + 1, "name": name.strip()[:80]})
                        break
            if found:
                buckets[cat] = found[:max_items]
        result["map"] = buckets
        result["counts"] = {k: len(v) for k, v in buckets.items()}
    else:
        result["head"] = [f"{i+1}: {ln}" for i, ln in enumerate(lines[:40])]
        result["tail"] = [f"{i+1}: {ln}" for i, ln in enumerate(lines[-15:], start=max(0, n - 15))]

    if focus:
        try:
            rx = re.compile(focus, re.IGNORECASE)
        except re.error:
            rx = re.compile(re.escape(focus), re.IGNORECASE)
        rel: list[str] = []
        for i, ln in enumerate(lines):
            if rx.search(ln):
                lo, hi = max(0, i - 2), min(n, i + 3)
                rel.append("\n".join(f"{j+1}: {lines[j]}" for j in range(lo, hi)))
                rel.append("  ⋯")
            if len(rel) > 80:
                break
        if rel:
            result["relevant"] = rel[:80]
    return result
