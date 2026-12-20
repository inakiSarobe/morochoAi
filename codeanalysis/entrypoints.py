"""entrypoints.py — Detector de PUNTOS DE ENTRADA remotos (superficie de ataque). Determinístico, sin deps.

Por qué: un sink peligroso (eval/exec/SQL concatenado/…) importa MUCHO más si el input remoto puede
llegar hasta él. El scanner de sinks (staticscan) no sabe DÓNDE entra el input. Este módulo marca los
archivos que exponen handlers de red (rutas HTTP, controladores, handlers serverless, arranque de servidor)
para (a) darle a la IA/analista el mapa de superficie y (b) subir la CONFIANZA de los sinks que viven en
esos archivos (probable cadena input→sink).

Idea adaptada de Protect AI Vulnhuntr (su pre-filtro 'network-related files'); patrones reescritos y
ampliados a varios lenguajes. Vulnhuntr es AGPL: acá NO se copia su código, solo se reimplementa la idea.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

_SKIP = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__", ".tox",
         "test", "tests", "__tests__", "spec", "examples", "example", "docs", "doc", "migrations"}
_TEXT_EXT = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".java", ".php", ".go", ".rb", ".cs"}

# (regex, etiqueta-framework, extensiones aplicables o None=todas). Orden: específico → genérico.
_PATTERNS: list[tuple[re.Pattern, str, tuple | None]] = [
    # --- Python ---
    (re.compile(r"@(?:app|blueprint|bp)\.route\s*\("), "flask-route", (".py",)),
    (re.compile(r"@(?:app|router|api)\.(?:get|post|put|delete|patch|options|head)\s*\("), "fastapi-route", (".py",)),
    (re.compile(r"\b(?:path|re_path|url)\s*\(\s*[r]?['\"]"), "django-url", (".py",)),
    (re.compile(r"class\s+\w+\((?:RequestHandler|WebSocketHandler)\)"), "tornado-handler", (".py",)),
    (re.compile(r"class\s+\w+\(\s*MethodView\s*\)"), "flask-methodview", (".py",)),
    (re.compile(r"@(?:routes|router)\.(?:get|post|put|delete|patch)\s*\("), "aiohttp/sanic-route", (".py",)),
    (re.compile(r"\bdef\s+(?:lambda_handler|handler)\s*\(\s*event\s*,\s*context\s*\)"), "aws-lambda", (".py",)),
    (re.compile(r"\basync\s+def\s+\w+\s*\([^)]*\brequest\b"), "async-request-handler", (".py",)),
    # --- JavaScript / TypeScript ---
    (re.compile(r"\b(?:app|router|fastify|server)\.(?:get|post|put|delete|patch|all|use)\s*\("), "express/fastify-route", (".js", ".ts", ".mjs")),
    (re.compile(r"export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b"), "nextjs-route-handler", (".js", ".ts", ".jsx", ".tsx")),
    (re.compile(r"export\s+default\s+(?:async\s+)?function\s+\w*\s*\(\s*req\s*,\s*res"), "next-api-handler", (".js", ".ts")),
    (re.compile(r"\bhttp\.createServer\s*\(|\bexports\.handler\s*="), "node-http/serverless", (".js", ".ts", ".mjs")),
    # --- Java ---
    (re.compile(r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b"), "spring-mapping", (".java",)),
    (re.compile(r"@(?:RestController|Controller)\b"), "spring-controller", (".java",)),
    (re.compile(r"@Path\s*\(|extends\s+HttpServlet\b"), "jaxrs/servlet", (".java",)),
    # --- PHP ---
    (re.compile(r"\bRoute::(?:get|post|put|delete|patch|any|match)\s*\(|\$app->(?:get|post|put|delete|patch)\s*\("), "php-route", (".php",)),
    # --- Go ---
    (re.compile(r"\b(?:http|mux|r|e|router)\.(?:HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH)\s*\("), "go-route", (".go",)),
    (re.compile(r"func\s*\([^)]*http\.ResponseWriter[^)]*\*http\.Request\s*\)"), "go-http-handler", (".go",)),
    # --- Ruby ---
    (re.compile(r"\b(?:get|post|put|delete|patch)\s+['\"]/"), "ruby-route", (".rb",)),
    # --- C# ---
    (re.compile(r"\[Http(?:Get|Post|Put|Delete|Patch)\]|\[Route\s*\(|:\s*ControllerBase\b"), "aspnet-route", (".cs",)),
]


def _walk(root: Path):
    for dp, dns, fns in os.walk(root, followlinks=False):
        dns[:] = [d for d in dns if d.lower() not in _SKIP]
        for nm in fns:
            yield Path(dp) / nm


def scan(root: str) -> dict:
    """Devuelve {count, files:{relpath:[{line, framework, snippet}]}}. `files` son los archivos con
    al menos un punto de entrada remoto (= la superficie de ataque alcanzable por un atacante externo)."""
    rootp = Path(root).resolve()
    files: dict[str, list] = {}
    total = 0
    if not rootp.is_dir():
        return {"count": 0, "files": {}}
    for f in _walk(rootp):
        if f.suffix.lower() not in _TEXT_EXT:
            continue
        try:
            if f.is_symlink() or f.stat().st_size > 2 * 1024 * 1024:
                continue
            lines = f.read_text("utf-8", "replace").splitlines()
        except Exception:
            continue
        ext = f.suffix.lower()
        rel = str(f.relative_to(rootp))
        hits: list = []
        for i, line in enumerate(lines, 1):
            if len(line) > 4000:
                line = line[:4000]
            for rx, label, exts in _PATTERNS:
                if exts and ext not in exts:
                    continue
                if rx.search(line):
                    hits.append({"line": i, "framework": label, "snippet": line.strip()[:160]})
                    total += 1
                    break   # un match por línea alcanza
        if hits:
            files[rel] = hits[:200]
    return {"count": total, "files": files}


def entrypoint_files(scan_result: dict) -> set[str]:
    """Conjunto de rutas (relativas) que contienen al menos un punto de entrada remoto."""
    return set((scan_result or {}).get("files", {}).keys())
