"""staticscan.py — Análisis estático DETERMINÍSTICO (sin ejecutar el proyecto).

Produce: lenguajes detectados, inventario de dependencias (SBOM básico) y findings de patrones peligrosos
(inyección de comandos/código, eval/exec, deserialización insegura, SQLi por concatenación, XSS DOM, crypto
débil, subprocess con shell, etc.). El snippet de cada finding se REDACTA (por si contiene un secreto).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from codeanalysis.secrets_scan import _redact_line
from codeanalysis import entrypoints

_SKIP = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__", ".tox"}
_LANG_BY_EXT = {
    ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript", ".jsx": "JavaScript", ".tsx": "TypeScript",
    ".java": "Java", ".rb": "Ruby", ".php": "PHP", ".go": "Go", ".rs": "Rust", ".c": "C", ".cpp": "C++",
    ".cs": "C#", ".sh": "Shell", ".sql": "SQL", ".kt": "Kotlin", ".scala": "Scala",
}

# (regex, categoría, severidad, extensiones aplicables o None=todas)
_PATTERNS: list[tuple[re.Pattern, str, str, tuple | None]] = [
    (re.compile(r"\beval\s*\("), "code-injection", "high", (".py", ".js", ".ts", ".rb", ".php")),
    (re.compile(r"\bexec\s*\("), "code-injection", "high", (".py",)),
    (re.compile(r"\bos\.system\s*\("), "command-injection", "high", (".py",)),
    (re.compile(r"subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True"), "unsafe-subprocess", "high", (".py",)),
    (re.compile(r"\bos\.popen\s*\("), "command-injection", "high", (".py",)),
    (re.compile(r"\bpickle\.loads?\s*\("), "insecure-deserialization", "high", (".py",)),
    (re.compile(r"\byaml\.load\s*\((?![^)]*Safe)"), "insecure-deserialization", "medium", (".py",)),
    (re.compile(r"\b__import__\s*\("), "dynamic-import", "medium", (".py",)),
    (re.compile(r"\b(md5|sha1)\s*\("), "weak-crypto", "medium", (".py", ".js", ".php", ".rb", ".java")),
    (re.compile(r"\.execute\s*\(\s*[\"'].*%|\.execute\s*\(\s*f[\"']|\.format\s*\([^)]*\)\s*\)"),
     "sql-injection", "high", (".py",)),
    (re.compile(r"child_process\.(exec|execSync)\s*\("), "command-injection", "high", (".js", ".ts")),
    (re.compile(r"\bnew\s+Function\s*\("), "code-injection", "high", (".js", ".ts")),
    (re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\("), "xss", "medium", (".js", ".ts", ".jsx", ".tsx")),
    (re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(|ProcessBuilder\s*\("), "command-injection", "high", (".java",)),
    (re.compile(r"\b(shell_exec|passthru|proc_open|popen)\s*\("), "command-injection", "high", (".php",)),
    (re.compile(r"\bunserialize\s*\("), "insecure-deserialization", "high", (".php",)),
    (re.compile(r"verify\s*=\s*False|InsecureRequestWarning|CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*(0|false)"),
     "tls-verification-disabled", "high", None),
]


@dataclass
class StaticResult:
    languages: dict = field(default_factory=dict)
    dependencies: list = field(default_factory=list)   # SBOM: {ecosystem, name, version, file}
    findings: list = field(default_factory=list)       # {file, line, category, severity, snippet, confidence, ...}
    files_scanned: int = 0
    entry_points: dict = field(default_factory=dict)   # superficie de ataque: {count, files:{rel:[hits]}}


# confianza 0-10 por finding (determinística y explicable, idea de Vulnhuntr): un sink pesa más si el
# input remoto puede ALCANZARLO. Base por severidad + bonus si vive en un archivo con entry-point remoto.
_SEV_BASE = {"critical": 7, "high": 6, "medium": 4, "low": 2, "info": 1}


def _score_confidence(finding: dict, ep_files: set, has_ep: bool) -> tuple[int, bool, str]:
    base = _SEV_BASE.get((finding.get("severity") or "medium").lower(), 4)
    reachable = finding.get("file") in ep_files
    basis = [f"sev={finding.get('severity')}"]
    conf = base
    if reachable:
        conf += 3
        basis.append("en archivo con entry-point remoto (probable cadena input→sink)")
    elif has_ep:
        conf += 1
        basis.append("app con superficie remota, archivo sin entry-point directo")
    else:
        basis.append("sin entry-points remotos detectados (menos probable alcanzable en remoto)")
    conf = max(0, min(10, conf))
    return conf, reachable, "; ".join(basis)


def _walk_files(root: Path):
    for dp, dns, fns in os.walk(root, followlinks=False):
        dns[:] = [d for d in dns if d not in _SKIP]
        for nm in fns:
            yield Path(dp) / nm


def detect_languages(root: Path) -> dict:
    counts: dict[str, int] = {}
    for f in _walk_files(root):
        lang = _LANG_BY_EXT.get(f.suffix.lower())
        if lang:
            counts[lang] = counts.get(lang, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


def parse_dependencies(root: Path) -> list:
    sbom: list = []
    for f in _walk_files(root):
        nm = f.name.lower()
        rel = str(f.relative_to(root))
        try:
            if nm == "requirements.txt":
                for ln in f.read_text("utf-8", "replace").splitlines():
                    ln = ln.strip()
                    if ln and not ln.startswith("#"):
                        m = re.match(r"([A-Za-z0-9_.\-]+)\s*([=<>!~]=?)?\s*([0-9A-Za-z.\-*]+)?", ln)
                        if m:
                            sbom.append({"ecosystem": "pypi", "name": m.group(1),
                                         "version": m.group(3) or "", "file": rel})
            elif nm in ("package.json", "composer.json"):
                d = json.loads(f.read_text("utf-8", "replace"))
                eco = "npm" if nm == "package.json" else "composer"
                for sect in ("dependencies", "devDependencies", "require", "require-dev"):
                    for k, v in (d.get(sect) or {}).items():
                        sbom.append({"ecosystem": eco, "name": k, "version": str(v), "file": rel})
            elif nm == "go.mod":
                for ln in f.read_text("utf-8", "replace").splitlines():
                    m = re.match(r"\s*([a-zA-Z0-9._/\-]+)\s+v([0-9][^\s]*)", ln)
                    if m:
                        sbom.append({"ecosystem": "go", "name": m.group(1), "version": m.group(2), "file": rel})
            elif nm in ("gemfile", "gemfile.lock"):
                for m in re.finditer(r"gem\s+['\"]([^'\"]+)['\"](?:\s*,\s*['\"]([^'\"]+)['\"])?",
                                     f.read_text("utf-8", "replace")):
                    sbom.append({"ecosystem": "rubygems", "name": m.group(1), "version": m.group(2) or "", "file": rel})
            elif nm == "cargo.toml":
                for m in re.finditer(r"^([A-Za-z0-9_\-]+)\s*=\s*[\"']([0-9][^\"']*)[\"']",
                                     f.read_text("utf-8", "replace"), re.M):
                    sbom.append({"ecosystem": "crates", "name": m.group(1), "version": m.group(2), "file": rel})
        except Exception:
            continue
    return sbom[:5000]


def _is_text(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return b"\x00" not in fh.read(512)
    except Exception:
        return False


def scan_dangerous(root: Path, max_findings: int = 5000) -> list:
    out = []
    for f in _walk_files(root):
        ext = f.suffix.lower()
        try:
            if f.is_symlink() or f.stat().st_size > 2 * 1024 * 1024 or not _is_text(f):
                continue
        except OSError:
            continue
        rel = str(f.relative_to(root))
        try:
            lines = f.read_text("utf-8", "replace").splitlines()
        except Exception:
            continue
        for i, line in enumerate(lines, 1):
            if len(line) > 4000:
                line = line[:4000]
            for rx, cat, sev, exts in _PATTERNS:
                if exts and ext not in exts:
                    continue
                if rx.search(line):
                    _c, redacted = _redact_line(line)      # redacta el snippet por si trae un secreto
                    out.append({"file": rel, "line": i, "category": cat, "severity": sev,
                                "snippet": redacted.strip()[:240]})
                    if len(out) >= max_findings:
                        return out
    return out


def analyze(root: str) -> StaticResult:
    rootp = Path(root).resolve()
    res = StaticResult()
    if not rootp.is_dir():
        return res
    res.languages = detect_languages(rootp)
    res.dependencies = parse_dependencies(rootp)
    res.findings = scan_dangerous(rootp)
    res.files_scanned = sum(1 for _ in _walk_files(rootp))
    # superficie de ataque (entry-points remotos) → confianza por finding (alcanzabilidad)
    res.entry_points = entrypoints.scan(str(rootp))
    ep_files = entrypoints.entrypoint_files(res.entry_points)
    has_ep = bool(ep_files)
    for f in res.findings:
        conf, reachable, basis = _score_confidence(f, ep_files, has_ep)
        f["confidence"] = conf
        f["reachable_from_entrypoint"] = reachable
        f["confidence_basis"] = basis
    return res
