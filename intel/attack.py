"""attack.py — Mapeo de clase de vulnerabilidad → técnica MITRE ATT&CK (para reportes profesionales).

Mapa curado (determinístico, sin red). Cubre las clases web/API/código más comunes. `map_finding` normaliza
el texto (clase/categoría/título) y busca por palabras clave; devuelve {id, name, tactic} o None.
"""
from __future__ import annotations

import re

# técnica: (ATT&CK id, nombre, táctica)
_T = {
    "exploit_public": ("T1190", "Exploit Public-Facing Application", "Initial Access"),
    "cmd_scripting": ("T1059", "Command and Scripting Interpreter", "Execution"),
    "js_exec": ("T1059.007", "Command and Scripting Interpreter: JavaScript", "Execution"),
    "valid_accounts": ("T1078", "Valid Accounts", "Defense Evasion / Initial Access"),
    "unsecured_creds": ("T1552", "Unsecured Credentials", "Credential Access"),
    "creds_in_files": ("T1552.001", "Unsecured Credentials: Credentials In Files", "Credential Access"),
    "alt_auth": ("T1550", "Use Alternate Authentication Material", "Lateral Movement"),
    "weaken_enc": ("T1600", "Weaken Encryption", "Defense Evasion"),
    "file_dir_disc": ("T1083", "File and Directory Discovery", "Discovery"),
    "data_local": ("T1005", "Data from Local System", "Collection"),
    "supply_chain": ("T1195.002", "Compromise Software Supply Chain", "Initial Access"),
    "phishing_redirect": ("T1204", "User Execution", "Execution"),
    "proxy_ssrf": ("T1090", "Proxy / Internal Proxy", "Command and Control"),
    "exfil_web": ("T1567", "Exfiltration Over Web Service", "Exfiltration"),
    "app_layer_proto": ("T1071", "Application Layer Protocol", "Command and Control"),
    "gather_victim": ("T1592", "Gather Victim Host Information", "Reconnaissance"),
}

# (regex sobre el texto normalizado) -> clave de técnica. Orden: primero lo más específico.
_RULES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"sql[\s_-]*inj|sqli|nosql[\s_-]*inj"), "exploit_public"),
    (re.compile(r"command[\s_-]*inj|os[\s_-]*command|rce|remote[\s_-]*code|code[\s_-]*exec|shell[\s_-]*inj|"
                r"os\.system|subprocess|popen|exec\(|eval\(|deserial|pickle|unserialize|ssti|template[\s_-]*inj"),
     "cmd_scripting"),
    (re.compile(r"xss|cross[\s_-]*site[\s_-]*script|innerhtml|dom[\s_-]*based"), "js_exec"),
    (re.compile(r"ssrf|server[\s_-]*side[\s_-]*request"), "proxy_ssrf"),
    (re.compile(r"idor|bola|broken[\s_-]*(object[\s_-]*level[\s_-]*)?access|broken[\s_-]*access|"
                r"missing[\s_-]*authoriz|privilege[\s_-]*escal|forced[\s_-]*brows"), "exploit_public"),
    (re.compile(r"auth[\s_-]*bypass|broken[\s_-]*auth|weak[\s_-]*auth|default[\s_-]*cred|"
                r"cred[\s_-]*stuff|brute"), "valid_accounts"),
    (re.compile(r"jwt|token[\s_-]*(forg|reuse|leak)|session[\s_-]*fix|session[\s_-]*hijack"), "alt_auth"),
    (re.compile(r"hardcoded|exposed[\s_-]*(secret|cred|key)|api[\s_-]*key|secret[\s_-]*in|\.env|"
                r"password[\s_-]*in"), "creds_in_files"),
    (re.compile(r"weak[\s_-]*hash|md5|sha1|weak[\s_-]*(crypto|cipher|encrypt)|ecb|insecure[\s_-]*random"),
     "weaken_enc"),
    (re.compile(r"path[\s_-]*traversal|lfi|local[\s_-]*file|directory[\s_-]*traversal|zip[\s_-]*slip|"
                r"arbitrary[\s_-]*file[\s_-]*read"), "file_dir_disc"),
    (re.compile(r"xxe|xml[\s_-]*external|sensitive[\s_-]*data|info[\s_-]*(leak|disclos)|pii|data[\s_-]*expos"),
     "data_local"),
    (re.compile(r"open[\s_-]*redirect|csrf|cross[\s_-]*site[\s_-]*request[\s_-]*forg"), "phishing_redirect"),
    (re.compile(r"typosquat|supply[\s_-]*chain|dependency[\s_-]*confusion|malicious[\s_-]*(pkg|package|dep)"),
     "supply_chain"),
    (re.compile(r"known[\s_-]*vuln|outdated|vulnerable[\s_-]*dep|cve-\d"), "exploit_public"),
    (re.compile(r"exfil|data[\s_-]*exfiltr"), "exfil_web"),
    (re.compile(r"recon|fingerprint|enumerat|subdomain|port[\s_-]*scan"), "gather_victim"),
]


def technique_for(*text_parts: str) -> dict | None:
    """Devuelve {id, name, tactic} de la técnica ATT&CK más adecuada para el texto dado, o None."""
    blob = " ".join(p for p in text_parts if p).lower()
    if not blob.strip():
        return None
    for rx, key in _RULES:
        if rx.search(blob):
            tid, name, tactic = _T[key]
            return {"id": tid, "name": name, "tactic": tactic}
    return None


# ---------------------------------------------------------------- mapeo SEMÁNTICO (embeddings)
# Cubre lo que el regex NO conoce: embebe el texto del hallazgo y lo compara contra las ~697 técnicas
# ATT&CK (catálogo STIX de MITRE en intel/attack_catalog.json). Reusa el mismo fastembed de la memoria.
import json as _json
from pathlib import Path as _Path

_ROOT = _Path(__file__).resolve().parents[1]
_CATALOG_FILE = _ROOT / "intel" / "attack_catalog.json"
_EMB_CACHE_DIR = _ROOT / "data" / "intel_cache"

_catalog = None
_emb = None   # (matrix normalizada (n,d) | None, catalog)


def _load_catalog() -> list:
    global _catalog
    if _catalog is None:
        try:
            _catalog = _json.loads(_CATALOG_FILE.read_text(encoding="utf-8")).get("techniques", [])
        except Exception:
            _catalog = []
    return _catalog


def _tactic_str(tactics) -> str:
    return ", ".join((t or "").replace("-", " ").title() for t in (tactics or [])) or ""


def _get_embeddings():
    """(matrix (n,d) normalizada o None, catalog). Lazy + cache en disco por conteo (invalida si cambia)."""
    global _emb
    if _emb is not None:
        return _emb
    cat = _load_catalog()
    if not cat:
        _emb = (None, [])
        return _emb
    try:
        import numpy as np
        from memory import vector_store as vs
        if not vs.available():
            _emb = (None, cat)
            return _emb
        cache = _EMB_CACHE_DIR / f"attack_emb_{len(cat)}.npy"
        mat = None
        if cache.exists():
            try:
                mat = np.load(cache)
                if mat.shape[0] != len(cat):
                    mat = None
            except Exception:
                mat = None
        if mat is None:
            texts = [f"{t.get('id')} {t.get('name')}. {t.get('desc', '')}" for t in cat]
            mat = vs.embed(texts)                      # (n,d) L2-normalizada
            try:
                cache.parent.mkdir(parents=True, exist_ok=True)
                np.save(cache, mat)
            except Exception:
                pass
        _emb = (mat, cat)
    except Exception:
        _emb = (None, cat)
    return _emb


def map_semantic(text: str, top_k: int = 3, min_score: float = 0.30) -> list[dict]:
    """Top-k técnicas ATT&CK por similitud SEMÁNTICA del texto. [] si no hay backend/catálogo.
    Devuelve [{id, name, tactic, score}]. score = coseno (0-1)."""
    text = (text or "").strip()
    if not text:
        return []
    mat, cat = _get_embeddings()
    if mat is None or not len(cat):
        return []
    try:
        import numpy as np
        from memory import vector_store as vs
        q = vs.embed([text])                            # (1,d) normalizado
        sims = mat @ q[0]                               # coseno (ambos normalizados)
        out = []
        for i in np.argsort(-sims)[:max(1, top_k)]:
            sc = float(sims[int(i)])
            if sc < min_score:
                continue
            t = cat[int(i)]
            out.append({"id": t["id"], "name": t["name"],
                        "tactic": _tactic_str(t.get("tactics")), "score": round(sc, 3)})
        return out
    except Exception:
        return []


def map_finding(vuln_class: str = "", category: str = "", title: str = "") -> dict | None:
    """Mapea un finding a una técnica ATT&CK. 1) REGEX determinístico (alta precisión para clases
    conocidas); 2) si no matchea, SEMÁNTICO (cubre lo novedoso/ambiguo). None si nada supera el umbral."""
    m = technique_for(vuln_class or "", category or "", title or "")
    if m:
        return {**m, "source": "regex", "confidence": "high"}
    text = " ".join(p for p in (vuln_class, category, title) if p).strip()
    sem = map_semantic(text, top_k=1)
    if sem:
        s = sem[0]
        conf = "high" if s["score"] >= 0.55 else "medium" if s["score"] >= 0.42 else "low"
        return {"id": s["id"], "name": s["name"], "tactic": s["tactic"],
                "source": "semantic", "score": s["score"], "confidence": conf}
    return None
