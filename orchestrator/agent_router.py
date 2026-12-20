#!/usr/bin/env python3
"""CyberWar agent router (RAG ligero) — cargá SOLO los agentes relevantes, no todos.

Problema: leer los ~40 agentes en contexto quema tokens. Solución: indexar el frontmatter
(name + description + triggers) de cada agente y, dada una pista (query libre / tech / servicio),
devolver los top-k agentes a cargar. El orquestador entonces hace Task únicamente sobre esos.

Scoring: solapamiento de tokens ponderado (triggers > description), con boost por tech/servicio.
Semántico opcional via tools/vector_store.py (fastembed) si está disponible — si no, keyword-only
(stdlib puro, funciona en cualquier máquina el día del evento).

Uso:
  python3 tools/agent_router.py index                       # (re)construye knowledge/agent_index.json
  python3 tools/agent_router.py route --query "login con error de sql, param id" --k 3
  python3 tools/agent_router.py route --tech "php,mysql" --service http --k 4
  python3 tools/agent_router.py list
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AGENTS_DIR = ROOT / "agents"
INDEX = ROOT / "knowledge" / "agent_index.json"

STOP = set("the a an and or of to in on for with by is are be this that it as at from your you "
           "el la los las un una y o de a en con por para que se su es son the agent specialist "
           "uses use using finds proves apply when whenever before after into via".split())

# señales fuertes → clase (boost determinista para pistas típicas de CTF)
SIGNAL_BOOST = {
    "sqli-agent": ["sql", "sqli", "union", "sqlmap", "mysql", "postgres", "mssql", "sqlite",
                   "error de sql", "syntax", "quote", "injection sql", "boolean", "time-based", "dump"],
    "nosqli-agent": ["nosql", "mongo", "mongodb", "$ne", "$gt", "$where", "json injection"],
    "ssti-agent": ["ssti", "template", "jinja", "twig", "freemarker", "handlebars", "{{", "${", "render"],
    "rce-cmdi-agent": ["rce", "command injection", "cmdi", "os command", "shell", "exec", "system(",
                       "ping", "backtick", ";id", "|id", "eval", "pickle rce",
                       "ejecucion de comandos", "ejecucion remota", "inyeccion de comandos", "comando os"],
    "lfi-traversal-agent": ["lfi", "rfi", "path traversal", "../", "directory traversal", "file=",
                            "include", "read file", "arbitrary file read", "/etc/passwd", "page=",
                            "leer archivo", "lectura de archivo", "ruta", "traversal de ruta"],
    "xxe-agent": ["xxe", "xml", "external entity", "doctype", "soap", "svg xml", "docx"],
    "deserialization-agent": ["deserialization", "deserialize", "unserialize", "pickle", "ysoserial",
                              "java serialized", "php object injection", "__wakeup", "gadget"],
    "jwt-auth-agent": ["jwt", "json web token", "alg none", "hs256", "rs256", "token forgery",
                       "kid", "signature", "auth bypass token", "session token"],
    "xss-agent": ["xss", "cross-site scripting", "reflected", "stored", "dom", "script", "onerror", "alert"],
    "ssrf-agent": ["ssrf", "server-side request forgery", "url=", "fetch", "webhook", "169.254", "metadata"],
    "idor-agent": ["idor", "bola", "object id", "authorization", "ownership", "tenant", "user id"],
    "upload-agent": ["upload", "file upload", "multipart", "extension bypass", "magic bytes", "webshell",
                     "subida", "subir", "subida de archivos", "carga de archivos", "adjuntar"],
    "open-redirect-agent": ["open redirect", "redirect", "returnurl", "next=", "url= redirect", "302"],
    "crypto-agent": ["crypto", "weak", "predictable", "ecb", "padding oracle", "hash", "token entropy",
                     "insecure random", "guessable"],
    "csrf-agent": ["csrf", "cross-site request forgery", "samesite", "anti-forgery token", "state change"],
    "graphql-agent": ["graphql", "introspection", "query {", "mutation", "__schema", "apollo"],
    "auth-agent": ["auth", "login", "authentication", "password reset", "2fa", "mfa", "session",
                   "inicio de sesion", "contrasena", "contraseña", "registro", "autenticacion", "sesion"],
    "businesslogic-agent": ["business logic", "race", "coupon", "price", "quantity", "workflow", "state machine"],
    "secrets-agent": ["secret", "api key", "token leak", "hardcoded", "credentials", ".env", "config leak"],
    "api-agent": ["api", "rest", "json", "endpoint", "swagger", "openapi", "mass assignment"],
    # --- dominios "de otras cosas" (con sinonimos en español) ---
    "takeover-agent": ["subdomain takeover", "takeover", "cname", "dangling", "colgando", "sin reclamar",
                       "unclaimed", "ns takeover", "github pages", "s3 bucket takeover", "subdominio",
                       "toma de subdominio", "apunta a un bucket"],
    "cloud-agent": ["cloud", "s3", "bucket", "iam", "metadata", "169.254", "gcp", "azure", "aws", "ec2",
                    "lambda", "credenciales iam", "instance metadata", "sts", "assume role"],
    "cicd-agent": ["ci/cd", "cicd", "github actions", "gitlab ci", "pipeline", "workflow injection",
                   "runner", "secrets ci", "jenkins", "supply", "actions"],
    "web3-auditor": ["smart contract", "solidity", "reentrancy", "erc20", "erc721", "approval",
                     "web3", "evm", "foundry", "contrato inteligente", "reentrada", "onchain", "defi"],
    "llm-agent": ["prompt injection", "jailbreak", "llm", "chatbot", "system prompt leak",
                  "rag poisoning", "inyeccion de prompt", "modelo de lenguaje", "ia generativa"],
    "automation-agent": ["fabricar herramienta", "crear tool", "forjar", "automatizar", "script",
                         "bucle repetido", "pasos repetidos", "flujo multipaso", "reutilizable",
                         "arsenal", "forge", "herramienta de github", "instalar tool", "optimizar pasos",
                         "deduplicar", "muchos pasos", "lo hago seguido", "convertir en tool",
                         "automatizacion", "reutilizar", "wrapper"],
    # --- clases modernas de alto valor (agentes nuevos) ---
    "race-condition-agent": ["race condition", "race", "toctou", "double spend", "double-spend",
                             "coupon reuse", "gift card", "one-time", "otp reuse", "limit overrun",
                             "concurrent", "parallel request", "condicion de carrera", "reutilizar cupon",
                             "gastar dos veces", "limite", "carrera"],
    "request-smuggling-agent": ["request smuggling", "smuggling", "desync", "cl.te", "te.cl", "te.te",
                                "http/2 downgrade", "h2 downgrade", "transfer-encoding", "content-length",
                                "contrabando de peticiones", "front-end back-end", "proxy", "cdn"],
    "cache-poisoning-agent": ["cache poisoning", "web cache", "cache deception", "unkeyed", "x-forwarded-host",
                              "cf-cache", "varnish", "fastly", "envenenamiento de cache", "envenenar cache"],
    "cors-agent": ["cors", "access-control-allow-origin", "acao", "allow-credentials", "cross-origin",
                   "origin reflection", "null origin", "cors mal configurado", "cruce de origen"],
    "prototype-pollution-agent": ["prototype pollution", "__proto__", "constructor.prototype", "proto",
                                  "lodash merge", "deep merge", "polucion de prototipo",
                                  "contaminacion de prototipo"],
    "api-spec-agent": ["openapi", "swagger", "api-docs", "openapi.json", "swagger.json",
                       "especificacion api", "documentacion api", "api spec", "endpoints spec", "spec de api"],
    "cve-intel-agent": ["cve", "epss", "kev", "cisa kev", "cvss", "priorizar", "priorizacion",
                        "dependencia vulnerable", "known vulnerability", "vulnerabilidad conocida",
                        "outdated dependency", "triage cve", "att&ck", "mitre"],
    # --- razonamiento / meta (estaban SUB-seleccionados: sin signals casi nunca entraban al roster) ---
    "lateral-thinking-agent": ["novel", "0-day", "zero day", "creative", "unusual", "chain multiple",
                               "no obvio", "pensamiento lateral", "idea nueva", "vector novedoso",
                               "atacar distinto", "fuera de lo comun", "se me escapa", "explora ideas",
                               "que no se me ocurre", "nuevo enfoque"],
    "correlation-agent": ["correlate", "correlacion", "join signals", "unir senales", "conectar",
                          "patron entre", "cross-reference", "same root cause", "misma causa raiz"],
    "skeptic-agent": ["skeptic", "esceptico", "challenge", "cuestionar", "es real", "falso positivo",
                      "dudar", "verificar impacto", "revisar hallazgo", "segunda opinion"],
    "chain-builder": ["chain", "cadena", "encadenar", "pivot", "escalate", "combine bugs", "combinar",
                      "exploit chain", "escalar impacto", "encadenado"],
}


def tokenize(text: str):
    toks = re.findall(r"[a-z0-9_$/.]+", (text or "").lower())
    return [t for t in toks if t not in STOP and len(t) > 1]


def parse_frontmatter(md: str) -> dict:
    m = re.match(r"^---\s*\n(.*?)\n---", md, re.DOTALL)
    fm = {}
    if not m:
        return fm
    for line in m.group(1).splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            fm[k.strip()] = v.strip()
    return fm


def build_index() -> dict:
    idx = {"agents": []}
    for f in sorted(AGENTS_DIR.glob("*.md")):
        md = f.read_text(encoding="utf-8", errors="replace")
        fm = parse_frontmatter(md)
        name = fm.get("name", f.stem)
        desc = fm.get("description", "")
        triggers = fm.get("triggers", "")
        trig_toks = tokenize(triggers) + SIGNAL_BOOST.get(name, [])
        # keep multiword signals too for phrase matching
        signals = SIGNAL_BOOST.get(name, [])
        idx["agents"].append({
            "name": name, "file": str(f.relative_to(ROOT)), "description": desc,
            "model": fm.get("model", ""),
            "keywords": sorted(set(tokenize(name + " " + desc) + trig_toks)),
            "signals": signals,
        })
    INDEX.parent.mkdir(parents=True, exist_ok=True)
    INDEX.write_text(json.dumps(idx, ensure_ascii=False, indent=2), encoding="utf-8")
    return idx


def load_index() -> dict:
    if not INDEX.exists():
        return build_index()
    try:
        return json.loads(INDEX.read_text(encoding="utf-8"))
    except Exception:
        return build_index()


def score(agent: dict, q_tokens: list, q_text: str) -> float:
    kw = set(agent["keywords"])
    s = 0.0
    for t in q_tokens:
        if t in kw:
            s += 1.0
    # phrase/signal boost (multiword signals present in the raw query)
    for sig in agent.get("signals", []):
        if sig in q_text:
            s += 2.5
    return s


def cmd_index(a):
    idx = build_index()
    print(json.dumps({"ok": True, "indexed": len(idx["agents"]), "path": str(INDEX)}))
    return 0


def cmd_list(a):
    idx = load_index()
    for ag in idx["agents"]:
        print(f"  {ag['name']:<24} {ag['description'][:90]}")
    print(f"\n{len(idx['agents'])} agentes indexados.")
    return 0


def cmd_route(a):
    idx = load_index()
    parts = [a.query or ""]
    if a.tech:
        parts.append(a.tech.replace(",", " "))
    if a.service:
        parts.append(a.service)
    q_text = " ".join(parts).lower()
    q_tokens = tokenize(q_text)

    semantic = {}
    if a.semantic:
        try:
            sys.path.insert(0, str(ROOT))
            from tools import vector_store  # noqa
            # best-effort: if vector_store exposes a simple query over agent descs
            semantic = {}  # (hook para futuro; el keyword scoring ya cubre el caso)
        except Exception:
            semantic = {}

    ranked = []
    for ag in idx["agents"]:
        sc = score(ag, q_tokens, q_text) + semantic.get(ag["name"], 0)
        if sc > 0:
            ranked.append((sc, ag))
    ranked.sort(key=lambda x: x[0], reverse=True)
    top = ranked[: a.k]
    out = [{"agent": ag["name"], "file": ag["file"], "score": round(sc, 1),
            "why": ag["description"][:120]} for sc, ag in top]
    print(json.dumps({
        "ok": True, "query": q_text.strip(),
        "load_these": [o["agent"] for o in out],
        "detail": out,
        "hint": "Cargá SOLO estos agentes con Task; NO leas el resto (ahorra tokens).",
    }, ensure_ascii=False, indent=2))
    return 0


def main():
    p = argparse.ArgumentParser(description="CyberWar agent router (RAG ligero)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("index").set_defaults(fn=cmd_index)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    s = sub.add_parser("route")
    s.add_argument("--query", default=""); s.add_argument("--tech", default="")
    s.add_argument("--service", default=""); s.add_argument("--k", type=int, default=3)
    s.add_argument("--semantic", action="store_true")
    s.set_defaults(fn=cmd_route)
    a = p.parse_args()
    sys.exit(a.fn(a))


if __name__ == "__main__":
    main()
