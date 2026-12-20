"""collect.py — Datos del INFORME DE CAMPAÑA (engagement): hallazgos + recibos + alcance + actividad.

Funcion PURA de datos (sin FastAPI): `collect_report(internal, visible, user)` devuelve un dict con un
contrato FIJO (todas las claves siempre presentes). TODO texto que sale de aca ya paso por `_scrub()`:
  1) `security.firewall.detokenize` — repone las identidades que la IA vio tokenizadas (PERSON_001,
     user_001@example.invalid…), igual que `_detokenize_finding` de /api/findings;
  2) redaccion PROPIA de secretos — los recibos los graba el agente con `record_flow` y NO pasan por el
     firewall: pueden traer cookies de sesion, Authorization, JWT o la clave de prueba de la RoE que el
     agente tipeo. Se conserva lo que es EVIDENCIA: nombres de cookie, atributos de Set-Cookie (hay
     hallazgos sobre flags HttpOnly/Secure/SameSite) y el esquema de Authorization.
La RoE se lee con `public_dict()`; las credenciales NUNCA salen (solo su cantidad). Sin costos: es un
informe para el cliente. El HTML lo arma reporting/render.py (que escapa todo).
"""
from __future__ import annotations

import hashlib
import re
import time
from collections import Counter
from typing import Any
from urllib.parse import quote, quote_plus

from memory import store
from roe import store as roe_store

BRAND = "morochoAi"
SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUSES = ("open", "fixed", "inconclusive")
MAX_FINDINGS = 5000
MAX_FLOWS = 2000
MAX_SURFACE = 60
R = "[REDACTED]"

# ----------------------------------------------------------------------------- redaccion de secretos
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://[^/\s:@\"'<>]+):([^@\s/\"'<>]+)@")
_AUTH = re.compile(r"(?i)(?<![\w-])((?:proxy-)?authorization)([\"']?\s*:\s*[\"']?)([^\"'\r\n]+)")
_AUTH_SCHEMES = frozenset({"basic", "bearer", "digest", "token", "negotiate", "ntlm", "hoba", "mutual",
                           "dpop", "hmac", "apikey", "aws4-hmac-sha256"})
_SET_COOKIE = re.compile(r"(?i)(?<![\w-])(set-cookie)([\"']?\s*:\s*[\"']?)([^\"'\r\n]+)")
_COOKIE = re.compile(r"(?i)(?<![\w-])(cookie)([\"']?\s*:\s*[\"']?)([^\"'\r\n]+)")
_TOKEN_HDR = re.compile(r"(?i)(?<![\w-])((?:x-)?(?:api-?key|auth-?token|access-?token|session-?token|"
                        r"csrf-?token|xsrf-?token|amz-security-token|goog-api-key|functions-key))"
                        r"([\"']?\s*:\s*[\"']?)(?!\[REDACTED)([^\s\"'<>,;]{4,})")
_CURL_USER = re.compile(r"(?i)((?:^|\s)(?:-u|--user|--proxy-user)\s+)([\"']?)([^:\s\"']+):([^\s\"']+)\2")
_CURL_COOKIE = re.compile(r"(?i)((?:^|\s)(?:-b|--cookie)\s+)(?:([\"'])([^\"'\r\n]+)\2|([^\s\"']+))")
_BEARER = re.compile(r"(?i)\b(bearer\s+)(?!\[REDACTED)([A-Za-z0-9._~+/=\-]{8,})")
_SECRET_FIELDS = (r"password|passwd|passphrase|pwd|secret|client_secret|token|access_token|refresh_token|"
                  r"id_token|auth_token|session_token|api_key|apikey|private_key|"
                  r"session|sessionid|session_id|phpsessid|jsessionid")
# Nombre de clave secreta, con prefijo opcional estilo variable de entorno (DB_PASSWORD, MYSQL_ROOT_PASSWORD,
# API_TOKEN, user_password). El campo tiene que CERRAR el nombre: `token_type` o `mytoken` no matchean.
_KEY = r"(?:[a-z0-9]+_)*(?:" + _SECRET_FIELDS + r")"
# Valor: entre comillas (se tapa entero aunque tenga espacios) o una tira sin separadores que no arranque
# con `[`, `{` o `(` (no rompe objetos JSON anidados ni re-tapa un [REDACTED] previo).
_VAL = r"(\"(?:[^\"\\\r\n]|\\.)*\"|'[^'\r\n]*'|[^\s\"'&,;}<>\]\)\[{(][^\s\"'&,;}<>\]\)]*)"
# 1) clave=valor en cualquier lado: query string, form, shell/env (`export API_TOKEN=x`).
_KV_EQ = re.compile(r"(?i)(?<![\w-])(" + _KEY + r"[ \t]*=[ \t]*)(?!=)" + _VAL)
# 2) JSON / dict con la clave ENTRE COMILLAS: "password":"x", 'client_secret': 'x'.
_KV_JSON = re.compile(r"(?i)([\"'])(" + _KEY + r")\1([ \t]*:[ \t]*)" + _VAL)
# 3) YAML / config: clave SIN comillas solo al INICIO de linea y con espacio despues de ':'
#    (`password: hunter22`), valor hasta fin de linea. Refs del grafo (`token:reset`, sin espacio) y prosa
#    a mitad de frase ("el token: expira en 24 h") NO matchean.
_KV_YAML = re.compile(r"(?im)^([ \t]*(?:-[ \t]+)?" + _KEY + r":[ \t]+)(\"(?:[^\"\\\r\n]|\\.)*\"|'[^'\r\n]*'|[^\r\n]+)")
_COOKIE_ATTRS = frozenset({"path", "domain", "expires", "max-age", "secure", "httponly", "samesite",
                           "priority", "partitioned", "version", "comment"})


def _mask_cookie_pairs(value: str, set_cookie: bool = False) -> str:
    """`a=1; b=2` -> `a=[REDACTED]; b=[REDACTED]`. En Set-Cookie SOLO el primer par es la cookie: los
    atributos (Path, Domain, Expires, HttpOnly, Secure, SameSite…) se conservan tal cual (son evidencia)."""
    out = []
    for i, part in enumerate(value.split(";")):
        name, eq, val = part.partition("=")
        if not eq or (set_cookie and i > 0) or (set_cookie and name.strip().lower() in _COOKIE_ATTRS):
            out.append(part)
            continue
        if not val.strip() or val.strip().startswith("[REDACTED"):
            out.append(part)
            continue
        out.append(f"{name}={R}")
    return ";".join(out)


def _mask_kv_value(v: str) -> str:
    """Tapa el VALOR de un par clave/valor conservando sus comillas; lo ya redactado queda igual."""
    q = v[0] if len(v) >= 2 and v[0] in "\"'" and v[-1] == v[0] else ""
    inner = v[1:-1] if q else v
    if not inner.strip() or inner.lstrip().startswith("[REDACTED"):
        return v
    return f"{q}{R}{q}"


def _mask_auth(m: re.Match) -> str:
    """Authorization: conserva el ESQUEMA (Bearer/Basic/…) y tapa la credencial."""
    value = m.group(3)
    scheme, sp, rest = value.partition(" ")
    if scheme.strip().lower() in _AUTH_SCHEMES and sp:
        cred = rest.lstrip()
        masked = cred if cred.startswith("[REDACTED") else R
        return f"{m.group(1)}{m.group(2)}{scheme} {masked}"
    if value.lstrip().startswith("[REDACTED"):
        return m.group(0)
    return f"{m.group(1)}{m.group(2)}{R}"


def _secret_value_patterns():
    """Patrones de VALOR de secretos del firewall (JWT/clave privada/AWS/hash/connection string), sin la
    parte de PII ni el vault: son regex puras. Import defensivo (si cambia el modulo, seguimos)."""
    try:
        from security import classify
        return [(rx, cat) for rx, cat in classify.VALUE_PATTERNS if cat in classify.SECRET_CATEGORIES]
    except Exception:
        return []


_FW_SECRET_PATTERNS = _secret_value_patterns()


def roe_passwords(roe) -> list[str]:
    """Claves de las credenciales de prueba de la RoE (uso INTERNO: solo para taparlas en el informe)."""
    if roe is None:
        return []
    try:
        creds = roe.to_dict().get("credentials") or []
    except Exception:
        return []
    return [str(c.get("password") or "") for c in creds if len(str(c.get("password") or "")) >= 4]


def redact_secrets(text: str, passwords: list[str] | tuple[str, ...] = ()) -> str:
    """Redaccion de secretos para una superficie de SALIDA (informe). Determinista, solo regex."""
    if not text:
        return text or ""
    out = text
    # 1) claves de prueba de la RoE (literal + urlencoded), antes que cualquier patron las deforme
    for pw in sorted({p for p in passwords if p and len(p) >= 4}, key=len, reverse=True):
        for v in {pw, quote(pw, safe=""), quote_plus(pw)}:
            out = out.replace(v, "[REDACTED:roe]")
    # 2) JWT en cualquier lado (antes que Authorization/Cookie, asi queda el rotulo)
    out = _JWT.sub("[REDACTED:jwt]", out)
    # 3) secretos con forma clara (clave privada, AWS key, hash de password, connection string)
    for rx, cat in _FW_SECRET_PATTERNS:
        out = rx.sub(f"[REDACTED:{cat.lower()}]", out)
    # 4) user:pass@ en URLs
    out = _URL_USERINFO.sub(lambda m: f"{m.group(1)}:{R}@", out)
    # 5) headers de auth (se conserva el esquema)
    out = _AUTH.sub(_mask_auth, out)
    # 6) cookies: nombres visibles, valores tapados; Set-Cookie conserva atributos
    out = _SET_COOKIE.sub(lambda m: m.group(1) + m.group(2) + _mask_cookie_pairs(m.group(3), True), out)
    out = _COOKIE.sub(lambda m: m.group(1) + m.group(2) + _mask_cookie_pairs(m.group(3)), out)
    # 7) headers con token/api key
    out = _TOKEN_HDR.sub(lambda m: f"{m.group(1)}{m.group(2)}{R}", out)
    # 8) curl -u user:pass / -b 'a=b'
    out = _CURL_USER.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}:{R}{m.group(2)}", out)

    def _curl_cookie(m):
        q, val = (m.group(2) or ""), (m.group(3) if m.group(3) is not None else m.group(4))
        if "=" not in (val or ""):           # -b cookies.txt (archivo de cookie jar): no es un secreto
            return m.group(0)
        return f"{m.group(1)}{q}{_mask_cookie_pairs(val)}{q}"
    out = _CURL_COOKIE.sub(_curl_cookie, out)
    # 9) Bearer suelto y campos/params tipo password|token|secret: JSON con clave entre comillas,
    #    YAML/config al inicio de linea y clave=valor (query, form, env)
    out = _BEARER.sub(lambda m: m.group(1) + R, out)
    out = _KV_JSON.sub(lambda m: m.group(1) + m.group(2) + m.group(1) + m.group(3) + _mask_kv_value(m.group(4)),
                       out)
    out = _KV_YAML.sub(lambda m: m.group(1) + _mask_kv_value(m.group(2)), out)
    out = _KV_EQ.sub(lambda m: m.group(1) + _mask_kv_value(m.group(2)), out)
    return out


def _scrub(text: Any, internal: str, roe) -> str:
    """detokenize (identidades reales para el operador) + redaccion de secretos. Para TODO texto del informe."""
    if text is None:
        return ""
    s = _CTRL.sub("�", str(text))
    if not s:
        return s
    try:
        from security import firewall
        s = firewall.detokenize(s, internal)
    except Exception:
        pass
    return redact_secrets(s, roe_passwords(roe))


# ----------------------------------------------------------------------------- helpers de dominio
def _sev(s: Any) -> str:
    v = str(s or "info").strip().lower()
    return v if v in SEVERITIES else "info"


def _status(s: Any) -> str:
    v = str(s or "open").strip().lower()
    return v if v in STATUSES else "open"


def compliance_level(user: dict) -> str:
    """Igual que /api/compliance: sin planes, el mapeo es siempre completo (OWASP/CWE + PCI/ISO/Ley 25.326)."""
    return "full"


def operator_name(user: dict) -> str:
    """Nombre VISIBLE del perfil (users.user: el que carga el admin o edita POST /api/me/profile; tanto la
    sesion como la API key traen el mismo dict de auth.store.get_user). NUNCA un email: si el nombre
    contiene '@' se devuelve vacio y el pie omite "Preparado por"."""
    name = str((user or {}).get("user") or "").strip()
    return "" if "@" in name else name


# White-label (informe SIN la marca morochoAi): ya no depende de un plan. Se activa en config.json →
# "report": {"whitelabel": true}. WHITELABEL distinto de None pisa la config (lo usan los tests).
WHITELABEL: bool | None = None


def _whitelabel(user: dict) -> bool:
    if WHITELABEL is not None:
        return bool(WHITELABEL)
    try:
        import json
        from pathlib import Path
        cfg = json.loads((Path(__file__).resolve().parents[1] / "config.json").read_text(encoding="utf-8"))
        return bool((cfg.get("report") or {}).get("whitelabel", False))
    except Exception:
        return False


def _split_severity_basis(evidence: str) -> tuple[str, str]:
    """record_finding agrega al final de evidence '— Severidad (<fuente>): <SEV> — <criterio>'. Lo separa."""
    idx = evidence.rfind("— Severidad (")
    if idx < 0:
        return evidence.strip(), ""
    return evidence[:idx].rstrip(), evidence[idx + 2:].strip()


def _mitre(vuln_class: str, title: str) -> dict | None:
    try:
        from intel import attack
        m = attack.map_finding(vuln_class=vuln_class or "", title=title or "")
    except Exception:
        m = None
    if not m:
        return None
    return {"id": m.get("id", ""), "name": m.get("name", ""), "tactic": m.get("tactic", "")}


def _compliance(level: str, f: dict) -> dict | None:
    if level not in ("owasp", "full"):
        return None
    try:
        from intel import compliance
        m = compliance.map_finding(f["vuln_class"], f["title"], f["reproduce"], f["evidence"])
    except Exception:
        return None
    if level == "owasp":
        return {"owasp": m.get("owasp", ""), "cwe": list(m.get("cwe") or [])}
    return {"owasp": m.get("owasp", ""), "cwe": list(m.get("cwe") or []), "pci": m.get("pci", ""),
            "iso": m.get("iso", ""), "ley": bool(m.get("ley")), "ley_note": m.get("ley_note", "")}


def _cap(text: str, orig_len: int, max_body: int) -> tuple[str, int]:
    """Recorta a max_body chars. Devuelve (texto, chars omitidos aprox. respecto del original)."""
    n = max(int(orig_len or 0), len(text))
    if n <= max_body:
        return text, 0
    return text[:max_body], n - max_body


def _receipt(fl: dict, internal: str, roe, max_body: int) -> dict[str, Any]:
    req, req_om = _cap(_scrub(fl.get("request"), internal, roe), fl.get("request_len") or 0, max_body)
    res, res_om = _cap(_scrub(fl.get("response"), internal, roe), fl.get("response_len") or 0, max_body)
    return {"id": int(fl["id"]), "ts": fl.get("ts"), "method": _scrub(fl.get("method"), internal, roe)[:16],
            "url": _scrub(fl.get("url"), internal, roe), "status": int(fl.get("status") or 0),
            "request": req, "response": res, "request_omitted": req_om, "response_omitted": res_om}


def _stability(roe_pub: dict) -> list[dict[str, str]]:
    st = roe_pub.get("stability") or {}
    out = [{"label": "Tasa máxima de solicitudes", "value": f"{st.get('max_rps', '—')} solicitudes/s"},
           {"label": "Concurrencia máxima", "value": f"{st.get('max_concurrency', '—')} conexiones"},
           {"label": "Pruebas de estrés o carga", "value": "Prohibidas" if st.get("no_stress", True)
            else "Permitidas"},
           {"label": "Escrituras en producción", "value": "Prohibidas" if st.get("no_prod_writes", True)
            else "Permitidas"}]
    if st.get("quiet_hours"):
        out.append({"label": "Ventana horaria autorizada", "value": str(st["quiet_hours"])})
    return out


def _chains(internal: str, scrub) -> list[dict[str, Any]]:
    """Cadenas del grafo (graph.summary). Normaliza a {title, steps[]} y descarta las que son la COLA de
    otra mas larga (el BFS desde cualquier nodo devuelve tambien los sub-caminos)."""
    try:
        from graph import store as gstore
        raw = gstore.summary(internal).get("chains") or []
    except Exception:
        return []
    seqs = []
    for p in raw:
        nodes = tuple(scrub(s.get("node", "")) for s in (p or []))
        rels = [scrub(s.get("relation", "")) for s in (p or [])]
        if len(nodes) >= 2:
            seqs.append((nodes, rels))
    keep = []
    for nodes, rels in seqs:
        if any(len(o) > len(nodes) and o[-len(nodes):] == nodes for o, _ in seqs):
            continue
        steps = [nodes[0]] + [f"{rels[i] or 'lleva a'} → {nodes[i]}" for i in range(1, len(nodes))]
        keep.append({"title": f"{nodes[0]} → {nodes[-1]}", "steps": steps})
    return keep


def _surface(internal: str, scrub) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"tech": [], "endpoint": [], "auth": [], "surface": []}
    try:
        rows = store.get_recon(internal, limit=4000)
    except Exception:
        rows = []
    for r in rows:
        kind = (r.get("kind") or "").lower()
        if kind not in out or len(out[kind]) >= MAX_SURFACE:
            continue
        key, val = scrub(r.get("key") or ""), scrub(r.get("value") or "")
        if len(val) > 240:
            val = val[:240] + "…"
        out[kind].append(f"{key}: {val}" if val and val != key else key)
    return out


# ----------------------------------------------------------------------------- API
def collect_report(internal: str, visible: str, user: dict | None, *, max_body: int = 12000) -> dict[str, Any]:
    """Junta TODO lo del engagement `internal` (clave scopeada u{id}-…) para el informe. Contrato:

    meta{engagement, client, authorized_by, operator, generated_at, period{start,end}, product, report_id}
    scope{in[{kind,value}], out[], forbidden[{id,label}], stability[{label,value}], extra_rules,
          credentials_count, audit_recs[{asset,kind,note}]}
    summary{total, by_severity{5}, by_status{open,fixed,inconclusive}, with_receipts, receipts_total,
            assets, worst}
    findings[{ref, id, severity, vuln_class, title, asset, status, ts, retested_ts, retest_note,
              reproduce, fix, evidence, severity_basis, mitre, compliance, receipts[...]}]
    loose_receipts[...], chains[{title, steps[]}], surface{tech, endpoint, auth, surface},
    activity{jobs, by_status, duration_ms, steps[...]}, compliance_level
    """
    user = dict(user or {})
    max_body = max(256, int(max_body or 12000))
    now = time.time()
    roe = roe_store.get(internal) if roe_store.exists(internal) else None   # get_or_default CREARIA un archivo

    def S(x: Any) -> str:
        return _scrub(x, internal, roe)

    level = compliance_level(user)

    # ---- findings ----
    rows = store.list_findings(internal, limit=MAX_FINDINGS)
    rows.sort(key=lambda f: (SEVERITIES.index(_sev(f.get("severity"))), float(f.get("ts") or 0),
                             int(f.get("id") or 0)))
    existing_ids = {int(f["id"]) for f in rows}

    # ---- recibos (flows) ----
    flows = store.list_flows_full(internal, body_cap=max_body * 2 + 64, limit=MAX_FLOWS)
    by_finding: dict[int, list[dict]] = {}
    loose: list[dict] = []
    for fl in flows:
        fid = int(fl.get("finding_id") or 0)
        rc = _receipt(fl, internal, roe, max_body)
        if fid and fid in existing_ids:
            by_finding.setdefault(fid, []).append(rc)
        else:
            loose.append(rc)

    findings: list[dict[str, Any]] = []
    for i, f in enumerate(rows, 1):
        evidence, basis = _split_severity_basis(S(f.get("evidence")))
        item = {
            "ref": f"F-{i:03d}", "id": int(f["id"]), "severity": _sev(f.get("severity")),
            "vuln_class": S(f.get("vuln_class")), "title": S(f.get("title")), "asset": S(f.get("asset")),
            "status": _status(f.get("status")), "ts": f.get("ts"), "retested_ts": f.get("retested_ts"),
            "retest_note": S(f.get("retest_note")), "reproduce": S(f.get("reproduce")),
            "fix": S(f.get("fix")), "evidence": evidence, "severity_basis": basis,
        }
        item["mitre"] = _mitre(item["vuln_class"], item["title"])
        item["compliance"] = _compliance(level, item)
        item["receipts"] = by_finding.get(int(f["id"]), [])
        findings.append(item)

    # ---- resumen ----
    by_sev = {s: 0 for s in SEVERITIES}
    by_status = {s: 0 for s in STATUSES}
    for f in findings:
        by_sev[f["severity"]] += 1
        by_status[f["status"]] += 1
    not_fixed = [f["severity"] for f in findings if f["status"] != "fixed"]
    worst = next((s for s in SEVERITIES if s in not_fixed), None)
    summary = {"total": len(findings), "by_severity": by_sev, "by_status": by_status,
               "with_receipts": sum(1 for f in findings if f["receipts"]),
               "receipts_total": sum(len(f["receipts"]) for f in findings),
               "assets": len({f["asset"].strip().lower() for f in findings if f["asset"].strip()}),
               "worst": worst}

    # ---- alcance (RoE publica; credenciales solo como cantidad) ----
    scope: dict[str, Any] = {"in": [], "out": [], "forbidden": [], "stability": [], "extra_rules": "",
                             "credentials_count": 0, "audit_recs": []}
    client = authorized_by = ""
    if roe is not None:
        pub = roe.public_dict()
        try:
            from roe.model import categories_catalog
            labels = {c["id"]: c.get("label", c["id"]) for c in categories_catalog()}
        except Exception:
            labels = {}
        client, authorized_by = S(pub.get("client")), S(pub.get("authorized_by"))
        scope = {
            "in": [{"kind": S(x.get("kind")), "value": S(x.get("value"))} for x in pub.get("scope_in") or []],
            "out": [S(x) for x in pub.get("scope_out") or []],
            "forbidden": [{"id": str(x), "label": labels.get(str(x), str(x))} for x in pub.get("forbidden") or []],
            "stability": _stability(pub),
            "extra_rules": S(pub.get("extra_rules")),
            "credentials_count": len(pub.get("credentials") or []),
            "audit_recs": [{"asset": S(a.get("asset")), "kind": S(a.get("kind")), "note": S(a.get("note"))}
                           for a in pub.get("audit_recs") or []],
        }

    # ---- actividad (sin costos) ----
    jobs = store.list_jobs_detail(internal)
    try:
        steps_raw = store.plan_list(internal, limit=1000)
    except Exception:
        steps_raw = []
    steps = [{"intent": S(s.get("intent")), "target": S(s.get("target")), "agent": S(s.get("agent")),
              "status": str(s.get("status") or ""), "result": S(s.get("result"))[:1200],
              "worker": S(s.get("worker")), "started_ts": s.get("started_ts"), "ended_ts": s.get("ended_ts"),
              "created_by": str(s.get("created_by") or "")} for s in steps_raw]
    activity = {"jobs": len(jobs), "by_status": dict(Counter(str(j.get("status") or "") for j in jobs)),
                "duration_ms": sum(int(j.get("duration_ms") or 0) for j in jobs), "steps": steps}

    # ---- periodo: min/max de jobs, findings, flows y plan_steps ----
    stamps: list[float] = []
    for j in jobs:
        if j.get("ts"):
            stamps.append(float(j["ts"]))
            stamps.append(float(j["ts"]) + int(j.get("duration_ms") or 0) / 1000.0)
    stamps += [float(f["ts"]) for f in rows if f.get("ts")]
    stamps += [float(fl["ts"]) for fl in flows if fl.get("ts")]
    for s in steps_raw:
        stamps += [float(s[k]) for k in ("ts", "started_ts", "ended_ts") if s.get(k)]
    period = {"start": min(stamps) if stamps else None, "end": max(stamps) if stamps else None}

    rid_src = "|".join([",".join(str(i) for i in sorted(existing_ids)),
                        ",".join(str(int(fl["id"])) for fl in flows), repr(now)])
    meta = {"engagement": visible, "client": client, "authorized_by": authorized_by,
            "operator": operator_name(user), "generated_at": now, "period": period,
            "product": None if _whitelabel(user) else BRAND,
            "report_id": hashlib.sha256(rid_src.encode("utf-8")).hexdigest()[:12]}

    return {"meta": meta, "scope": scope, "summary": summary, "findings": findings,
            "loose_receipts": loose, "chains": _chains(internal, S), "surface": _surface(internal, S),
            "activity": activity, "compliance_level": level}
