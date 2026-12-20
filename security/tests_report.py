"""tests_report.py — Fase 3 (informe de campaña): reporting.collect + reporting.render.

Self-contained: DB temporal (memory store + tokenizer/firewall + grafo) y directorio de RoE temporal; no
toca la DB real ni escribe data/.fw_key (clave por env). MITRE solo por regex (sin embeddings).
Corre con: python security/tests_report.py
"""
from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["RTAI_SECRET_KEY"] = "tests-report-key"        # antes de tocar el tokenizer: no escribe .fw_key

from memory import store  # noqa: E402
from security import tokenizer, firewall  # noqa: E402
from roe import store as roe_store  # noqa: E402
from graph import store as gstore  # noqa: E402
from intel import attack  # noqa: E402
from reporting import collect, render  # noqa: E402

_N = {"n": 0, "fail": 0}
EA, EB = "u1-acme", "u2-otro"
ROE_PW = "S3cr3t-Pass!"
SESSION = "abc123SESSIONxyz"
SETCK = "zzz999SETCOOKIE"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMDAyIiwicm9sZSI6InVzZXIifQ.c2lnbmF0dXJlX2FiY2RlZjEyMw"
XSS = "<script>alert(1)</script>"
ATTR = "\"><img src=x onerror=alert(2)>"


def check(name: str, cond: bool, detail: object = "") -> None:
    _N["n"] += 1
    if not cond:
        _N["fail"] += 1
    line = f"  [{'PASS' if cond else 'FAIL'}] {name}"
    if not cond and detail != "":
        line += f"  -> {detail!r}"[:400]
    print(line)


def _setup() -> None:
    tmp = Path(tempfile.mkdtemp())
    db = tmp / "test_report.db"
    store.DB = db
    store._INITED = False
    tokenizer.DB = db
    tokenizer._INITED = False
    tokenizer._FERNET = None
    firewall.DB = db
    gstore._INITED = False
    roe_store.ROE_DIR = tmp / "roe"
    attack.map_semantic = lambda *a, **k: []              # MITRE determinista (regex), sin fastembed
    store.init(force=True)


def _fill() -> dict:
    roe_store.save_dict({
        "engagement": EA, "client": "ACME Corp", "authorized_by": "CISO ACME",
        "scope_in": [{"kind": "domain", "value": "app.acme.example"}], "scope_out": ["billing.acme.example"],
        "credentials": [{"label": "user1", "username": "pentest1", "password": ROE_PW, "notes": "rol user"}],
        "forbidden": ["ddos", "brute_force"],
        "stability": {"max_rps": 8, "max_concurrency": 4, "no_stress": True, "no_prod_writes": True,
                      "quiet_hours": "02:00-06:00 ART"},
        "extra_rules": "No tocar /admin/billing.", "audit_recs": [{"asset": "/api/orders", "kind": "IDOR",
                                                                   "note": "probar ids secuenciales"}]})
    person = tokenizer.token(EA, "PERSON", "Juan Pérez")
    mail = tokenizer.synthetic_email(EA, "victima@acme.example")
    ids = {}
    ids["low"] = store.add_finding(EA, "low", "Information Disclosure", "Versión de nginx expuesta",
                                   "https://app.acme.example/", "curl -sI https://app.acme.example/ devuelve "
                                   "Server: nginx/1.18.0", "Ocultar la versión (server_tokens off).",
                                   "Server: nginx/1.18.0\n\n— Severidad (rubric): LOW — exposición sin explotación")
    ids["crit"] = store.add_finding(EA, "critical", "IDOR / Broken Access Control",
                                    f"IDOR en /api/orders expone pedidos de {person}",
                                    "https://app.acme.example/api/orders/1002",
                                    f'curl -s https://app.acme.example/api/orders/1002 -H "Cookie: session={SESSION}; '
                                    f'theme=dark" devuelve el pedido de {person} ({mail})',
                                    "Validar que el pedido pertenezca al usuario de la sesión.",
                                    f"Respuesta con datos de {person}\n\n— Severidad (rubric): CRITICAL — "
                                    "rúbrica de clase: acceso cruzado demostrado")
    ids["gone"] = store.add_finding(EA, "medium", "CORS", "Hallazgo retirado", "https://app.acme.example/x",
                                    "curl -s -H 'Origin: https://evil.example' https://app.acme.example/x", "fix", "")
    ids["other"] = store.add_finding(EB, "high", "SQLi", "SECRETO-DE-OTRO-ENGAGEMENT", "https://otro.example/",
                                     "curl https://otro.example/?id=1' -> error SQL", "fix", "")
    store.record_flow(EA, "GET", "https://app.acme.example/api/orders/1002?token=QSTOKEN123",
                      f"GET /api/orders/1002 HTTP/1.1\nHost: app.acme.example\nCookie: session={SESSION}; theme=dark\n"
                      f"Authorization: Bearer {JWT}\nX-Api-Key: APIKEY-9876543",
                      f"HTTP/1.1 200 OK\nSet-Cookie: sid={SETCK}; Path=/; HttpOnly; SameSite=Lax\n\n"
                      f'{{"owner":"{person}","email":"{mail}","note":"{XSS}","bio":"{ATTR}"}}', 200, ids["crit"])
    store.record_flow(EA, "POST", "https://app.acme.example/login",
                      f'POST /login HTTP/1.1\nAuthorization: Basic cGVudGVzdDE6eHl6\n\nuser=pentest1&password={ROE_PW}'
                      f'&otro=1\n{{"password":"{ROE_PW}","client_secret":"CSECRET-777"}}',
                      "HTTP/1.1 302 Found\nLocation: /home\n\n" + ("A" * 30000), 302, ids["crit"])
    store.record_flow(EA, "GET", "https://app.acme.example/suelto", "GET /suelto HTTP/1.1", "HTTP/1.1 404", 404, 0)
    store.record_flow(EA, "GET", "https://app.acme.example/x", "GET /x HTTP/1.1", "HTTP/1.1 200", 200, ids["gone"])
    store.record_flow(EB, "GET", "https://otro.example/", "GET / HTTP/1.1", "SECRETO-FLOW-OTRO", 200, ids["other"])
    store.delete_finding(ids["gone"])                    # su flow queda como recibo SUELTO
    store.add_recon(EA, "tech", "nginx", "1.18.0")
    store.add_recon(EA, "endpoint", "/api/orders/{id}", "")
    store.add_recon(EA, "credo", "pentest1", ROE_PW)     # kind no listado: no debe aparecer
    gstore.link(EA, "endpoint:/api/orders", "leaks", "token:reset")
    gstore.link(EA, "token:reset", "grants", "role:admin")
    sid = store.plan_add(EA, "Probar IDOR en /api/orders", agent="idor-agent", target="app.acme.example")
    store.plan_complete(sid, result=f"confirmado con session={SESSION}", status="done")
    store.add_job("job1", EA, "ataque inicial")
    store.update_job_metrics("job1", status="success", duration_ms=120000, cost_usd=9.99)
    return ids


def run() -> bool:
    _setup()
    ids = _fill()
    user = {"id": 1, "user": "Operador Demo", "correo": "op@acme.example", "is_admin": 0}
    d = collect.collect_report(EA, "acme", user, max_body=12000)

    print("== contrato y orden ==")
    for k in ("meta", "scope", "summary", "findings", "loose_receipts", "chains", "surface", "activity",
              "compliance_level"):
        check(f"clave {k} presente", k in d)
    refs = [(f["ref"], f["severity"]) for f in d["findings"]]
    check("orden por severidad + refs F-001..", refs == [("F-001", "critical"), ("F-002", "low")], refs)
    check("report_id 12 hex", bool(re.fullmatch(r"[0-9a-f]{12}", d["meta"]["report_id"])), d["meta"]["report_id"])
    check("operator = nombre visible (no email)", d["meta"]["operator"] == "Operador Demo")
    check("product = marca (sin whitelabel)", d["meta"]["product"] == collect.BRAND)
    check("period con start/end", d["meta"]["period"]["start"] and d["meta"]["period"]["end"])
    check("summary by_severity completo", set(d["summary"]["by_severity"]) == set(collect.SEVERITIES))
    check("worst = critical", d["summary"]["worst"] == "critical")
    check("sin planes -> compliance full", d["compliance_level"] == "full" and
          {"owasp", "cwe", "pci"} <= set(d["findings"][0]["compliance"] or {}), d["findings"][0]["compliance"])

    print("== recibos: asignados, sueltos, aislamiento ==")
    crit = d["findings"][0]
    check("2 recibos atados al crítico", len(crit["receipts"]) == 2, len(crit["receipts"]))
    check("summary with_receipts/receipts_total", d["summary"]["with_receipts"] == 1
          and d["summary"]["receipts_total"] == 2, d["summary"])
    loose_urls = sorted(r["url"] for r in d["loose_receipts"])
    check("sueltos: finding_id 0 + hallazgo borrado", loose_urls == ["https://app.acme.example/suelto",
                                                                      "https://app.acme.example/x"], loose_urls)
    blob = repr(d)
    check("otro engagement NO aparece", "SECRETO-DE-OTRO" not in blob and "SECRETO-FLOW-OTRO" not in blob)
    check("recon 'credo' no aparece", ROE_PW not in blob)

    print("== redacciones ==")
    req, res = crit["receipts"][0]["request"], crit["receipts"][0]["response"]
    check("Cookie: nombres visibles, valores tapados", "Cookie: session=[REDACTED]; theme=[REDACTED]" in req, req)
    check("Set-Cookie conserva atributos", "Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly; SameSite=Lax" in res, res)
    check("Authorization conserva el esquema", "Authorization: Bearer [REDACTED" in req, req)
    check("X-Api-Key tapado", "APIKEY-9876543" not in req and "X-Api-Key: [REDACTED]" in req, req)
    check("JWT -> [REDACTED:jwt]", JWT not in blob and "[REDACTED:jwt]" in req, req)
    check("token en query string", "QSTOKEN123" not in crit["receipts"][0]["url"], crit["receipts"][0]["url"])
    login = crit["receipts"][1]["request"]
    check("Basic conserva esquema", "Authorization: Basic [REDACTED]" in login, login)
    check("password de la RoE -> [REDACTED:roe]", ROE_PW not in blob and "[REDACTED:roe]" in login, login)
    check("client_secret en JSON tapado", "CSECRET-777" not in login, login)
    check("cookie en el texto del hallazgo", SESSION not in crit["reproduce"], crit["reproduce"])
    check("secreto en el resultado del plan", SESSION not in d["activity"]["steps"][0]["result"])
    fw_case = collect.redact_secrets("curl -u admin:hunter22 https://u:pw123@h.example/ -b 'sid=777abc'")
    check("curl -u, userinfo y -b", "hunter22" not in fw_case and "pw123" not in fw_case and "777abc" not in fw_case,
          fw_case)
    check("-b con archivo (cookie jar) no se toca", "-b /tmp/j.txt" in collect.redact_secrets("curl -b /tmp/j.txt x"))

    print("== clave/valor secretos: sí tapa / no tapa ==")
    kv_yes = [("password=x1y2", "password=[REDACTED]"),
              ("GET /a?token=abc123 HTTP/1.1", "GET /a?token=[REDACTED] HTTP/1.1"),
              ('{"password":"x"}', '{"password":"[REDACTED]"}'),
              ('{"client_secret": "cs json 2"}', '{"client_secret": "[REDACTED]"}'),
              ("password: hunter22", "password: [REDACTED]"),
              ("db:\n  password: hunter33", "db:\n  password: [REDACTED]"),
              ("DB_PASSWORD=hunter44", "DB_PASSWORD=[REDACTED]"),
              ("export API_TOKEN=abc123", "export API_TOKEN=[REDACTED]"),
              ("MYSQL_ROOT_PASSWORD='root pw 55'", "MYSQL_ROOT_PASSWORD='[REDACTED]'"),
              ("user_password=upw66", "user_password=[REDACTED]")]
    for text, want in kv_yes:
        got = collect.redact_secrets(text)
        check(f"tapa: {text.splitlines()[-1].strip()}", got == want, got)
    kv_no = ["token:restablecimiento", "session:abc", "secret:x", "el token: expira en 24 h",
             "endpoint:/api → token:reset", "token_type=bearer"]
    for text in kv_no:
        got = collect.redact_secrets(text)
        check(f"no tapa: {text}", got == text, got)
    check("cadena del grafo: token:reset intacto", any("token:reset" in s for s in d["chains"][0]["steps"])
          and "[REDACTED" not in repr(d["chains"]), d["chains"])

    print("== de-tokenización, recorte, severidad ==")
    check("PERSON_xxx restituido", "Juan Pérez" in crit["title"] and "PERSON_0" not in blob, crit["title"])
    check("email sintético restituido", "victima@acme.example" in res, res)
    big = crit["receipts"][1]
    check("recorte a max_body + *_omitted", len(big["response"]) == 12000 and big["response_omitted"] > 18000,
          (len(big["response"]), big["response_omitted"]))
    check("severity_basis separado", crit["severity_basis"].startswith("Severidad (rubric): CRITICAL")
          and "— Severidad" not in crit["evidence"], (crit["severity_basis"], crit["evidence"]))
    check("MITRE por regex", (crit["mitre"] or {}).get("id") == "T1190", crit["mitre"])
    check("cadena normalizada (sin sub-caminos)", len(d["chains"]) == 1 and len(d["chains"][0]["steps"]) == 3,
          d["chains"])
    check("superficie por kind", d["surface"]["tech"] == ["nginx: 1.18.0"] and
          d["surface"]["endpoint"] == ["/api/orders/{id}"], d["surface"])
    check("actividad sin costos", "cost" not in repr(d["activity"]) and d["activity"]["duration_ms"] == 120000)

    print("== alcance (RoE pública) ==")
    sc = d["scope"]
    check("credenciales: solo la cantidad", sc["credentials_count"] == 1 and "pentest1" not in repr(sc), sc)
    check("forbidden con labels", any("Fuerza bruta" in x["label"] for x in sc["forbidden"]), sc["forbidden"])
    check("collect no crea RoE para un engagement sin RoE",
          not roe_store.exists(EB) and collect.collect_report(EB, "otro", user)["scope"]["in"] == []
          and not roe_store.exists(EB))

    print("== HTML ==")
    h = render.render_html(d)
    check("sin etiquetas script", re.search(r"(?i)<\s*script", h) is None)
    check("payload XSS escapado", XSS not in h and "&lt;script&gt;alert(1)&lt;/script&gt;" in h)
    check("payload de atributo escapado", "<img" not in h and "onerror=alert(2)" in h
          and "&quot;&gt;&lt;img" in h)
    check("meta CSP presente", '<meta http-equiv="Content-Security-Policy"' in h and "default-src &#x27;none&#x27;" in h)
    check("sin recursos externos", "fonts.googleapis" not in h and "http://" not in h.split("<body>")[0]
          and "<link" not in h)
    check("password de la RoE ausente del HTML", ROE_PW not in h and "pentest1" not in h.split("Recibos (")[0])
    check("ancla por hallazgo + details open", 'id="F-001"' in h and "<details open>" in h)
    check("veredicto primero", "Se identificaron 1 hallazgo crítico y 1 bajo en ACME Corp; 1 de 2 tiene recibo" in h,
          h[h.find("<h1"):][:200])
    check("recibo suelto + sección", 'id="sueltos"' in h)
    check("aviso de recorte", "se omitieron" in h)
    check("hallazgo sin recibo marcado", "Sin recibo: la evidencia es la descripción textual del agente." in h)
    empty = render.render_html(collect.collect_report("u3-vacio", "vacio", {"id": 3}))
    check("informe vacío no explota", "No se identificaron hallazgos en el período evaluado" in empty)
    collect.WHITELABEL = True          # white-label por config (ya no por plan)
    try:
        wl = collect.collect_report(EA, "acme", {"id": 1, "user": "x"})
    finally:
        collect.WHITELABEL = None
    check("whitelabel -> product None + compliance full", wl["meta"]["product"] is None
          and wl["compliance_level"] == "full" and "pci" in (wl["findings"][0]["compliance"] or {}))
    check("whitelabel: sin marca en el HTML", collect.BRAND not in render.render_html(wl))
    em = collect.collect_report(EA, "acme", {"id": 1, "user": "op@acme.example"})
    hem = render.render_html(em)
    check("operator vacío si el nombre es un email", em["meta"]["operator"] == "", em["meta"]["operator"])
    check("sin 'Preparado por' ni el email del operador en el HTML",
          "Preparado por" not in hem and "op@acme.example" not in hem)
    check("con nombre visible: 'Preparado por <nombre>'", "Preparado por Operador Demo" in h)
    pr = h[h.find("@media print"):]
    check("print: paleta clara, footer legible, bandas sin fondo, filas enteras",
          ":root{color-scheme:light}" in pr and "footer.band{background:none;color:#000" in pr
          and "section.band:nth-of-type(even){background:none}" in pr and "tr{break-inside:avoid}" in pr
          and h.rfind("@media print") > h.rfind("footer.band{background:var(--ink)"), pr[:300])
    store.add_finding("u4-uno", "low", "Information Disclosure", "Único hallazgo", "https://uno.example/",
                      "r", "f", "e")
    one = render.render_html(collect.collect_report("u4-uno", "uno", {"id": 4}))
    check("singular: '1 hallazgo en total' / 'de 1 hallazgo' / '1 activo afectado'",
          "hallazgo en total" in one and "hallazgos en total" not in one and "de 1 hallazgo (" in one
          and "activo afectado distinto<" in one, re.findall(r"<span>[^<]*(?:hallazgo|activo)[^<]*</span>", one))
    check("compliance: etiqueta 'Protección de datos' (no repite 'Ley 25.326')",
          "<th>Ley 25.326</th>" not in render.render_html(wl))

    try:
        os.remove(store.DB)
    except Exception:
        pass
    print(f"\n==== report: {_N['n'] - _N['fail']}/{_N['n']} PASS ====",
          "TODO OK" if _N["fail"] == 0 else f"{_N['fail']} FALLOS")
    return _N["fail"] == 0


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
