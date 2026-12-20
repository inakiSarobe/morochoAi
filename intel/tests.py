"""tests del paquete intel. Ejecutar: python -m intel.tests
Los tests determinísticos (ATT&CK, risk, validación) NO usan red. Los de red son best-effort (si no hay
conexión, no fallan: solo se saltean)."""
from __future__ import annotations

from intel import attack, cve, openapi

_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def run():
    print("== MITRE ATT&CK mapping ==")
    def tid(*p):
        m = attack.map_finding(*p); return m["id"] if m else None
    check("sqli -> T1190", tid("sql-injection") == "T1190")
    check("xss -> T1059.007", tid("xss") == "T1059.007")
    check("ssrf -> T1090", tid("ssrf") == "T1090")
    check("command-injection -> T1059", tid("command-injection") == "T1059")
    check("idor -> T1190", tid("idor", "broken access control") == "T1190")
    check("auth-bypass -> T1078", tid("auth-bypass") == "T1078")
    check("hardcoded secret -> T1552.001", tid("", "hardcoded-secret") == "T1552.001")
    check("weak md5 -> T1600", tid("weak-hash md5") == "T1600")
    check("path traversal -> T1083", tid("path-traversal") == "T1083")
    check("typosquat -> T1195.002", tid("", "typosquatting") == "T1195.002")
    check("jwt -> T1550", tid("jwt token reuse") == "T1550")
    check("texto vacío -> None", attack.map_finding("", "", "") is None)

    print("== ATT&CK semántico (catálogo + embeddings; best-effort) ==")
    cat = attack._load_catalog()
    check("catálogo ATT&CK cargado (>500 técnicas)", len(cat) > 500, len(cat))
    try:
        sem = attack.map_semantic("phishing email with a malicious link to steal credentials", top_k=3)
        if sem:
            print("    top:", sem[0]["id"], sem[0]["name"], "score", sem[0]["score"])
            check("phishing -> técnica T1566* (phishing)", any(x["id"].startswith("T1566") for x in sem), [x["id"] for x in sem])
            check("map_finding regex primero (sqli->T1190)", attack.map_finding("sql-injection")["source"] == "regex")
            mf = attack.map_finding(title="dumped credentials from LSASS process memory")
            check("texto novedoso -> mapeo semántico", mf and mf.get("source") == "semantic", mf)
        else:
            print("    (sin backend de embeddings o catálogo vacío → se saltea)")
    except Exception as e:
        print("    (error/skip semántico):", e)

    print("== risk() compuesto ==")
    r = cve.risk(9.8, 0.97, False)
    check("cvss alto + epss alto -> critical", r["level"] == "critical", r)
    r2 = cve.risk(4.0, 0.02, True)
    check("KEV fuerza riesgo alto aunque cvss bajo", r2["score"] >= 90 and r2["level"] == "critical", r2)
    r3 = cve.risk(None, None, False)
    check("sin datos -> low/medium", r3["level"] in ("low", "medium"), r3)

    print("== validación / normalización ==")
    check("_safe_cve válida", cve._safe_cve("cve-2021-44228") == "CVE-2021-44228")
    check("_safe_cve rechaza basura", cve._safe_cve("DROP TABLE") == "")
    check("ecosystem pypi->PyPI", cve._osv_ecosystem("pip") == "PyPI")
    check("ecosystem npm->npm", cve._osv_ecosystem("node") == "npm")
    check("ecosystem desconocido->''", cve._osv_ecosystem("cobol") == "")

    print("== OpenAPI / Swagger ingestion ==")
    oas3 = ('{"openapi":"3.0.0","info":{"title":"Demo API","version":"1.0"},'
            '"servers":[{"url":"https://api.demo.com/v1"}],'
            '"security":[{"bearer":[]}],'
            '"paths":{"/orders/{id}":{"get":{"summary":"get order",'
            '"parameters":[{"name":"id","in":"path","required":true}]},'
            '"delete":{"security":[]}},'
            '"/login":{"post":{"requestBody":{"content":{}}}}}}')
    p = openapi.parse(oas3)
    check("OAS3 parsea 3 endpoints", p["count"] == 3, p["count"])
    check("detecta método+path", any(e["method"] == "GET" and e["path"].endswith("/orders/{id}") for e in p["endpoints"]))
    check("base server aplicado", all(e["path"].startswith("https://api.demo.com/v1") for e in p["endpoints"]))
    check("param path required", any(pp["name"] == "id" and pp["required"] for e in p["endpoints"] for pp in e["params"]))
    check("body detectado en POST /login", any(e["path"].endswith("/login") and e["body"] for e in p["endpoints"]))
    check("auth heredada global salvo override", any(e["path"].endswith("/orders/{id}") and e["method"] == "GET" and e["auth"] for e in p["endpoints"]))
    sw2 = '{"swagger":"2.0","basePath":"/api","paths":{"/users":{"get":{"operationId":"listUsers"}}}}'
    p2 = openapi.parse(sw2)
    check("Swagger2 basePath aplicado", p2["endpoints"] and p2["endpoints"][0]["path"] == "/api/users", p2)
    check("kind swagger2", p2["kind"] == "swagger2")
    yml = "openapi: 3.0.0\ninfo:\n  title: Y\npaths:\n  /ping:\n    get:\n      summary: ping\n"
    py = openapi.parse(yml)
    check("YAML parsea", py["count"] == 1 and py["endpoints"][0]["path"] == "/ping", py)
    check("spec basura -> error", openapi.parse("no soy un spec")["count"] == 0)

    print("== red (best-effort: no falla si no hay conexión) ==")
    try:
        ev = cve.epss("CVE-2021-44228")
        print("    EPSS Log4Shell:", ev)
        check("epss devuelve float o None", ev is None or isinstance(ev, float))
        kv = cve.in_kev("CVE-2021-44228")
        print("    KEV Log4Shell:", kv)
        check("in_kev devuelve bool", isinstance(kv, bool))
        lk = cve.lookup("CVE-2021-44228", with_cvss=False)
        check("lookup estructura", isinstance(lk, dict) and "risk" in lk, list(lk.keys()) if lk else None)
        check("lookup no filtra basura en cve", lk is None or lk["cve"] == "CVE-2021-44228")
    except Exception as e:
        print("    (sin red / error, se saltea):", e)

    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
