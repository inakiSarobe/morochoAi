#!/usr/bin/env python3
"""demo.py — Informe de campaña DEMO con datos de RELLENO (dominios .example) para revisar el DISEÑO.

Uso:  python reporting/demo.py /ruta/salida.html [--max-body N]

Todo es texto de ejemplo neutro (sin payloads ni técnicas): sirve para ver la maqueta, la redacción de
secretos en los recibos (Cookie/Set-Cookie/Authorization/X-Api-Key y la clave de la RoE), la restitución de
identidades tokenizadas, el recorte de bodies largos, un recibo suelto, cadenas, superficie y plan.
Corre sobre una DB y un directorio de RoE TEMPORALES (no toca la DB real) y fija su propia clave del
firewall por env (no escribe data/.fw_key).
"""
from __future__ import annotations

import calendar
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["RTAI_SECRET_KEY"] = "demo-report-key"

from memory import store  # noqa: E402
from security import tokenizer, firewall  # noqa: E402
from roe import store as roe_store  # noqa: E402
from graph import store as gstore  # noqa: E402
from intel import attack  # noqa: E402
from reporting import collect, render  # noqa: E402

ENG, VISIBLE = "u1-demo", "demo"
HOST = "app.demo.example"
ROE_PW = "clave-demo-1234"
BASE = calendar.timegm((2026, 11, 24, 13, 0, 0))
H = 3600

# (severidad, clase, título, estado, horas desde BASE, cantidad de recibos)
FINDINGS = [
    ("critical", "Control de acceso", "Hallazgo de ejemplo A — severidad crítica", "open", 26, 2),
    ("critical", "Configuración insegura", "Hallazgo de ejemplo B — severidad crítica", "open", 50, 1),
    ("high", "Autenticación", "Hallazgo de ejemplo C — severidad alta", "fixed", 30, 0),
    ("high", "Validación de entrada", "Hallazgo de ejemplo D — severidad alta", "open", 31, 1),
    ("medium", "Gestión de sesiones", "Hallazgo de ejemplo E — severidad media", "open", 33, 0),
    ("medium", "Configuración insegura", "Hallazgo de ejemplo F — severidad media", "inconclusive", 34, 0),
    ("low", "Divulgación de información", "Hallazgo de ejemplo G — severidad baja", "open", 6, 1),
    ("low", "Configuración insegura", "Hallazgo de ejemplo H — severidad baja", "open", 7, 0),
    ("info", "Buenas prácticas", "Hallazgo de ejemplo I — informativo", "open", 8, 0),
]


def _isolate() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="morocho-demo-"))
    db = tmp / "demo.db"
    store.DB = tokenizer.DB = firewall.DB = db
    store._INITED = tokenizer._INITED = gstore._INITED = False
    tokenizer._FERNET = None
    roe_store.ROE_DIR = tmp / "roe"
    attack.map_semantic = lambda *a, **k: []          # MITRE solo por regex: rápido y determinista
    store.init(force=True)


def _set(table: str, key: str, rid, **cols) -> None:
    with store._conn() as c:
        c.execute(f"UPDATE {table} SET {', '.join(f'{k}=?' for k in cols)} WHERE {key}=?", (*cols.values(), rid))


def _request(i: int, path: str) -> str:
    return (f"GET {path} HTTP/1.1\nHost: {HOST}\nCookie: session=valor-demo-{i}; tema=claro\n"
            f"Authorization: Bearer valor-demo-token-{i}\nX-Api-Key: valor-demo-key-{i}\nAccept: application/json")


def _response(i: int, person: str, mail: str, long: bool = False) -> str:
    body = (f'{{"recurso": {i}, "titular": "{person}", "contacto": "{mail}", "estado": "ejemplo"}}')
    if long:
        body += "\n" + ("Contenido de ejemplo de una respuesta extensa. " * 160)
    return (f"HTTP/1.1 200 OK\nContent-Type: application/json\n"
            f"Set-Cookie: sid=valor-demo-sid-{i}; Path=/; HttpOnly; SameSite=Lax\n\n{body}")


def build(out_path: str, max_body: int = 2500) -> dict:
    _isolate()
    roe_store.save_dict({
        "engagement": ENG, "client": "Empresa Demo S.A.", "authorized_by": "Responsable de Seguridad (demo)",
        "scope_in": [{"kind": "domain", "value": HOST}, {"kind": "api", "value": "api.demo.example"}],
        "scope_out": ["pagos.demo.example", "*.socios.demo.example"],
        "credentials": [{"label": "usuario1", "username": "usuario.demo1", "password": ROE_PW, "notes": "ejemplo"},
                        {"label": "usuario2", "username": "usuario.demo2", "password": "otra-clave-demo", "notes": ""}],
        "forbidden": ["ddos", "destructive", "social_engineering", "brute_force"],
        "stability": {"max_rps": 8, "max_concurrency": 4, "no_stress": True, "no_prod_writes": True,
                      "quiet_hours": "22:00-06:00 ART"},
        "extra_rules": "Regla adicional de ejemplo 1.\nRegla adicional de ejemplo 2.",
        "audit_recs": [{"asset": "/recurso/{id}", "kind": "Control de acceso", "note": "foco de ejemplo"}]})
    person = tokenizer.token(ENG, "PERSON", "Persona Ejemplo")      # el informe debe mostrar el nombre real
    mail = tokenizer.synthetic_email(ENG, "persona@correo.example")

    n_flow = 0
    for i, (sev, vclass, title, status, hrs, n_rec) in enumerate(FINDINGS, 1):
        path = f"/recurso/{100 + i}"
        fid = store.add_finding(
            ENG, sev, vclass, title, f"https://{HOST}{path}",
            f"1. Paso de reproducción de ejemplo.\n2. Se observa el resultado de ejemplo para {person}.",
            "Remediación de ejemplo: descripción concreta del cambio recomendado.",
            f"Evidencia de ejemplo del hallazgo {i}.\n\n— Severidad (rubric): {sev.upper()} — criterio de ejemplo")
        _set("findings", "id", fid, ts=BASE + hrs * H)
        if status != "open":
            note = ("Re-test de ejemplo: ya no se reproduce." if status == "fixed"
                    else "Re-test de ejemplo: no se pudo determinar.")
            store.set_finding_status(fid, status, note)
            _set("findings", "id", fid, retested_ts=BASE + (hrs + 40) * H)
        for k in range(n_rec):
            n_flow += 1
            flid = store.record_flow(ENG, "GET", f"https://{HOST}{path}?vista={k + 1}", _request(n_flow, path),
                                     _response(n_flow, person, mail, long=(sev == "low")), 200, fid)
            _set("flows", "id", flid, ts=BASE + hrs * H - 300 + k * 60)
        if title.startswith("Hallazgo de ejemplo C"):         # login con la clave de la RoE -> [REDACTED:roe]
            flid = store.record_flow(ENG, "POST", f"https://{HOST}/ingreso",
                                     f"POST /ingreso HTTP/1.1\nHost: {HOST}\nContent-Type: application/x-www-form-"
                                     f"urlencoded\n\nusuario=usuario.demo1&password={ROE_PW}",
                                     "HTTP/1.1 302 Found\nLocation: /inicio\nSet-Cookie: session=valor-demo-login; "
                                     "Path=/; Secure; HttpOnly", 302, 0)
            store.link_flow_to_finding(flid, fid)
            _set("flows", "id", flid, ts=BASE + hrs * H - 600)
    loose = store.record_flow(ENG, "GET", f"https://{HOST}/estado", f"GET /estado HTTP/1.1\nHost: {HOST}\n"
                              "X-Api-Key: valor-demo-suelto", "HTTP/1.1 200 OK\n\n{\"estado\": \"ok\"}", 200, 0)
    _set("flows", "id", loose, ts=BASE + 2 * H)

    for src, rel, dst in (("endpoint:/recurso/{id}", "expone", "user:cuenta-de-soporte"),
                          ("user:cuenta-de-soporte", "habilita", "token:restablecimiento"),
                          ("token:restablecimiento", "otorga", "role:admin"),
                          ("endpoint:/panel", "filtra", "cookie:sesion-de-soporte"),
                          ("cookie:sesion-de-soporte", "otorga", "role:admin")):
        gstore.link(ENG, src, rel, dst)
    for kind, key, val in (("tech", "servidor web", "versión de ejemplo"), ("tech", "framework", "ejemplo 1.0"),
                           ("endpoint", "/recurso/{id}", ""), ("endpoint", "/panel", ""), ("endpoint", "/ingreso", ""),
                           ("auth", "sesión", "cookie de sesión + token Bearer en la API"),
                           ("surface", "/exportar", "candidata de ejemplo, sin verificar")):
        store.add_recon(ENG, kind, key, val)

    plan = [("Reconocimiento de ejemplo", "recon-agent", "done", "Resultado de ejemplo del reconocimiento."),
            ("Validación de ejemplo sobre /recurso/{id}", "idor-agent", "done", "Confirmado (ver F-001)."),
            ("Revisión de ejemplo del ingreso", "auth-agent", "failed", "interrumpido (reinicio del servicio)"),
            ("Paso pendiente de ejemplo", "api-agent", "pending", "")]
    for j, (intent, agent, st, result) in enumerate(plan):
        sid = store.plan_add(ENG, intent, agent=agent, target=HOST, created_by="operator" if j == 0 else "agent")
        if st != "pending":
            store.plan_complete(sid, result=result, status=st)
            _set("plan_steps", "id", sid, ts=BASE + j * 8 * H, started_ts=BASE + j * 8 * H + 60,
                 ended_ts=BASE + j * 8 * H + 2400)
        else:
            _set("plan_steps", "id", sid, ts=BASE + 60 * H)
    for j, (st, dur) in enumerate((("success", 1_800_000), ("success", 2_700_000), ("failed", 600_000),
                                   ("success", 3_300_000), ("cancelled", 240_000), ("success", 1_500_000))):
        store.add_job(f"demo{j}", ENG, f"Pedido de ejemplo {j + 1}")
        store.update_job_metrics(f"demo{j}", status=st, duration_ms=dur, num_turns=20 + j, num_tools=15 + j)
        _set("jobs", "job_id", f"demo{j}", ts=BASE + j * 11 * H)

    user = {"id": 1, "user": "Equipo de evaluación (demo)", "plan": 2, "is_admin": 0}
    data = collect.collect_report(ENG, VISIBLE, user, max_body=max_body)
    Path(out_path).write_text(render.render_html(data), encoding="utf-8")
    return data


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("uso: python reporting/demo.py /ruta/salida.html [--max-body N]")
    mb = int(sys.argv[sys.argv.index("--max-body") + 1]) if "--max-body" in sys.argv else 2500
    d = build(sys.argv[1], max_body=mb)
    print(f"demo: {d['summary']['total']} hallazgos, {d['summary']['receipts_total']} recibos, "
          f"{len(d['loose_receipts'])} suelto(s) -> {sys.argv[1]}")
