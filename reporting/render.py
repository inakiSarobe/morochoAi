"""render.py — HTML del INFORME DE CAMPAÑA a partir del dict de reporting.collect.collect_report().

Stdlib pura (html.escape + f-strings): sin jinja ni dependencias nuevas. Reglas de seguridad:
  - TODO dato pasa por esc() (las responses del objetivo son datos NO confiables).
  - Cero etiquetas de script, cero recursos externos (fuente del sistema), y un meta CSP que protege
    también el archivo descargado (el endpoint además manda su propia CSP por header).
Diseño: libro de inspección (fondo piedra, tinta negra, ladrillo para el riesgo, paneles blancos) y la
conclusión primero. Texto para el CLIENTE: español neutro, impersonal.
"""
from __future__ import annotations

import html
import time
from typing import Any

META_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

SEV_ORDER = ("critical", "high", "medium", "low", "info")
SEV_LABEL = {"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja", "info": "Informativa"}
SEV_ADJ = {"critical": ("crítico", "críticos"), "high": ("alto", "altos"), "medium": ("medio", "medios"),
           "low": ("bajo", "bajos"), "info": ("informativo", "informativos")}
RISK_LABEL = {"critical": "CRÍTICO", "high": "ALTO", "medium": "MEDIO", "low": "BAJO", "info": "INFORMATIVO"}
STATUS_LABEL = {"open": "Abierto", "fixed": "Corregido", "inconclusive": "Inconcluso"}
JOB_STATUS = {"success": "Completadas", "failed": "Fallidas", "cancelled": "Canceladas", "running": "En curso"}
STEP_STATUS = {"pending": "Pendiente", "in_progress": "En curso", "done": "Completado", "failed": "Fallido"}
SURFACE_LABEL = (("tech", "Tecnologías identificadas"), ("endpoint", "Endpoints"),
                 ("auth", "Mecanismos de autenticación"), ("surface", "Superficie candidata (no verificada)"))
_MES = ("ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic")

CSS = """
:root{color-scheme:light dark;--bg:light-dark(#e7e4df,#171513);--panel:light-dark(#fff,#221f1c);--ink:light-dark(#111,#ece8e2);--mute:light-dark(#5b5650,#a7a099);--rule:light-dark(#cfcac2,#3a3531);--crit:light-dark(#9b1c0c,#ff6b52);--high:light-dark(#c8371e,#ff7a5c);--med:light-dark(#9a6a00,#e2b453);--low:light-dark(#2f5d8a,#7fb0e0);--info:light-dark(#5b5650,#a7a099)}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.band{padding-block:clamp(28px,4vw,56px);padding-inline:max(5vw,16px)} .wrap{max-width:1240px;margin:0 auto}
h1{font-size:clamp(28px,4vw,46px);line-height:1.05;letter-spacing:-.02em;font-weight:800;margin:0 0 14px;max-width:24ch;text-wrap:balance}
h2{font-size:clamp(22px,2.4vw,30px);line-height:1.1;font-weight:800;margin:0 0 12px} h3{font-size:19px;margin:22px 0 6px}
.lede{font-size:18px;max-width:70ch}
.top{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(0,1fr);gap:28px;margin-top:22px}
.ledger,.figs{background:var(--panel);border:1px solid var(--rule)}
.fig1{padding:16px 18px;border-bottom:1px solid var(--rule)} .big{font-size:clamp(32px,4vw,46px);font-weight:800;line-height:1}
.fig1 span{display:block;color:var(--mute);font-size:14px;margin-top:4px}
nav.scroll{display:flex;gap:6px;overflow-x:auto;padding:10px max(5vw,16px);background:var(--ink);position:sticky;top:0;z-index:5}
nav.scroll a{flex:none;color:var(--bg);text-decoration:none;font-size:14px;padding:8px 12px;border:1px solid color-mix(in srgb,var(--bg) 30%,transparent)}
section.band:nth-of-type(even){background:var(--panel)}
table.t{width:100%;border-collapse:collapse;font-size:15px} table.t th{text-align:left;font-size:13.5px;padding:8px 10px;border-bottom:2px solid var(--ink)} table.t td{padding:9px 10px;border-bottom:1px solid var(--rule);vertical-align:top}
.mark{display:inline-block;font-weight:700;font-size:13px;padding:2px 8px;border:1.5px solid currentColor;white-space:nowrap}
.s-critical{color:var(--crit)}.s-high{color:var(--high)}.s-medium{color:var(--med)}.s-low{color:var(--low)}.s-info{color:var(--info)}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.45 ui-monospace,Consolas,monospace;background:color-mix(in srgb,var(--ink) 6%,transparent);padding:10px 12px;margin:6px 0}
.note{border-left:4px solid var(--med);padding:10px 14px;background:color-mix(in srgb,var(--med) 9%,transparent);max-width:80ch}
@media(max-width:820px){.top{grid-template-columns:minmax(0,1fr)}}
header.band{position:relative}
.kick{font-size:14px;letter-spacing:.06em;text-transform:uppercase;color:var(--mute);margin:0 0 10px;font-weight:600}
.screen-only.hint{position:absolute;top:14px;right:max(5vw,16px);font-size:13px;color:var(--mute);border:1px solid var(--rule);background:var(--panel);padding:4px 10px}
.ledger{overflow-x:auto} .ledger table.t td,.ledger table.t th{padding-inline:12px}
.ledger a{color:inherit;text-decoration-color:var(--rule);text-underline-offset:3px}
.ledger td:first-child,.ledger td:nth-child(2){white-space:nowrap}
.fig1:last-child{border-bottom:0} .big.brick{color:var(--crit)} .fig1 .marks{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
.num{text-align:right;font-variant-numeric:tabular-nums} .mono{font-family:ui-monospace,Consolas,monospace;font-size:14px;overflow-wrap:anywhere}
.muted{color:var(--mute)} .cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:8px 36px}
ul.plain{margin:6px 0 14px;padding-left:20px} ul.plain li{margin:3px 0}
article.finding{border-top:3px solid var(--ink);padding:18px 0 10px;margin-top:30px}
article.finding:first-of-type{margin-top:8px}
article.finding h3{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap;font-size:21px;margin:0 0 10px}
.ref{font-family:ui-monospace,Consolas,monospace;font-size:15px;color:var(--mute)}
table.kv{border-collapse:collapse;font-size:15px;margin:0 0 6px} table.kv th{text-align:left;font-weight:600;color:var(--mute);padding:3px 18px 3px 0;vertical-align:top;white-space:nowrap} table.kv td{padding:3px 0;vertical-align:top}
h4{font-size:13.5px;letter-spacing:.06em;text-transform:uppercase;margin:16px 0 4px}
.basis{font-size:13px;color:var(--mute);max-width:90ch;margin:8px 0 0}
details{border:1px solid var(--rule);background:var(--bg);margin:8px 0;padding:0 12px 6px}
details>summary{cursor:pointer;padding:9px 0;font:13.5px/1.4 ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.lbl{font-size:12.5px;letter-spacing:.06em;text-transform:uppercase;color:var(--mute);margin-top:6px}
.omit{font-size:13px;color:var(--mute);margin:0 0 6px}
ol.chain{margin:6px 0 18px;padding-left:22px} ol.chain li{margin:4px 0}
footer.band{background:var(--ink);color:var(--bg)} footer.band p{max-width:90ch;margin:0 0 8px;font-size:14px}
@media print{:root{color-scheme:light} nav.scroll,.screen-only{display:none} body{background:#fff;color:#000} section.band,section.band:nth-of-type(even){background:none} footer.band{background:none;color:#000;border-top:2px solid #000} .finding{break-inside:avoid-page} tr{break-inside:avoid} pre{font-size:10.5px} @page{margin:16mm 14mm}}
"""


# ----------------------------------------------------------------------------- formato
def esc(x: Any) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def _dt(ts: Any, with_time: bool = True) -> str:
    try:
        t = time.gmtime(float(ts))
    except Exception:
        return "—"
    d = f"{t.tm_mday:02d} {_MES[t.tm_mon - 1]} {t.tm_year}"
    return f"{d} {t.tm_hour:02d}:{t.tm_min:02d} UTC" if with_time else d


def _period(p: dict) -> str:
    if not p or not p.get("start"):
        return "sin actividad registrada"
    a, b = _dt(p["start"], False), _dt(p.get("end") or p["start"], False)
    return a if a == b else f"{a} – {b}"


def _dur(ms: Any) -> str:
    s = int(int(ms or 0) / 1000)
    h, m = s // 3600, (s % 3600) // 60
    if h:
        return f"{h} h {m:02d} min"
    return f"{m} min" if m else f"{s} s"


def _mark(sev: str) -> str:
    s = sev if sev in SEV_LABEL else "info"
    return f'<span class="mark s-{s}">{esc(SEV_LABEL[s])}</span>'


def _w(n: int, one: str, many: str) -> str:
    return one if n == 1 else many


def _n(n: int, one: str, many: str) -> str:
    return f"{n} {_w(n, one, many)}"


def _pre(text: Any) -> str:
    t = "" if text is None else str(text)
    return f"<pre>{esc(t) if t.strip() else '—'}</pre>"


# ----------------------------------------------------------------------------- narrativa
def _verdict(s: dict, target: str) -> str:
    total = s["total"]
    if not total:
        return "No se identificaron hallazgos en el período evaluado"
    bs = s["by_severity"]
    lead = [k for k in SEV_ORDER if bs.get(k)][:2]
    k0 = lead[0]
    first = f"{bs[k0]} {'hallazgo' if bs[k0] == 1 else 'hallazgos'} {SEV_ADJ[k0][0 if bs[k0] == 1 else 1]}"
    parts = first
    if len(lead) > 1:
        k1 = lead[1]
        parts += f" y {bs[k1]} {SEV_ADJ[k1][0 if bs[k1] == 1 else 1]}"
    shown = sum(bs[k] for k in lead)
    verb = "Se identificó" if shown == 1 else "Se identificaron"
    out = f"{verb} {parts} en {target}"
    if shown < total:
        out += f" ({total} en total)"
    w = s["with_receipts"]
    if w == 0:
        out += "; ninguno tiene recibo HTTP"
    elif w == total:
        out += "; todos tienen recibo" if total > 1 else "; tiene recibo"
    else:
        out += f"; {w} de {total} {'tiene' if w == 1 else 'tienen'} recibo"
    return out


def _lede(d: dict) -> str:
    s, sc, meta = d["summary"], d["scope"], d["meta"]
    n_scope = len(sc["in"])
    p = meta["period"]
    if p.get("start"):
        when = (f"durante el {_dt(p['start'], False)}" if _dt(p["start"], False) == _dt(p["end"], False)
                else f"entre el {_dt(p['start'], False)} y el {_dt(p['end'], False)}")
    else:
        when = "sin actividad registrada en la plataforma"
    alc = (f"La evaluación cubrió {_n(n_scope, 'objetivo autorizado', 'objetivos autorizados')} {when}."
           if n_scope else f"La evaluación se realizó {when}; no hay alcance registrado en las reglas de compromiso.")
    if not s["total"]:
        return alc + " No se registraron hallazgos verificados en el período."
    risk = s["worst"]
    rtxt = (f"El riesgo global es <b class=\"s-{esc(risk)}\">{esc(RISK_LABEL[risk])}</b>, determinado por la "
            f"peor severidad entre los hallazgos no corregidos."
            if risk else "Todos los hallazgos figuran como corregidos tras el re-test.")
    st = s["by_status"]
    est = (f"{_n(st['open'], 'hallazgo abierto', 'hallazgos abiertos')}, "
           f"{_n(st['fixed'], 'corregido', 'corregidos')} tras re-test y "
           f"{_n(st['inconclusive'], 'inconcluso', 'inconclusos')}.")
    return f"{esc(alc)} {rtxt} {esc(est[0].upper() + est[1:])}"


# ----------------------------------------------------------------------------- bloques
def _ledger(findings: list[dict]) -> str:
    if not findings:
        return '<div class="ledger"><table class="t"><tbody><tr><td class="muted">Sin hallazgos.</td></tr></tbody></table></div>'
    rows = "".join(
        f'<tr><td class="mono"><a href="#{esc(f["ref"])}">{esc(f["ref"])}</a></td><td>{_mark(f["severity"])}</td>'
        f'<td><a href="#{esc(f["ref"])}">{esc(f["title"] or "(sin título)")}</a></td>'
        f'<td class="mono">{esc(f["asset"] or "—")}</td><td>{esc(STATUS_LABEL.get(f["status"], f["status"]))}</td>'
        f'<td class="num">{len(f["receipts"])}</td></tr>' for f in findings)
    return ('<div class="ledger"><table class="t"><thead><tr><th>Ref</th><th>Severidad</th><th>Título</th>'
            f'<th>Activo</th><th>Estado</th><th class="num">Recibos</th></tr></thead><tbody>{rows}</tbody></table></div>')


def _figs(d: dict) -> str:
    s, act, meta = d["summary"], d["activity"], d["meta"]
    bs = s["by_severity"]
    marks = "".join(f'<span class="mark s-{k}">{bs[k]} {esc(SEV_LABEL[k])}</span>' for k in SEV_ORDER if bs[k])
    marks = marks or '<span class="muted">sin hallazgos</span>'
    ch = bs["critical"] + bs["high"]
    pct = round(100 * s["with_receipts"] / s["total"]) if s["total"] else 0
    dur = _dur(act["duration_ms"]) if act["duration_ms"] else "—"
    return (
        '<div class="figs">'
        f'<div class="fig1"><div class="big{" brick" if ch else ""}">{s["total"]}</div>'
        f'<span>{_w(s["total"], "hallazgo", "hallazgos")} en total · {ch} de severidad crítica o alta</span>'
        f'<div class="marks">{marks}</div></div>'
        f'<div class="fig1"><div class="big">{pct}%</div><span>con recibo HTTP: {s["with_receipts"]} de '
        f'{_n(s["total"], "hallazgo", "hallazgos")} ({_n(s["receipts_total"], "recibo", "recibos")})</span></div>'
        f'<div class="fig1"><div class="big">{s["assets"]}</div>'
        f'<span>{_w(s["assets"], "activo afectado distinto", "activos afectados distintos")}</span></div>'
        f'<div class="fig1"><div class="big">{esc(dur)}</div><span>{esc(_period(meta["period"]))} · '
        f'{_n(act["jobs"], "ejecución", "ejecuciones")}</span></div>'
        '</div>')


def _receipt(r: dict) -> str:
    st = f" → {r['status']}" if r.get("status") else ""
    om_req = (f'<p class="omit">(se omitieron {r["request_omitted"]:,} caracteres)</p>'.replace(",", ".")
              if r.get("request_omitted") else "")
    om_res = (f'<p class="omit">(se omitieron {r["response_omitted"]:,} caracteres)</p>'.replace(",", ".")
              if r.get("response_omitted") else "")
    return (f'<details open><summary>{esc(r.get("method") or "—")} {esc(r.get("url") or "")}{esc(st)} · '
            f'{esc(_dt(r.get("ts")))} · recibo #{esc(r.get("id"))}</summary>'
            f'<div class="lbl">Request</div>{_pre(r.get("request"))}{om_req}'
            f'<div class="lbl">Response</div>{_pre(r.get("response"))}{om_res}</details>')


def _finding(f: dict) -> str:
    rows = [("Clase", esc(f["vuln_class"] or "—")),
            ("Activo", f'<span class="mono">{esc(f["asset"] or "—")}</span>'),
            ("Estado", esc(STATUS_LABEL.get(f["status"], f["status"]))
             + (f' · re-test del {esc(_dt(f["retested_ts"]))}' if f.get("retested_ts") else "")),
            ("Registrado", esc(_dt(f.get("ts"))))]
    if f.get("retest_note"):
        rows.append(("Nota del re-test", esc(f["retest_note"])))
    m = f.get("mitre")
    if m:
        rows.append(("MITRE ATT&amp;CK", f'{esc(m["id"])} — {esc(m["name"])}'
                     + (f' <span class="muted">({esc(m["tactic"])})</span>' if m.get("tactic") else "")))
    c = f.get("compliance")
    if c:
        rows.append(("OWASP Top 10", esc(c.get("owasp") or "—")))
        rows.append(("CWE", esc(", ".join(c.get("cwe") or []) or "—")))
        if "pci" in c:
            rows.append(("PCI-DSS v4", esc(c.get("pci") or "—")))
            rows.append(("ISO/IEC 27001:2022", esc(c.get("iso") or "—")))
            if c.get("ley"):
                rows.append(("Protección de datos", esc(c.get("ley_note") or "Ley 25.326")))
    kv = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows)
    rec = f["receipts"]
    recs = ("".join(_receipt(r) for r in rec) if rec else
            '<div class="note">Sin recibo: la evidencia es la descripción textual del agente.</div>')
    ev = f'<h4>Evidencia</h4>{_pre(f["evidence"])}' if (f.get("evidence") or "").strip() else ""
    basis = f'<p class="basis">Criterio de severidad: {esc(f["severity_basis"])}</p>' if f.get("severity_basis") else ""
    return (f'<article class="finding" id="{esc(f["ref"])}">'
            f'<h3><span class="ref">{esc(f["ref"])}</span>{_mark(f["severity"])}<span>{esc(f["title"] or "(sin título)")}</span></h3>'
            f'<table class="kv"><tbody>{kv}</tbody></table>'
            f'<h4>Reproducción</h4>{_pre(f["reproduce"])}<h4>Remediación</h4>{_pre(f["fix"])}{ev}{basis}'
            f'<h4>Recibos ({len(rec)})</h4>{recs}</article>')


def _scope(sc: dict, meta: dict) -> str:
    if not (sc["in"] or sc["out"] or sc["forbidden"] or sc["stability"]):
        return ('<section class="band" id="alcance"><div class="wrap"><h2>Alcance y reglas de compromiso</h2>'
                '<div class="note">No hay reglas de compromiso registradas para este engagement.</div></div></section>')
    who = ""
    if meta.get("authorized_by"):
        last = meta.get("client") or meta["authorized_by"]
        who = (f'<p>Evaluación autorizada por <b>{esc(meta["authorized_by"])}</b>'
               + (f' en representación de <b>{esc(meta["client"])}</b>' if meta.get("client") else "")
               + ("</p>" if str(last).rstrip().endswith(".") else ".</p>"))
    ins = "".join(f'<tr><td class="mono">{esc(x["value"])}</td><td>{esc(x["kind"])}</td></tr>' for x in sc["in"]) \
        or '<tr><td colspan="2" class="muted">No especificado</td></tr>'
    outs = "".join(f'<li class="mono">{esc(x)}</li>' for x in sc["out"]) or '<li class="muted">Ninguna</li>'
    forb = "".join(f"<li>{esc(x['label'])}</li>" for x in sc["forbidden"]) or '<li class="muted">Ninguna</li>'
    stab = "".join(f"<tr><th>{esc(x['label'])}</th><td>{esc(x['value'])}</td></tr>" for x in sc["stability"])
    extra = f'<h3>Reglas adicionales</h3>{_pre(sc["extra_rules"])}' if sc["extra_rules"].strip() else ""
    recs = ""
    if sc["audit_recs"]:
        recs = ('<h3>Focos solicitados por el cliente</h3><table class="t"><thead><tr><th>Activo</th><th>Tipo</th>'
                '<th>Indicación</th></tr></thead><tbody>'
                + "".join(f'<tr><td class="mono">{esc(a["asset"])}</td><td>{esc(a["kind"])}</td><td>{esc(a["note"])}</td></tr>'
                          for a in sc["audit_recs"]) + "</tbody></table>")
    cc = sc["credentials_count"]
    creds = (f'<p>{_n(cc, "cuenta de prueba provista", "cuentas de prueba provistas")} por el cliente. '
             'Las credenciales no se incluyen en este informe.</p>' if cc else "")
    return (f'<section class="band" id="alcance"><div class="wrap"><h2>Alcance y reglas de compromiso</h2>{who}'
            f'<div class="cols"><div><h3>Objetivos en alcance</h3><table class="t"><thead><tr><th>Objetivo</th>'
            f'<th>Tipo</th></tr></thead><tbody>{ins}</tbody></table>'
            f'<h3>Exclusiones</h3><ul class="plain">{outs}</ul></div>'
            f'<div><h3>Técnicas prohibidas</h3><ul class="plain">{forb}</ul>'
            f'<h3>Límites de estabilidad</h3><table class="kv"><tbody>{stab}</tbody></table>{creds}</div></div>'
            f'{extra}{recs}</div></section>')


def _chains(chains: list[dict]) -> str:
    items = "".join(f'<h3 class="mono">{esc(c["title"])}</h3><ol class="chain">'
                    + "".join(f'<li class="mono">{esc(s)}</li>' for s in c["steps"]) + "</ol>" for c in chains)
    return ('<section class="band" id="rutas"><div class="wrap"><h2>Rutas de ataque</h2>'
            '<p class="lede">Caminos de varios pasos detectados en el grafo de ataque: cómo un hallazgo puntual '
            'permite llegar a un objetivo de alto valor. Corregir el primer eslabón corta la cadena.</p>'
            f'{items}</div></section>')


def _surface(sf: dict) -> str:
    blocks = "".join(f'<div><h3>{esc(lbl)}</h3><ul class="plain">'
                     + "".join(f'<li class="mono">{esc(x)}</li>' for x in sf[k]) + "</ul></div>"
                     for k, lbl in SURFACE_LABEL if sf.get(k))
    return ('<section class="band" id="superficie"><div class="wrap"><h2>Superficie identificada</h2>'
            f'<div class="cols">{blocks}</div></div></section>')


def _activity(act: dict) -> str:
    bs = act["by_status"] or {}
    st = " · ".join(f"{esc(JOB_STATUS.get(k, k or 'sin estado'))}: {v}" for k, v in sorted(bs.items())) or "—"
    head = (f'<table class="kv"><tbody><tr><th>Ejecuciones del agente</th><td>{act["jobs"]}</td></tr>'
            f'<tr><th>Por estado</th><td>{st}</td></tr>'
            f'<tr><th>Duración total</th><td>{esc(_dur(act["duration_ms"]) if act["duration_ms"] else "—")}</td></tr>'
            '</tbody></table>')
    steps = ""
    if act["steps"]:
        rows = "".join(
            f'<tr><td class="num">{i}</td><td>{esc(s["intent"])}'
            + (f'<div class="muted mono">{esc(s["target"])}</div>' if s.get("target") else "")
            + f'</td><td>{esc(s["agent"] or "—")}</td><td>{esc(STEP_STATUS.get(s["status"], s["status"]))}</td>'
            f'<td>{esc(_dt(s["started_ts"]) if s.get("started_ts") else "—")}</td>'
            f'<td>{esc(_dt(s["ended_ts"]) if s.get("ended_ts") else "—")}</td>'
            f'<td>{esc(s["result"] or "—")}</td></tr>' for i, s in enumerate(act["steps"], 1))
        steps = ('<h3>Plan de ataque</h3><div class="ledger"><table class="t"><thead><tr><th class="num">#</th>'
                 '<th>Paso</th><th>Agente</th><th>Estado</th><th>Inicio</th><th>Fin</th><th>Resultado</th></tr>'
                 f'</thead><tbody>{rows}</tbody></table></div>')
    return (f'<section class="band" id="actividad"><div class="wrap"><h2>Actividad</h2>{head}{steps}'
            '</div></section>')


def _loose(rs: list[dict]) -> str:
    return ('<section class="band" id="sueltos"><div class="wrap"><h2>Recibos sueltos</h2>'
            '<p class="lede">Solicitudes grabadas sin un hallazgo asociado, o cuyo hallazgo fue retirado. '
            'Se incluyen como registro de la actividad.</p>'
            + "".join(_receipt(r) for r in rs) + "</div></section>")


def _method(level: str) -> str:
    comp = {"none": "", "owasp": " Cada hallazgo se mapea además a OWASP Top 10 (2021) y CWE.",
            "full": " Cada hallazgo se mapea además a OWASP Top 10 (2021), CWE, PCI-DSS v4, ISO/IEC 27001:2022 "
                    "y, cuando involucra datos personales, a la Ley 25.326."}.get(level, "")
    return ('<section class="band" id="metodologia"><div class="wrap"><h2>Metodología</h2>'
            '<p class="lede">La evaluación siguió las fases de reconocimiento, enumeración, análisis por clase de '
            'vulnerabilidad, validación de explotabilidad con pruebas mínimas y seguras, y reporte, dentro de los '
            'límites de las reglas de compromiso.</p>'
            '<p>Solo se registran como hallazgos las vulnerabilidades verificadas con una prueba reproducible. La '
            'severidad no la decide el agente: la calcula el sistema con criterio estándar, por CVSS de NVD '
            '(reforzado con CISA KEV y EPSS) cuando existe una CVE, o por una rúbrica por clase de vulnerabilidad '
            f'limitada por el impacto efectivamente demostrado.{esc(comp)}</p>'
            '<p>Los recibos son las solicitudes y respuestas HTTP reales que prueban cada hallazgo. Los datos '
            'personales se procesaron tokenizados durante la prueba y se restituyen solo en este informe; los '
            'secretos (cookies de sesión, tokens, encabezados de autorización y contraseñas) se muestran '
            'redactados.</p>'
            '<p class="muted">Prueba de seguridad automatizada: no reemplaza un pentest manual certificado ni una '
            'auditoría formal de cumplimiento.</p></div></section>')


# ----------------------------------------------------------------------------- documento
def render_html(data: dict) -> str:
    meta, s = data["meta"], data["summary"]
    target = meta.get("client") or meta.get("engagement") or "el objetivo"
    kicker = f"Informe de campaña · {target} · {_period(meta['period'])}"
    nav = [("resumen", "Resumen"), ("alcance", "Alcance"), ("hallazgos", "Hallazgos")]
    if data["chains"]:
        nav.append(("rutas", "Rutas de ataque"))
    has_surface = any(data["surface"].get(k) for k, _ in SURFACE_LABEL)
    if has_surface:
        nav.append(("superficie", "Superficie"))
    nav.append(("actividad", "Actividad"))
    if data["loose_receipts"]:
        nav.append(("sueltos", "Recibos sueltos"))
    nav.append(("metodologia", "Metodología"))
    nav_html = "".join(f'<a href="#{a}">{esc(t)}</a>' for a, t in nav)

    findings = data["findings"]
    body_findings = ("".join(_finding(f) for f in findings) if findings
                     else '<p class="lede">No se registraron hallazgos verificados en el período evaluado.</p>')
    sections = [
        _scope(data["scope"], meta),
        f'<section class="band" id="hallazgos"><div class="wrap"><h2>Hallazgos</h2>{body_findings}</div></section>',
    ]
    if data["chains"]:
        sections.append(_chains(data["chains"]))
    if has_surface:
        sections.append(_surface(data["surface"]))
    sections.append(_activity(data["activity"]))
    if data["loose_receipts"]:
        sections.append(_loose(data["loose_receipts"]))
    sections.append(_method(data.get("compliance_level", "none")))

    prep = f" · Preparado por {esc(meta['operator'])}" if meta.get("operator") else ""
    brand = f" · {esc(meta['product'])}" if meta.get("product") else ""
    title = f"Informe de campaña · {meta.get('engagement') or ''} · {_dt(meta['generated_at'], False)}"
    return (
        '<!doctype html><html lang="es"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{esc(META_CSP)}">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="referrer" content="no-referrer">'
        f'<title>{esc(title)}</title><style>{CSS}</style></head><body>'
        '<header class="band" id="resumen"><div class="screen-only hint">Para PDF: Imprimir y Guardar como PDF</div>'
        f'<div class="wrap"><p class="kick">{esc(kicker)}</p><h1>{esc(_verdict(s, target))}</h1>'
        f'<p class="lede">{_lede(data)}</p><div class="top">{_ledger(findings)}{_figs(data)}</div></div></header>'
        f'<nav class="scroll" aria-label="Secciones">{nav_html}</nav>'
        + "".join(sections) +
        '<footer class="band"><div class="wrap">'
        '<p><b>Confidencial.</b> Este documento describe la postura de seguridad del objetivo evaluado. Su '
        'distribución está restringida a las partes autorizadas y debe utilizarse exclusivamente con fines de '
        'remediación.</p>'
        f'<p>Generado el {esc(_dt(meta["generated_at"]))} · ID {esc(meta["report_id"])}{prep}{brand}</p>'
        '</div></footer></body></html>')
