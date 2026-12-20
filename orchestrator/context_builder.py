"""context_builder.py — Arma el CONTEXTO COMPACTO que recibe Claude (ahorro de tokens).

Reune: resumen rodante + ultimos turnos + recall semantico de findings/tools + herramientas
fabricadas disponibles. La idea: Claude recibe lo justo, no el historial crudo.
"""
from __future__ import annotations

from memory import store, vmemory


def build_recon_map(engagement: str, max_items: int = 60) -> str:
    """Mapa compacto del objetivo (recon acumulado). Es lo que evita re-reconocer → ahorra tokens."""
    rows = store.get_recon(engagement)
    if not rows:
        return ""
    grouped: dict[str, list] = {}
    for r in rows:
        grouped.setdefault(r["kind"] or "note", []).append(r)
    order = ["auth", "tech", "endpoint", "surface", "credo", "note"]
    L = ["MAPA DEL OBJETIVO YA CONOCIDO (recon de ataques anteriores — NO re-descubras esto, "
         "andá directo; ampliá con kb_note lo nuevo):"]
    shown = 0
    for kind in order + [k for k in grouped if k not in order]:
        items = grouped.get(kind)
        if not items:
            continue
        L.append(f"  [{kind}]")
        for r in items:
            if shown >= max_items:
                L.append("   … (más en kb_map)")
                return "\n".join(L)
            L.append(f"   - {r['key']}: {(r['value'] or '')[:160]}")
            shown += 1
    return "\n".join(L)


def build_context(engagement: str, message: str) -> str:
    L: list[str] = []

    recon = build_recon_map(engagement)
    if recon:
        L.append(recon)

    digests = store.recent_digests(engagement, limit=8)
    if digests:
        L.append("\nDIGEST DE TURNOS PREVIOS (cada uno resumido UNA vez; sin re-comprimir → no degrada):")
        for d in digests:
            L.append(f"  • {d[:320]}")

    turns = store.recent_turns(engagement, limit=4)
    if turns:
        L.append("\nULTIMOS INTERCAMBIOS:")
        for t in turns:
            role = "Pentester" if t["role"] == "user" else "IA"
            L.append(f"  {role}: {t['text'][:400]}")

    # findings previos — SOLO de este engagement (aislados; no se mezclan otros RoE)
    finds = store.list_findings(engagement, limit=8)
    if finds:
        L.append("\nHALLAZGOS PREVIOS DE ESTE ENGAGEMENT (no re-descubras; verificados):")
        for f in finds:
            L.append(f"  - [{f.get('severity','?')}] {f.get('title','')} ({f.get('asset','')})")

    # herramientas ya fabricadas y reutilizables
    tools = store.list_tools(limit=12)
    if tools:
        L.append("\nHERRAMIENTAS YA FABRICADAS (reutilizalas antes de crear otra; via MCP forge_run):")
        for t in tools:
            L.append(f"  - {t['name']} [{t['lang']}]: {t['description'][:90]} (usos: {t['uses']})")

    return "\n".join(L).strip()
