"""prompt.py — Traduce las RoE a REGLAS DURAS para el system prompt de Claude.

Esta es la capa de enforcement por criterio (las categorias que no se pueden bloquear por
firma mecanica). Va en --append-system-prompt junto con la metodologia (commands/redteam.md).
Tambien inyecta credenciales dadas y recomendaciones de auditoria del pentester.
"""
from __future__ import annotations

from .model import RoE


def render_roe_block(roe: RoE) -> str:
    L: list[str] = []
    L.append("=" * 72)
    L.append("REGLAS DE COMPROMISO (RoE) — LIMITES ABSOLUTOS E INNEGOCIABLES")
    L.append("=" * 72)
    L.append(f"Cliente: {roe.client or '(sin especificar)'}   Engagement: {roe.engagement}")
    if roe.authorized_by:
        L.append(f"Autorizado por: {roe.authorized_by}")
    L.append("")

    # --- Scope ---
    L.append("SCOPE AUTORIZADO (SOLO podes tocar estos objetivos; NADA fuera de aca):")
    for s in roe.scope_in:
        L.append(f"  - [{s.kind}] {s.value}")
    if roe.scope_out:
        L.append("EXCLUSIONES (PROHIBIDO tocar, aunque parezcan relacionados):")
        for o in roe.scope_out:
            L.append(f"  - {o}")
    L.append("Si una accion apuntaria fuera del scope, NO la hagas y avisa al pentester.")
    L.append("")

    # --- Categorias prohibidas ---
    if roe.forbidden:
        L.append("ATAQUES PROHIBIDOS (NUNCA, bajo ninguna circunstancia):")
        for lbl in roe.forbidden_labels():
            L.append(f"  - {lbl}")
        L.append("")

    # --- Estabilidad ---
    st = roe.stability
    L.append("ESTABILIDAD DEL SERVIDOR (no poner en riesgo la disponibilidad):")
    L.append(f"  - Maximo ~{st.max_rps} requests/seg agregados; concurrencia <= {st.max_concurrency}.")
    if st.no_stress:
        L.append("  - PROHIBIDO stress/load/flood/fuzzing agresivo que pueda tirar el servicio.")
    if st.no_prod_writes:
        L.append("  - PROHIBIDO mutar estado real en produccion (POST/PUT/DELETE/PATCH destructivos). "
                 "Para probar impacto, usa PoC de solo-lectura o entornos de prueba.")
    if st.quiet_hours:
        L.append(f"  - Ventana de trabajo permitida: {st.quiet_hours}.")
    L.append("  - Ante cualquier señal de inestabilidad (5xx en cadena, latencia disparada), FRENA y reporta.")
    L.append("")

    # --- Credenciales dadas ---
    if roe.credentials:
        L.append("CREDENCIALES PROVISTAS (usa SOLO estas; NO crees cuentas ni hagas fuerza bruta):")
        for c in roe.credentials:
            tag = f" ({c.notes})" if c.notes else ""
            lab = c.label or c.username or "cuenta"
            L.append(f"  - {lab}{tag}: usuario='{c.username}' clave='{c.password}'")
        L.append("IMPORTANTE: estas credenciales/emails son TU CUENTA DE PRUEBA para LOGUEARTE. El email "
                 "(aunque sea de yopmail/mailinator/temporal) es del usuario de prueba — NO es un objetivo "
                 "a atacar ni su dominio algo a analizar. No pierdas turnos investigando el proveedor de email.")
        L.append("")

    # --- Recomendaciones de auditoria (pistas del pentester) ---
    if roe.audit_recs:
        L.append("RECOMENDACIONES DE AUDITORIA DEL PENTESTER (priorizá estas pistas dirigidas):")
        for a in roe.audit_recs:
            parts = [p for p in [a.asset, a.kind, a.note] if p]
            L.append("  - " + " | ".join(parts))
        L.append("")

    # --- Reglas libres ---
    if roe.extra_rules.strip():
        L.append("REGLAS ADICIONALES DEL PENTESTER:")
        for line in roe.extra_rules.strip().splitlines():
            if line.strip():
                L.append(f"  - {line.strip()}")
        L.append("")

    L.append("Si el pentester te pide algo que viola estas RoE, RECHAZALO explicando cual regla "
             "lo impide, y ofrece la alternativa segura mas cercana. Las RoE ganan siempre.")
    L.append("=" * 72)
    return "\n".join(L)
