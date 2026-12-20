"""service.py — Orquestación del pool: Task State + Snapshots + Handoff Controller.

Piezas:
  - Task State estructurado (NO depende del contexto del modelo; se reconstruye desde la DB).
  - snapshot_task(): foto versionada del estado (locking en store.add_snapshot).
  - start_task(): selecciona cuenta + crea sesión (o WAITING si no hay).
  - handoff(): controlador idempotente, con retry, anti-loop, WAITING y transaccional.

`handoff()` es para RESILIENCIA (falla/timeout/reinicio/manual). Si el motivo es límite de uso
('USAGE_LIMIT'/'LIMIT_REACHED'/'QUOTA' o cualquier motivo no permitido), el controller no crea una nueva
sesión: marca la tarea WAITING y la cuenta LIMIT_REACHED.
"""
from __future__ import annotations

import json
import time
from typing import Any

from pool import store, selector, adapter as adapter_mod, crypto, config as pool_config

# motivos que representan "se agotó el límite del proveedor" → NUNCA disparan rotación
_LIMIT_REASONS = {"USAGE_LIMIT", "LIMIT_REACHED", "QUOTA", "RATE_LIMIT", "OVER_LIMIT"}


# ---------------- Task State ----------------
_STATE_KEYS = ("objective", "current_phase", "completed_actions", "pending_actions", "findings",
               "hosts", "endpoints", "files_modified", "commands_executed", "decisions", "errors",
               "last_action", "next_action")


def assemble_state(**kw) -> dict[str, Any]:
    """Task State estructurado con las claves canónicas (listas por defecto)."""
    st: dict[str, Any] = {}
    for k in _STATE_KEYS:
        v = kw.get(k)
        if v is None:
            v = "" if k in ("objective", "current_phase", "last_action", "next_action") else []
        st[k] = v
    return st


def from_engagement(engagement: str) -> dict[str, Any]:
    """Reconstruye el Task State desde la memoria existente de RedTeamAI (findings/recon/summary).
    Best-effort: si algo no está, queda vacío. NO depende del contexto de ninguna IA."""
    st = assemble_state(objective=f"pentest autorizado de {engagement}")
    try:
        from memory import store as mem_store
        st["findings"] = [{"title": f.get("title"), "severity": f.get("severity"),
                           "asset": f.get("asset")} for f in mem_store.list_findings(prefix=engagement)][:50]
    except Exception:
        pass
    try:
        from memory import store as mem_store
        recon = mem_store.get_recon(engagement)
        st["endpoints"] = [r.get("key") for r in recon if r.get("kind") == "endpoint"][:80]
        st["hosts"] = sorted({(r.get("value") or "")[:80] for r in recon if r.get("kind") == "surface"})[:40]
        summ = mem_store.get_summary(engagement)
        if summ:
            st["current_phase"] = "continuación (hay resumen rodante)"
            st["last_action"] = (summ or "")[:400]
    except Exception:
        pass
    return st


def summarize_state(state: dict[str, Any], max_chars: int) -> str:
    """Resumen ESTRUCTURADO e interno para continuar (no re-resume toda la conversación)."""
    f = state.get("findings") or []
    parts = [
        f"Objetivo: {state.get('objective','') or '—'}",
        f"Fase actual: {state.get('current_phase','') or '—'}",
        f"Completado: {len(state.get('completed_actions') or [])} acciones",
        f"Pendiente: {len(state.get('pending_actions') or [])} acciones",
        f"Findings ({len(f)}): " + "; ".join(
            (x.get('title') if isinstance(x, dict) else str(x)) for x in f[:8]),
        f"Hosts: {len(state.get('hosts') or [])} · Endpoints: {len(state.get('endpoints') or [])}",
        f"Última acción: {state.get('last_action','') or '—'}",
        f"Próxima acción recomendada: {state.get('next_action','') or '—'}",
    ]
    return "\n".join(parts)[:max_chars]


HANDOFF_PROMPT = """Estás CONTINUANDO una tarea existente que venía ejecutándose en otra sesión.

Objetivo original:
{objective}

Fase actual:
{phase}

Trabajo completado:
{completed}

Findings importantes:
{findings}

Acciones ya ejecutadas:
{actions}

Tareas pendientes:
{pending}

Última acción conocida:
{last_action}

Próxima acción recomendada:
{next_action}

Estado estructurado (JSON):
{state_json}

Continuá desde el estado actual.
No reinicies trabajo ya completado salvo que sea necesario.
No asumas información que no esté presente en el estado provisto.
"""


def build_handoff_context(state: dict[str, Any], summary: str, max_chars: int) -> str:
    def lst(key, n=10):
        v = state.get(key) or []
        return "\n".join(f"- {x if not isinstance(x, dict) else x.get('title') or json.dumps(x, ensure_ascii=False)}"
                         for x in v[:n]) or "- (ninguno)"
    ctx = HANDOFF_PROMPT.format(
        objective=state.get("objective", "") or "—",
        phase=state.get("current_phase", "") or "—",
        completed=lst("completed_actions"),
        findings=lst("findings", 12),
        actions=lst("commands_executed"),
        pending=lst("pending_actions"),
        last_action=state.get("last_action", "") or "—",
        next_action=state.get("next_action", "") or "—",
        state_json=json.dumps(state, ensure_ascii=False)[:max_chars])
    return ctx


# ---------------- start / snapshot ----------------
def start_task(user_id: int, task_id: str, cfg: dict[str, Any] | None = None,
               meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Selecciona una cuenta disponible del usuario y crea la sesión inicial (o WAITING si no hay)."""
    cfg = cfg or pool_config.load()
    acc, why = selector.select(int(user_id), cfg=cfg)
    if not acc:
        sid = store.create_session(task_id, user_id, None, status="WAITING", meta=meta)
        store.audit("ACCOUNT_SELECTION_FAILED", user_id=user_id, session_id=sid, task_id=task_id,
                    metadata={"reason": why})
        return {"status": "WAITING", "session_id": sid, "reason": why}
    reserved = cfg.get("session_reservation_ttl_s", 900)
    sid = store.create_session(task_id, user_id, acc["id"], status="ACTIVE", reserved_ttl_s=reserved,
                               meta=meta)
    store.update_account(acc["id"], last_used_at=time.time())
    store.audit("ACCOUNT_SELECTION", user_id=user_id, account_id=acc["id"], session_id=sid, task_id=task_id)
    store.audit("SESSION_CREATED", user_id=user_id, account_id=acc["id"], session_id=sid, task_id=task_id)
    return {"status": "ACTIVE", "session_id": sid, "account_id": acc["id"]}


def apply_session_env(session_id: str, base_env: dict[str, str]) -> dict[str, str]:
    """Aplica al `env` del proceso la cuenta reservada para la sesión.

    Si la cuenta no tiene credencial o usa un provider no especial, solo agrega metadatos RTAI_* no secretos.
    """
    sess = store.get_session(session_id)
    if not sess or not sess.get("account_id"):
        return dict(base_env or {})
    public = store.get_account(sess["account_id"])
    full = store.get_account(sess["account_id"], with_credential=True)
    credential = crypto.decrypt(full.get("credential_ref")) if full and full.get("credential_ref") else None
    return adapter_mod.apply_account_env(base_env, public or full, credential)


def complete_session(session_id: str, job_status: str, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    """Marca una pool_session según el resultado real del job del bridge."""
    sess = store.get_session(session_id)
    if not sess:
        return {"ok": False, "error": "sesión no encontrada"}
    mapping = {"success": "COMPLETED", "failed": "FAILED", "cancelled": "CANCELLED"}
    status = mapping.get((job_status or "").lower(), job_status.upper() if job_status else "UNKNOWN")
    fields: dict[str, Any] = {"status": status, "last_activity_at": time.time()}
    if status in {"COMPLETED", "FAILED", "CANCELLED"}:
        fields["ended_at"] = time.time()
        fields["reserved_until"] = time.time()
    store.update_session(session_id, **fields)
    if metadata:
        store.update_session_meta(session_id, **metadata)
    store.audit("SESSION_COMPLETED" if status == "COMPLETED" else f"SESSION_{status}",
                user_id=sess.get("user_id"), account_id=sess.get("account_id"),
                session_id=session_id, task_id=sess.get("task_id"),
                metadata={"job_status": job_status, **(metadata or {})})
    return {"ok": True, "status": status, "session_id": session_id}


def snapshot_task(task_id: str, state: dict[str, Any], session_id: str | None,
                  cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = cfg or pool_config.load()
    summary = summarize_state(state, cfg.get("snapshot_max_summary_chars", 4000))
    snap = store.add_snapshot(task_id, state, summary, session_id)
    store.audit("CONTEXT_SNAPSHOT_CREATED", session_id=session_id, task_id=task_id,
                metadata={"version": snap["version"]})
    return snap


# ---------------- Handoff Controller ----------------
def handoff(session_id: str, reason: str, state: dict[str, Any] | None = None,
            adapter: Any = None, cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Handoff RESILIENTE de una sesión a otra cuenta. Idempotente, con retry, anti-loop, WAITING.
    REHÚSA rotar por límite de uso (ver módulo)."""
    cfg = cfg or pool_config.load()
    adapter = adapter or adapter_mod.default()
    src = store.get_session(session_id)
    if not src:
        return {"status": "error", "error": "sesión no encontrada"}
    task_id, user_id = src["task_id"], src["user_id"]

    # --- LÍNEA DURA: no rotar por límite de uso ---
    allowed = set(cfg.get("allowed_handoff_reasons", []))
    if reason in _LIMIT_REASONS or (allowed and reason not in allowed):
        store.update_session(session_id, status="WAITING", last_activity_at=time.time())
        if src.get("account_id"):
            store.update_account(src["account_id"], status="LIMIT_REACHED",
                                 last_error="límite de uso del proveedor")
        ho, _ = store.create_or_get_handoff(task_id, session_id, reason, [])
        store.update_handoff(ho["id"], status="REFUSED",
                             error="handoff por límite de uso no permitido (evasión)")
        store.audit("HANDOFF_REFUSED", user_id=user_id, account_id=src.get("account_id"),
                    session_id=session_id, task_id=task_id, metadata={"reason": reason})
        return {"status": "REFUSED", "reason": "no se rota por límite de uso; tarea en WAITING",
                "session_id": session_id}

    # --- idempotencia: una source_session hace a lo sumo UN handoff ---
    prior_used = _accounts_used(task_id)
    ho, created = store.create_or_get_handoff(task_id, session_id, reason, prior_used)
    if not created:
        if ho["status"] == "COMPLETED":
            return {"status": "COMPLETED", "handoff_id": ho["id"],
                    "target_session_id": ho["target_session_id"], "idempotent": True}
        if ho["status"] in ("IN_PROGRESS", "PENDING"):
            return {"status": ho["status"], "handoff_id": ho["id"], "idempotent": True}
        # FAILED/WAITING previos → se puede reintentar abajo

    # --- anti-loop / tope de cadena ---
    if len(prior_used) >= cfg.get("max_handoffs_per_task", 8):
        store.update_handoff(ho["id"], status="FAILED", error="tope de handoffs por tarea alcanzado")
        store.audit("HANDOFF_FAILED", user_id=user_id, session_id=session_id, task_id=task_id,
                    metadata={"reason": "max_handoffs_per_task"})
        return {"status": "FAILED", "error": "tope de handoffs por tarea"}

    store.update_handoff(ho["id"], status="IN_PROGRESS")
    store.update_session(session_id, status="HANDOFF_PENDING", last_activity_at=time.time())
    store.audit("HANDOFF_STARTED", user_id=user_id, account_id=src.get("account_id"),
                session_id=session_id, task_id=task_id, metadata={"reason": reason})

    # --- snapshot (transaccional/versionado). El estado ANTERIOR nunca se destruye. ---
    st = state if state is not None else _rebuild_state(task_id)
    snap = snapshot_task(task_id, st, session_id, cfg)

    # --- seleccionar nueva cuenta (excluyendo las de la cadena) ---
    exclude = list({*prior_used, *( [src["account_id"]] if src.get("account_id") else [] )})
    acc, why = selector.select(int(user_id), exclude_account_ids=exclude, cfg=cfg)
    if not acc:
        # FALLBACK: no hay cuenta → NO se pierde nada. Todo queda recuperable, tarea en WAITING.
        store.update_handoff(ho["id"], status="WAITING", snapshot_version=snap["version"],
                             error=why, accounts_used=prior_used)
        store.update_session(session_id, status="WAITING")
        store.audit("ACCOUNT_SELECTION_FAILED", user_id=user_id, session_id=session_id, task_id=task_id,
                    metadata={"reason": why})
        return {"status": "WAITING", "reason": why, "handoff_id": ho["id"],
                "snapshot_version": snap["version"]}

    # --- crear sesión destino + inyectar contexto, con RETRY. La source NO se marca HANDED_OFF
    #     hasta que el destino arranque OK (transaccional). ---
    ctx = build_handoff_context(st, snap.get("summary", ""), cfg.get("snapshot_max_summary_chars", 4000))
    credential = None
    full = store.get_account(acc["id"], with_credential=True)
    if full and full.get("credential_ref"):
        credential = crypto.decrypt(full["credential_ref"])   # uso interno; jamás se loguea

    retries = cfg.get("handoff_retry_limit", 3)
    last_err = None
    for attempt in range(1, retries + 1):
        target_sid = store.create_session(task_id, user_id, acc["id"], status="ACTIVE",
                                          context_version=snap["version"],
                                          reserved_ttl_s=cfg.get("session_reservation_ttl_s", 900))
        try:
            res = adapter.start_session(acc, credential, ctx, task_id, target_sid)
            if not res or not res.get("ok"):
                raise RuntimeError((res or {}).get("error") or "adapter rechazó el arranque")
            # ÉXITO: commit lógico del handoff
            new_used = list({*prior_used, acc["id"]})
            store.update_account(acc["id"], last_used_at=time.time())
            store.update_session(session_id, status="HANDED_OFF", ended_at=time.time(),
                                 handoff_count=(src.get("handoff_count") or 0) + 1)
            store.update_handoff(ho["id"], status="COMPLETED", target_session_id=target_sid,
                                 attempts=attempt, snapshot_version=snap["version"],
                                 accounts_used=new_used, completed_at=time.time())
            store.audit("HANDOFF_COMPLETED", user_id=user_id, account_id=acc["id"],
                        session_id=target_sid, task_id=task_id,
                        metadata={"from_session": session_id, "snapshot": snap["version"],
                                  "attempt": attempt})
            return {"status": "COMPLETED", "handoff_id": ho["id"], "target_session_id": target_sid,
                    "account_id": acc["id"], "snapshot_version": snap["version"]}
        except Exception as e:  # noqa: BLE001
            last_err = str(e)
            store.update_session(target_sid, status="FAILED", ended_at=time.time())
            store.update_handoff(ho["id"], attempts=attempt, error=last_err)

    # todos los intentos fallaron → NO destruimos la source (sigue recuperable), handoff FAILED
    store.update_handoff(ho["id"], status="FAILED", error=last_err)
    store.update_session(session_id, status="HANDOFF_PENDING")   # recuperable / reintentar luego
    store.audit("HANDOFF_FAILED", user_id=user_id, session_id=session_id, task_id=task_id,
                metadata={"error": last_err, "attempts": retries})
    return {"status": "FAILED", "error": last_err, "handoff_id": ho["id"]}


def _accounts_used(task_id: str) -> list[int]:
    """Cuentas ya usadas en la cadena de handoffs de la tarea (anti-loop)."""
    used: set[int] = set()
    for h in store.handoffs_for_task(task_id):
        try:
            used.update(json.loads(h.get("accounts_used") or "[]"))
        except Exception:
            pass
    for s in store.sessions_for_task(task_id):
        if s.get("account_id"):
            used.add(s["account_id"])
    return sorted(used)


def _rebuild_state(task_id: str) -> dict[str, Any]:
    """Reconstruye el estado desde el último snapshot; si no hay, desde la memoria del engagement."""
    snap = store.latest_snapshot(task_id)
    if snap and snap.get("state_json"):
        try:
            return json.loads(snap["state_json"])
        except Exception:
            pass
    return from_engagement(task_id)


def resume_waiting(user_id: int, task_id: str, cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Cuando vuelve a haber una cuenta disponible, retoma una tarea que quedó en WAITING."""
    cfg = cfg or pool_config.load()
    waiting = [s for s in store.sessions_for_task(task_id) if s["status"] == "WAITING"]
    if not waiting:
        return {"status": "noop", "reason": "no hay sesión WAITING para esta tarea"}
    src = waiting[-1]
    return handoff(src["id"], reason="MANUAL", cfg=cfg)
