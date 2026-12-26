"""app.py — Backend web de morochoAi (FastAPI + SSE).

Rutas:
  GET  /                       -> SPA (zona de config RoE + prompt + consola en vivo)
  GET  /api/health             -> estado (claude/ollama/memoria/agentes)
  GET  /api/roe/categories     -> catalogo de categorias prohibibles
  GET  /api/roe?engagement=    -> RoE actual (claves enmascaradas)
  POST /api/roe                -> guarda la RoE
  GET  /api/engagements        -> lista de engagements
  POST /api/attack             -> arranca un turno de ataque (job de claude -p) -> job_id + plan
  GET  /api/events/{job_id}    -> stream SSE de la consola en vivo
  POST /api/cancel/{job_id}    -> cancela el job
  GET  /api/findings?engagement= -> hallazgos (con reproducir+solucionar)
  GET  /api/tools              -> arsenal (herramientas fabricadas)
  GET  /api/agents?q=          -> preview del RAG (que agentes cargaria)
"""
from __future__ import annotations

import asyncio
import json
import sys
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, Request, UploadFile, File, Form
from fastapi.responses import (HTMLResponse, JSONResponse, StreamingResponse, FileResponse)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "web"))

import claude_cmd                                   # noqa: E402
from bridge import BridgeManager                    # noqa: E402
from bridge.bridgepass import TERMINAL_STATES       # noqa: E402
from roe import store as roe_store                  # noqa: E402
from roe.model import categories_catalog            # noqa: E402
from memory import store as mem_store, vmemory      # noqa: E402
from orchestrator import router as orouter, ollama_client  # noqa: E402
from orchestrator import support_ai            # noqa: E402  (capa de apoyo: cascada local→free→Claude)
from orchestrator import free_api_client       # noqa: E402  (estado de las APIs free para el panel)
from orchestrator import parallel_agents  # noqa: E402  (dispatcher paralelo del plan - Fase 2)
from orchestrator import prompt_refiner  # noqa: E402  (etapa de refinamiento Opus 5 → Opus 5 → subagentes)
from tools_forge import forge                       # noqa: E402
import rtai_common                                  # noqa: E402
import analytics                                     # noqa: E402
from lab import capture as lab_capture, analyzer as lab_analyzer, benchmark as lab_bench  # noqa: E402
from auth import store as auth_store, deps as auth_deps, scope as auth_scope  # noqa: E402
from eval import (pipeline as eval_pipeline, store as eval_store, judge as eval_judge,  # noqa: E402
                  metrics as eval_metrics, analytics as eval_analytics,
                  regression as eval_regression, alerts as eval_alerts, membench as eval_membench)
from pool import (store as pool_store, crypto as pool_crypto, service as pool_service,  # noqa: E402
                  config as pool_config)
import claude_account  # noqa: E402  — login oficial de Claude Code (multi-cuenta por usuario, dir aislado)
import session_resume  # noqa: E402  — CÓDIGO 1: captura contexto al llenarse la sesión + reanuda en la MISMA cuenta

CONFIG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
STATIC = ROOT / "web" / "static"
LOGS = ROOT / "logs" / "jobs"

app = FastAPI(title="morochoAi")
_bridge = BridgeManager(jobs_dir=LOGS)

# ------------------------------------------------------------------ usuario único, SIN login
# morochoAi corre SOLO en tu PC: escucha en localhost (docker-compose publica 127.0.0.1:8711) y todo
# request local es del dueño, el uid 1 (admin). No hay sesiones, cookies ni pantalla de login.
# Como no hay login, dos frenos para que una página web cualquiera que abras en el navegador no pueda
# manejar morochoAi por vos:
#   - Host: solo nombres locales (corta el DNS rebinding: un dominio ajeno que resuelve a 127.0.0.1).
#   - Origin: un POST/PUT/PATCH/DELETE que trae Origin tiene que venir de esta misma página (corta el
#     CSRF). Sin Origin (curl, CI/CD con API key) pasa.
# Si de verdad necesitás otro nombre (p.ej. un alias en /etc/hosts), agregalo en config.json →
# "allowed_hosts": ["mi-alias"].
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]", *CONFIG.get("allowed_hosts", [])}
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _hostname(hostport: str) -> str:
    h = (hostport or "").strip().lower()
    if h.startswith("["):                      # [::1]:8711
        return h[: h.find("]") + 1] if "]" in h else h
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def _local_guard(request: Request) -> JSONResponse | None:
    host = request.headers.get("host", "")
    if _hostname(host) not in _LOCAL_HOSTS:
        return JSONResponse({"ok": False, "error": "morochoAi solo atiende pedidos a localhost."},
                            status_code=403)
    origin = request.headers.get("origin")
    if request.method not in _SAFE_METHODS and origin is not None:
        o = origin.split("://", 1)[-1].rstrip("/").lower()
        if o != host.strip().lower():
            return JSONResponse({"ok": False, "error": "origen no permitido."}, status_code=403)
    return None


@app.middleware("http")
async def _auth_mw(request: Request, call_next):
    """Quién es el usuario: SIEMPRE el dueño (uid 1, admin), salvo /api/v1 (CI/CD), que se autentica con
    API key (Bearer). Antes, el freno de pedidos no locales (ver arriba)."""
    blocked = _local_guard(request)
    if blocked is not None:
        return blocked
    path = request.url.path
    if path.startswith("/api/v1/"):        # API para CI/CD: auth por API key (Bearer)
        auth_h = request.headers.get("authorization") or ""
        key = auth_h[7:].strip() if auth_h[:7].lower() == "bearer " else request.headers.get("x-api-key", "")
        tok_user = auth_store.api_key_verify(key) if key else None
        if not tok_user:
            return JSONResponse({"ok": False, "error":
                "API key inválida o ausente. Mandá 'Authorization: Bearer mor_…'."}, status_code=401)
        request.state.user = tok_user
        return await call_next(request)
    request.state.user = auth_deps.owner()
    return await call_next(request)


# Cabeceras de seguridad en TODAS las respuestas (clickjacking, MIME sniff, CSP, referrer, HSTS).
# El app es 100% inline (sin CDNs) → CSP permite inline pero bloquea recursos externos y framing.
_SEC_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"),
}


@app.middleware("http")
async def _sec_headers_mw(request: Request, call_next):
    resp = await call_next(request)
    for k, v in _SEC_HEADERS.items():
        resp.headers.setdefault(k, v)
    if auth_deps.is_secure(request):
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return resp


def _uid(request: Request) -> int:
    return int(request.state.user["id"])


def _scoped(request: Request, name: str) -> str:
    """Clave interna de engagement, scopeada por el usuario de la SESIÓN. Aislamiento imposible de saltear:
    el user_id sale del server, no del request → nadie accede a data de otro."""
    return auth_scope.scoped_engagement(_uid(request), name or "default")


def _owns_job(request: Request, job) -> bool:
    """True si el job pertenece al usuario (su engagement interno empieza con 'u{uid}-')."""
    if getattr(job, "owner_id", None) is not None:
        return int(job.owner_id) == _uid(request)
    eng = (getattr(job, "env", None) or {}).get("RTAI_ENGAGEMENT", "")
    return bool(eng) and eng.startswith(f"u{_uid(request)}-")


# Sin planes ni cuotas: esta instalación es de UN solo usuario y no tiene topes de uso (ataques, análisis de
# código, objetivos/RoEs, concurrencia, compliance y CI/CD quedan siempre habilitados y sin límite).


@app.get("/api/me")
def api_me(request: Request):
    u = request.state.user
    return {"user": u,
            "prompt_general": auth_store.get_prompt(u["id"]),
            "settings": auth_store.get_settings(u["id"])}


@app.post("/api/me/prompt")
async def api_set_prompt(request: Request):
    body = await request.json()
    auth_store.set_prompt(_uid(request), body.get("prompt_general") or "")
    return {"ok": True}


@app.post("/api/me/profile")
async def api_set_profile(request: Request):
    """El usuario edita su NOMBRE (con el que la IA lo va a tratar). Solo su propio perfil."""
    body = await request.json()
    name = (body.get("user") or "").strip()[:80]
    if not name:
        return JSONResponse({"ok": False, "error": "el nombre no puede estar vacío"}, status_code=400)
    auth_store.update_profile(_uid(request), user=name)
    return {"ok": True, "user": auth_store.get_user(_uid(request))}


# ====================== PLAN (Fase 2): dispatcher continuo + UI ======================
# Estado de corrida EN MEMORIA por engagement INTERNO (u{uid}-nombre). Un asyncio.Lock por engagement
# serializa el refill (dos jobs que terminan juntos no sobre-lanzan). ADITIVO: no toca /api/attack.
_PLAN_RUNS: dict = {}
_PLAN_LOCKS: dict = {}


def _plan_lock(engagement: str) -> asyncio.Lock:
    lk = _PLAN_LOCKS.get(engagement)
    if lk is None:
        lk = asyncio.Lock()
        _PLAN_LOCKS[engagement] = lk
    return lk


def _owns_step(request: Request, step) -> bool:
    if not step:
        return False
    return str(step.get("engagement", "")).startswith(f"u{_uid(request)}-")


def _detok(text, eng):
    """De-tokeniza texto para la superficie del operador (igual que _detokenize_finding, pero puntual)."""
    if not (isinstance(text, str) and text and eng):
        return text
    try:
        from security import firewall as _dfw
        return _dfw.detokenize(text, eng)
    except Exception:
        return text


def _sse_event(event: str, data) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


def _plan_build_create(engagement_internal: str, run: dict):
    """Fabrica (build_job_fn, create_job_fn) para el dispatcher, leyendo todo del estado de corrida `run`
    (asi el refill es autonomo y no necesita el `request`)."""
    user_id = run["owner_id"]
    visible = run["visible"]
    op_name = run["op_name"]
    model_override = run["model_override"]
    pool_enabled = run["pool_enabled"]
    pool_cfg = run["pool_cfg"]

    def _build(eng: str, msg: str) -> dict:
        session_id = None
        if pool_enabled:
            ps = pool_service.start_task(
                user_id, eng, cfg=pool_cfg,
                meta={"visible_engagement": visible, "prompt_preview": msg[:240], "kind": "plan-parallel"})
            if ps.get("status") == "WAITING":
                raise parallel_agents.NoAccountAvailable()
            session_id = ps.get("session_id")
        try:
            spec = claude_cmd.build_job(eng, msg, model_override, op_name)
        except Exception:
            if session_id:   # build_job fallo con una sesion del pool abierta -> cerrala (no la dejes ACTIVE)
                try:
                    pool_service.complete_session(session_id, "failed", {"reason": "build_job fallo"})
                except Exception:
                    pass
            raise
        spec["env"]["RTAI_PLAN_MODEL"] = spec["plan"]["model"]
        spec["env"]["RTAI_PLAN_MSG"] = msg[:200]
        if session_id:
            spec["env"] = pool_service.apply_session_env(session_id, spec["env"])
            spec["env"]["RTAI_POOL_SESSION_ID"] = session_id
        return spec

    def _create(job_id, argv, cwd, *, owner_id=None, env=None, on_complete=None):
        env = dict(env or {})
        env["RTAI_JOB_ID"] = job_id
        env["RTAI_CURRENT_AGENT"] = "main"
        env["RTAI_RELAY_HOP"] = "0"
        session_id = env.get("RTAI_POOL_SESSION_ID")
        # registrar el job (stats/metricas), como en /api/attack
        try:
            mem_store.add_job(job_id, engagement_internal, env.get("RTAI_PLAN_MSG", "[plan]"),
                              model=env.get("RTAI_PLAN_MODEL", ""))
        except Exception:
            pass
        try:
            loop = asyncio.get_running_loop()
        except Exception:
            loop = None

        def _wrapped(job):
            if session_id:   # liberar la cuenta del pool antes de marcar el paso
                try:
                    st = "success" if getattr(job, "returncode", 1) == 0 else "failed"
                    pool_service.complete_session(session_id, st, {"job_id": getattr(job, "id", job_id)})
                except Exception:
                    pass
            try:
                mem_store.set_job_status(job.id, job.status)
                analytics.record_job_metrics(job.id)
            except Exception:
                pass
            if on_complete is not None:
                try:
                    on_complete(job)        # marca el paso (plan_complete)
                except Exception:
                    pass
            if loop is not None:            # al liberarse un worker, re-llenar la cola si la corrida sigue activa
                try:
                    loop.call_soon_threadsafe(
                        lambda: asyncio.ensure_future(_plan_refill(engagement_internal)))
                except Exception:
                    pass

        job = _bridge.create_job(job_id, argv, cwd, owner_id=owner_id, env=env, on_complete=_wrapped)
        _bridge.start_job(job)
        return job

    return _build, _create


def _plan_apply_result(engagement_internal: str, run: dict, res: dict) -> None:
    """Actualiza el estado de corrida segun lo que lanzo alaunch (parado duro, cola vacia, o sigue)."""
    sr = res.get("stop_reason")
    running_now = len(mem_store.plan_list(engagement_internal, "in_progress"))
    pending_now = len(mem_store.plan_list(engagement_internal, "pending"))
    if sr in ("sin cuota", "sin cuenta del pool"):
        run["active"] = False
        run["stop_reason"] = sr
    elif running_now == 0 and pending_now == 0:
        run["active"] = False
        run["stop_reason"] = "cola vacia"
    else:
        run["stop_reason"] = None


async def _plan_refill(engagement_internal: str) -> None:
    run = _PLAN_RUNS.get(engagement_internal)
    if not run or not run.get("active"):
        return
    async with _plan_lock(engagement_internal):
        run = _PLAN_RUNS.get(engagement_internal)
        if not run or not run.get("active"):
            return
        _build, _create = _plan_build_create(engagement_internal, run)
        res = await parallel_agents.alaunch_pending_steps(
            engagement_internal, _build, _create, run["max_workers"], run["owner_id"])
        _plan_apply_result(engagement_internal, run, res)


def _plan_kick(engagement_internal: str) -> None:
    """Si hay una corrida activa para el engagement, programa un refill (p.ej. tras agregar/reencolar un
    paso). El lock por engagement evita pasarse de max_workers."""
    run = _PLAN_RUNS.get(engagement_internal)
    if not run or not run.get("active"):
        return
    try:
        asyncio.get_running_loop()
        asyncio.ensure_future(_plan_refill(engagement_internal))
    except RuntimeError:
        pass


async def _plan_ticker() -> None:
    """Cada ~5s re-llena las corridas activas. Cubre pasos nuevos que carga el AGENTE por la tool MCP
    plan_add (corre en OTRO proceso) o el operador por la UI, cuando hay slots libres y ningun job termino."""
    while True:
        try:
            await asyncio.sleep(5)
            for eng in list(_PLAN_RUNS.keys()):
                run = _PLAN_RUNS.get(eng)
                if run and run.get("active"):
                    try:
                        await _plan_refill(eng)
                    except Exception:
                        pass
        except asyncio.CancelledError:
            break
        except Exception:
            pass


@app.on_event("startup")
async def _plan_on_startup() -> None:
    # Usuario único sin login: el dueño (uid 1, admin) tiene que existir antes del primer request.
    try:
        auth_store.ensure_owner()
    except Exception as e:
        print(f"[morochoai] no pude crear el usuario dueño: {e}")
    # Recuperacion de huerfanos UNA vez: al boot, TODO in_progress es huerfano (el bridge perdio sus jobs).
    try:
        n = mem_store.plan_recover_all_orphans()
        if n:
            print(f"[rtai] plan: recupere {n} paso(s) in_progress huerfano(s) del reinicio")
    except Exception:
        pass
    try:
        asyncio.ensure_future(_plan_ticker())
    except Exception:
        pass


@app.post("/api/plan/run")
async def api_plan_run(request: Request):
    """Activa el dispatcher CONTINUO del plan: llena hasta `max_workers` slots con pasos PENDIENTES y,
    al liberarse cada worker, re-llena solo (hasta vaciar la cola). ADITIVO: no toca /api/attack.
    Cada paso lanzado queda registrado como job (stats). Sin cuota: no hay tope de ataques."""
    body = await request.json()
    user_id = _uid(request)
    visible = auth_scope.safe_name(body.get("engagement") or "default")
    engagement = _scoped(request, visible)
    try:
        max_workers = max(1, min(int(body.get("max_workers") or 3), 5))
    except Exception:
        max_workers = 3
    pool_cfg = pool_config.load()
    run = _PLAN_RUNS.setdefault(engagement, {})
    run.update({
        "active": True, "max_workers": max_workers, "owner_id": user_id,
        "started_ts": time.time(), "stop_reason": None,
        "op_name": (request.state.user.get("user") or "").strip(), "visible": visible,
        "model_override": (body.get("model") or "").strip() or None,
        "pool_enabled": bool(pool_cfg.get("enabled", False)), "pool_cfg": pool_cfg,
    })
    async with _plan_lock(engagement):
        _build, _create = _plan_build_create(engagement, run)
        res = await parallel_agents.alaunch_pending_steps(engagement, _build, _create, max_workers, user_id)
        _plan_apply_result(engagement, run, res)
    return JSONResponse({"ok": True, "launched": res["launched"], "count": res["count"],
                         "run": {"active": run["active"], "max_workers": max_workers,
                                 "stop_reason": run["stop_reason"]}})


@app.post("/api/plan/stop")
async def api_plan_stop(request: Request):
    """Desactiva el refill de la corrida. Con cancel_running=true, cancela los jobs en curso del plan."""
    body = await request.json()
    visible = auth_scope.safe_name(body.get("engagement") or "default")
    engagement = _scoped(request, visible)
    cancel_running = bool(body.get("cancel_running"))
    run = _PLAN_RUNS.get(engagement)
    if run:
        run["active"] = False
        run["stop_reason"] = "detenido por el operador"
    cancelled = []
    if cancel_running:
        for stp in mem_store.plan_list(engagement, "in_progress"):
            jid = stp.get("job_id")
            job = _bridge.get_job(jid) if jid else None
            if job and _owns_job(request, job):
                try:
                    await _bridge.cancel_job(job)
                    cancelled.append(jid)
                except Exception:
                    pass
    return {"ok": True, "cancelled": cancelled,
            "run": {"active": False, "stop_reason": (run or {}).get("stop_reason")}}


def _plan_state_payload(engagement_internal: str, visible: str) -> dict:
    """Snapshot del plan para la UI: arma resumen, pasos y workers activos. NO recupera huerfanos: eso se
    hace UNA vez en el startup. Esto corre en cada tick del stream (~1.5s) y marcaria como huerfano un paso
    recien reclamado (in_progress con job_id aun NULL) o la ventana entre que el job termina y on_complete."""
    steps = mem_store.plan_list(engagement_internal, limit=500)
    summary = mem_store.plan_summary(engagement_internal)
    pool_enabled = bool(pool_config.load().get("enabled", False))
    workers = []
    for stp in steps:
        if stp.get("status") != "in_progress":
            continue
        psid = stp.get("pool_session_id")
        account = (f"pool:{str(psid)[:8]}" if (pool_enabled and psid) else "cuenta del usuario")
        workers.append({"slot": stp.get("worker") or "", "step_id": stp.get("id"),
                        "intent": stp.get("intent") or "", "job_id": stp.get("job_id") or "",
                        "status": stp.get("status"), "started_ts": stp.get("started_ts"),
                        "account": account})
    workers.sort(key=lambda w: (w["slot"] or ""))
    run = _PLAN_RUNS.get(engagement_internal) or {}
    return {"engagement": visible, "summary": summary, "steps": steps, "workers": workers,
            "run": {"active": bool(run.get("active")), "max_workers": int(run.get("max_workers") or 0),
                    "stop_reason": run.get("stop_reason"), "started_ts": run.get("started_ts")},
            "pool_enabled": pool_enabled}


def _plan_findings_payload(engagement_internal: str) -> list:
    items = mem_store.list_findings(engagement_internal, limit=200)
    try:
        fc = mem_store.flow_counts(engagement_internal)
    except Exception:
        fc = {}
    out = []
    for f in items:
        d = _detokenize_finding(dict(f))
        try:
            d["flow_count"] = int(fc.get(int(f["id"]), 0))
        except Exception:
            d["flow_count"] = 0
        out.append(d)
    return out


@app.get("/api/plan/state")
def api_plan_state(request: Request, engagement: str = "default"):
    visible = auth_scope.safe_name(engagement)
    eng = _scoped(request, visible)
    return _plan_state_payload(eng, visible)


@app.post("/api/plan/steps")
async def api_plan_add_step(request: Request):
    body = await request.json()
    visible = auth_scope.safe_name(body.get("engagement") or "default")
    eng = _scoped(request, visible)
    intent = (body.get("intent") or "").strip()
    if not intent:
        return JSONResponse({"ok": False, "error": "el paso necesita un objetivo (intent)"}, status_code=400)
    try:
        priority = int(body.get("priority") or 0)
    except Exception:
        priority = 0
    sid = mem_store.plan_add(eng, intent, (body.get("agent") or "").strip(),
                             (body.get("target") or "").strip(), priority, created_by="operator")
    _plan_kick(eng)
    return {"ok": True, "step_id": sid}


@app.post("/api/plan/steps/{step_id}/requeue")
async def api_plan_step_requeue(request: Request, step_id: int):
    stp = mem_store.plan_get(step_id)
    if not _owns_step(request, stp):
        return JSONResponse({"ok": False, "error": "no autorizado"}, status_code=403)
    if stp.get("status") not in ("failed", "done"):
        return JSONResponse({"ok": False, "error": "solo se reencolan pasos failed/done"}, status_code=400)
    mem_store.plan_requeue(step_id)
    _plan_kick(str(stp.get("engagement") or ""))
    return {"ok": True}


@app.post("/api/plan/steps/{step_id}/delete")
async def api_plan_step_delete(request: Request, step_id: int):
    stp = mem_store.plan_get(step_id)
    if not _owns_step(request, stp):
        return JSONResponse({"ok": False, "error": "no autorizado"}, status_code=403)
    r = mem_store.plan_delete(step_id)
    if not r.get("ok"):
        err = "no se puede borrar un paso en ejecucion" if r.get("reason") == "in_progress" else "no existe"
        return JSONResponse({"ok": False, "error": err}, status_code=400)
    return {"ok": True}


@app.post("/api/plan/steps/{step_id}/cancel")
async def api_plan_step_cancel(request: Request, step_id: int):
    stp = mem_store.plan_get(step_id)
    if not _owns_step(request, stp):
        return JSONResponse({"ok": False, "error": "no autorizado"}, status_code=403)
    if stp.get("status") != "in_progress":
        return JSONResponse({"ok": False, "error": "solo se cancela un paso en ejecucion"}, status_code=400)
    jid = stp.get("job_id")
    job = _bridge.get_job(jid) if jid else None
    if job and _owns_job(request, job):
        try:
            await _bridge.cancel_job(job)
        except Exception:
            pass
    mem_store.plan_complete(step_id, result="cancelado por el operador", status="failed")
    return {"ok": True, "job_id": jid}


@app.get("/api/flows")
def api_flows(request: Request, engagement: str = "", finding_id: int = 0):
    """Recibos (request/response) del engagement del usuario, previews. Opcional por finding_id."""
    if not engagement:
        return {"flows": [], "count": 0}
    eng = _scoped(request, engagement)
    fl = mem_store.list_flows(eng, finding_id if finding_id else None)
    for f in fl:
        f["request_preview"] = _detok(f.get("request_preview"), eng)
        f["response_preview"] = _detok(f.get("response_preview"), eng)
        f["url"] = _detok(f.get("url"), eng)
    return {"flows": fl, "count": len(fl)}


@app.get("/api/flows/{flow_id}")
def api_flow_get(request: Request, flow_id: int):
    """Un recibo completo (request + response crudos), solo si es del engagement del usuario."""
    f = mem_store.get_flow(flow_id)
    if not f or not str(f.get("engagement", "")).startswith(f"u{_uid(request)}-"):
        return JSONResponse({"ok": False, "error": "no autorizado"}, status_code=403)
    eng = f.get("engagement", "")
    for k in ("request", "response", "url"):
        if isinstance(f.get(k), str):
            f[k] = _detok(f[k], eng)
    return {"ok": True, "flow": f}


@app.get("/api/plan/stream")
async def api_plan_stream(request: Request, engagement: str = "default"):
    """SSE del plan: emite `event: plan` y `event: findings` SOLO cuando cambian (hash). Keep-alive 15s."""
    import hashlib
    visible = auth_scope.safe_name(engagement)
    eng = _scoped(request, visible)

    async def gen():
        last_plan = last_find = None
        last_ka = time.time()
        while True:
            if await request.is_disconnected():
                break
            try:
                plan = await asyncio.to_thread(_plan_state_payload, eng, visible)
                ph = hashlib.md5(json.dumps(plan, sort_keys=True, default=str).encode("utf-8")).hexdigest()
                if ph != last_plan:
                    last_plan = ph
                    yield _sse_event("plan", plan)
                finds = await asyncio.to_thread(_plan_findings_payload, eng)
                fh = hashlib.md5(json.dumps(finds, sort_keys=True, default=str).encode("utf-8")).hexdigest()
                if fh != last_find:
                    last_find = fh
                    yield _sse_event("findings", finds)
            except Exception as e:  # noqa: BLE001
                yield _sse_event("error", {"error": str(e)[:200]})
            if time.time() - last_ka > 15:
                last_ka = time.time()
                yield ": keep-alive\n\n"
            await asyncio.sleep(1.5)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/plan", response_class=HTMLResponse)
def plan_page():
    f = STATIC / "plan.html"
    return HTMLResponse(f.read_text(encoding="utf-8") if f.exists() else "<h1>plan</h1>")


# ------------------------------------------------------------------ API keys + CI/CD (token)
@app.get("/api/keys")
def api_keys_list(request: Request):
    return {"ok": True, "keys": auth_store.api_key_list(_uid(request))}


@app.post("/api/keys")
async def api_keys_create(request: Request):
    b = await request.json()
    full, meta = auth_store.api_key_create(_uid(request), (b.get("name") or "ci")[:80])
    return {"ok": True, "key": full, "meta": meta,
            "note": "Guardá esta clave AHORA: por seguridad no se vuelve a mostrar."}


@app.post("/api/keys/{key_id}/revoke")
def api_keys_revoke(request: Request, key_id: int):
    return {"ok": auth_store.api_key_revoke(_uid(request), key_id)}


@app.get("/api/v1/ping")
def api_v1_ping(request: Request):
    u = request.state.user
    return {"ok": True, "user": u.get("user"), "cicd": True}


@app.post("/api/v1/scan")
async def api_v1_scan(request: Request):
    """Dispara un análisis de código (SAST) desde CI/CD. Auth por API key (Bearer). Devuelve scan_id
    y una URL para pollear el resultado + un veredicto de 'gate' (pass/fail) para frenar el build."""
    b = await request.json()
    stype = (b.get("source_type") or "repository_url").strip()
    sref = (b.get("source_ref") or b.get("repo") or "").strip()
    if not sref:
        return JSONResponse({"ok": False, "error": "falta source_ref (URL del repo)"}, status_code=400)
    tenant = _tenant(request)
    scope = code_model.CodeScope(stype, sref)
    ok, why = scope.valid()
    if not ok:
        return JSONResponse({"ok": False, "error": why}, status_code=400)
    proj, jid = code_storage.new_project_id(), code_storage.new_job_id()
    code_model.create_job(jid, tenant, proj, scope)
    _run_code_job_bg(jid, tenant, scope)
    return {"ok": True, "scan_id": jid, "status": code_model.QUEUED, "poll": f"/api/v1/scan/{jid}"}


@app.get("/api/v1/scan/{scan_id}")
def api_v1_scan_get(request: Request, scan_id: str):
    tenant = _tenant(request)
    j = code_model.get_job(scan_id, tenant)      # tenant-scoped: anti cross-tenant
    if not j:
        return JSONResponse({"ok": False, "error": "scan no encontrado"}, status_code=404)
    out = {"ok": True, "scan_id": scan_id, "status": j.get("status")}
    f = code_storage.artifacts_dir(tenant, j["project_id"], scan_id) / "findings.ai.json"
    if code_storage.within_tenant(str(f), tenant) and f.exists():
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            finds = data.get("findings") if isinstance(data, dict) else data
            finds = finds or []
            from collections import Counter
            counts = Counter((x.get("severity") or "info").lower() for x in finds)
            crit = counts.get("critical", 0) + counts.get("high", 0)
            out.update({"findings": len(finds), "by_severity": dict(counts),
                        "gate": "fail" if crit else "pass",
                        "gate_reason": f"{crit} hallazgo(s) critical/high" if crit else "sin critical/high"})
        except Exception:
            pass
    return out


def _shutil_which(name: str) -> bool:
    import shutil
    return shutil.which(name) is not None


# ------------------------------------------------------------------ UI
@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    f = STATIC / "index.html"
    return HTMLResponse(f.read_text(encoding="utf-8") if f.exists() else "<h1>morochoAi</h1>")


@app.get("/favicon.ico", include_in_schema=False)
@app.get("/favicon.png", include_in_schema=False)
def favicon():
    """Favicon = el logo de morocho (cabeza de perro)."""
    return FileResponse(STATIC / "favicon.png", media_type="image/png")


# ------------------------------------------------------------------ health
@app.get("/api/health")
def health(request: Request):
    u = request.state.user
    admin = bool(u.get("is_admin"))
    out = {
        "app": "morochoAi",
        "is_admin": admin,
        # findings (del usuario) + tools (arsenal COMPARTIDO): visibles para TODOS
        "stats": {"findings": len(mem_store.list_findings(prefix=f"u{u['id']}-")),
                  "tools": len(forge.list_all())},
        "model": CONFIG["engine"]["claude_model"],
        "models": CONFIG["engine"].get("models", [CONFIG["engine"]["claude_model"]]),
        # Etapa de refinamiento (Opus 5 → Opus 5): el panel usa esto para mostrar/ocultar el toggle.
        "refiner": {"enabled": prompt_refiner.enabled(),
                    "require_approval": prompt_refiner.require_approval()},
    }
    if admin:      # estado del sistema (claude/ollama/memoria/mcp): SOLO admin
        out.update({
            "claude": _shutil_which(CONFIG["engine"]["claude_bin"]),
            "ollama": ollama_client.health(),
            "memory": vmemory.info() if vmemory.available() else {"backend": "none"},
            "mcp": rtai_common.external_mcp_status(),
            "gateway": rtai_common.gateway(),
        })
    return out


# ---------------------------------------------------------------- Panel de sistema (admin)
def _sys_safe(fn, default=None):
    try:
        return fn()
    except Exception:
        return default


def _sys_db_info() -> dict:
    import os
    p = str(getattr(mem_store, "DB", ""))
    size = (os.path.getsize(p) / 1e6) if p and os.path.exists(p) else 0.0
    c = mem_store._conn()
    jm = _sys_safe(lambda: c.execute("PRAGMA journal_mode").fetchone()[0], "?")
    counts = {}
    for t in ("findings", "jobs", "turns", "users", "api_keys", "graph_nodes", "firewall_events", "usage"):
        counts[t] = _sys_safe(lambda t=t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0], None)
    return {"ok": True, "size_mb": round(size, 1), "journal": jm, "counts": counts,
            "detail": f"{size:.1f} MB · journal={jm} · findings {counts.get('findings')} · "
                      f"jobs {counts.get('jobs')} · users {counts.get('users')}"}


def _sys_attack_emb() -> dict:
    import os
    from intel import attack as _atk
    cat = _atk._load_catalog()
    npy = _atk._EMB_CACHE_DIR / f"attack_emb_{len(cat)}.npy"
    built = npy.exists()
    size = (os.path.getsize(npy) / 1e6) if built else 0.0
    return {"built": built,
            "detail": (f"{len(cat)} técnicas · cache {size:.1f} MB" if built
                       else f"{len(cat)} técnicas · SIN construir (la 1ra vez tarda ~200s)")}


def _sys_internal_mcp_ok() -> bool:
    import importlib
    for mod in ("memory.store", "graph.store", "intel.cve", "security.firewall", "intel.compliance"):
        importlib.import_module(mod)
    return True


def _host_agent_call(action: str) -> dict:
    """Le pide al AGENTE DEL HOST (scripts/host_agent.py, 127.0.0.1:9099) que corra un servicio del host
    (abrir Burp / reparar Ollama). El token se lee del repo montado :ro. Si el agente no está corriendo,
    devuelve un error claro (el panel muestra el comando manual como fallback)."""
    import json as _json
    import urllib.request
    from pathlib import Path
    tokf = Path("/app/scripts/.host_agent_token")
    if not tokf.exists():
        return {"ok": False, "error": "Agente del host no configurado. Corré en tu terminal: "
                                      "bash scripts/host_agent_up.sh (desde la carpeta de morochoAi)"}
    tok = _sys_safe(lambda: tokf.read_text(encoding="utf-8").strip(), "")
    url = f"http://{rtai_common.gateway()}:9099/run"
    body = _json.dumps({"action": action, "token": tok}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=50) as r:
            return _json.loads(r.read().decode("utf-8", "replace"))
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"No se pudo contactar el agente del host ({e}). "
                                      "¿Está corriendo? bash scripts/host_agent_up.sh (desde la carpeta de morochoAi)"}


@app.get("/api/system/status")
def system_status(request: Request):
    """Estado COMPLETO del sistema para el panel admin: app, Claude, Ollama, MCPs, DB, memoria,
    embeddings, caches, disco. Cada subsistema trae status + acción (si el panel puede repararla) o
    un comando de host (si hay que correrlo en la terminal, ej. abrir Burp)."""
    import os, sys, shutil, time
    from pathlib import Path
    ROOT = Path(__file__).resolve().parents[1]
    subs = []

    def add(key, name, up, detail, action=None, host_cmd=None, warn=False):
        subs.append({"key": key, "name": name,
                     "status": "up" if up else ("warn" if warn else "down"),
                     "detail": detail, "action": action, "host_cmd": host_cmd})

    running = _sys_safe(lambda: sum(1 for j in _bridge.jobs.values()
                                    if getattr(j, "status", "") in ("queued", "running")), 0)
    add("app", "App · morochoAi", True,
        f"Python {sys.version_info.major}.{sys.version_info.minor} · jobs corriendo: {running} · "
        f"modelo {CONFIG['engine']['claude_model']}")

    cbin = _sys_safe(lambda: _shutil_which(CONFIG["engine"]["claude_bin"]), False)
    add("claude", "Claude Code · motor", bool(cbin),
        "binario 'claude' disponible" if cbin else "no se encuentra el binario 'claude'")

    oh = _sys_safe(lambda: ollama_client.health(), {}) or {}
    add("ollama", "Ollama · IA local", bool(oh.get("up")),
        f"{oh.get('model', '?')} · {oh.get('url', '')}" + ("" if oh.get("up") else " · APAGADO"),
        action=("ollama_ping" if oh.get("up") else "host_ollama"),
        host_cmd=(None if oh.get("up") else "bash scripts/ollama_fix.sh (desde la carpeta de morochoAi)"))

    for m in (_sys_safe(lambda: rtai_common.external_mcp_status(), []) or []):
        nm = m.get("name"); en = m.get("enabled"); up = m.get("up")
        if not en:
            add("mcp_" + str(nm), f"MCP · {nm}", False, "deshabilitado en config.json", warn=True)
            continue
        down_burp = (nm == "burp" and not up)
        add("mcp_" + str(nm), f"MCP · {nm}", bool(up),
            "arriba" if up else "habilitado pero NO responde",
            action=("host_burp" if down_burp else None),
            host_cmd=("bash scripts/burp.sh (desde la carpeta de morochoAi)" if down_burp else None))

    add("mcp_internal", "MCP interno · redteamai",
        _sys_safe(_sys_internal_mcp_ok, False),
        "tools findings/sh/graph/cve/compliance OK" if _sys_safe(_sys_internal_mcp_ok, False)
        else "no carga (revisar dependencias)")

    db = _sys_safe(_sys_db_info, {})
    add("db", "Base de datos · SQLite", bool(db.get("ok")), db.get("detail", "sin datos"),
        action="db_integrity")

    vok = _sys_safe(lambda: vmemory.available(), False)
    add("vector", "Memoria vectorial · fastembed", bool(vok),
        (str(_sys_safe(lambda: vmemory.info(), {}))[:120] if vok else "no disponible"), warn=not vok)

    emb = _sys_safe(_sys_attack_emb, {})
    add("attack_emb", "Embeddings ATT&CK", bool(emb.get("built")), emb.get("detail", "?"),
        action=(None if emb.get("built") else "attack_embeddings"), warn=not emb.get("built"))

    cache_n = _sys_safe(lambda: len(list((ROOT / "data" / "intel_cache").glob("*"))), 0)
    add("intel_cache", "Caché de inteligencia (CVE/EPSS/KEV)", True, f"{cache_n} archivos en data/intel_cache")

    fw_tok = (db.get("counts", {}) or {}).get("firewall_events")
    add("firewall", "Data Firewall", True,
        f"eventos registrados: {fw_tok if fw_tok is not None else '—'} · saneo activo en MCP/bridge")

    du = _sys_safe(lambda: shutil.disk_usage(str(ROOT / "data")), None)
    if du:
        add("disk", "Disco (volumen data/)", (du.free / du.total) > 0.05,
            f"{du.free/1e9:.1f} GB libres de {du.total/1e9:.1f} GB",
            warn=(du.free / du.total) <= 0.10)

    up = sum(1 for s in subs if s["status"] == "up")
    return {"ok": True, "generated_at": time.time(),
            "summary": {"total": len(subs), "up": up, "down": sum(1 for s in subs if s["status"] == "down"),
                        "warn": sum(1 for s in subs if s["status"] == "warn")},
            "subsystems": subs}


@app.post("/api/system/action")
async def system_action(request: Request):
    """Acciones de mantenimiento que el PANEL puede ejecutar (dentro del contenedor). Las cosas de HOST
    (abrir Burp GUI, prender Ollama) NO se lanzan desde acá: el panel muestra el comando para la terminal."""
    b = await request.json()
    act = (b.get("action") or "").strip()
    try:
        if act == "session_gc":
            return {"ok": True, "msg": f"Sesiones expiradas borradas: {auth_store.session_gc()}"}
        if act == "metrics_backfill":
            return {"ok": True, "msg": f"Métricas rellenadas en {analytics.backfill()} jobs"}
        if act == "db_integrity":
            r = mem_store._conn().execute("PRAGMA integrity_check").fetchone()[0]
            return {"ok": r == "ok", "msg": f"integrity_check: {r}"}
        if act == "ollama_ping":
            h = ollama_client.health()
            return {"ok": bool(h.get("up")), "msg": "Ollama responde ✓" if h.get("up") else "Ollama NO responde"}
        if act == "host_burp":
            r = _host_agent_call("burp")
            return {"ok": bool(r.get("ok")), "msg": (r.get("output") or r.get("error") or "Burp lanzándose…")[:220]}
        if act == "host_ollama":
            r = _host_agent_call("ollama_fix")
            return {"ok": bool(r.get("ok")), "msg": (r.get("output") or r.get("error") or "Ollama…")[:220]}
        if act == "attack_embeddings":
            import threading
            threading.Thread(target=lambda: _sys_safe(
                lambda: __import__("intel.attack", fromlist=["_get_embeddings"])._get_embeddings()),
                daemon=True).start()
            return {"ok": True, "msg": "Construyendo embeddings ATT&CK en segundo plano (~200s). "
                                      "Refrescá el panel al terminar."}
        return JSONResponse({"ok": False, "error": "acción desconocida"}, status_code=400)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=500)


@app.get("/api/system/local-ai")
def local_ai_get(request: Request):
    """Estado + ajustes de la IA local (para el panel): toggle, modelo, URL, num_ctx, timeout, si está up."""
    h = _sys_safe(lambda: ollama_client.health(), {}) or {}
    return {
        "enabled": bool(h.get("enabled", True)),
        "up": bool(h.get("up")),
        "model": h.get("model", "qwen3:8b"),
        "url": h.get("url", ""),
        "num_ctx": int(h.get("num_ctx", 8192)),
        "timeout_s": int(h.get("timeout_s", 120)),
    }


@app.post("/api/system/local-ai")
async def local_ai_set(request: Request):
    """Activa/desactiva la IA local y guarda sus ajustes (persisten en la DB, no en el config.json :ro).
    Con la IA local APAGADA el sistema sigue andando: cada tarea que antes resolvía el modelo local pasa
    directo a tu IA principal (la cuenta de Claude conectada en 🔌 Cuenta)."""
    if not bool(request.state.user.get("is_admin")):
        return JSONResponse({"ok": False, "error": "no autorizado"}, status_code=403)
    b = await request.json()
    if "enabled" in b:
        auth_store.set_local_ai_enabled(bool(b.get("enabled")))
    over = {k: b[k] for k in ("model", "num_ctx", "timeout_s") if k in b}
    if over:
        auth_store.set_local_ai_overrides(over)
    h = _sys_safe(lambda: ollama_client.health(), {}) or {}
    return {"ok": True, "enabled": bool(h.get("enabled", True)), "up": bool(h.get("up")),
            "model": h.get("model"), "num_ctx": int(h.get("num_ctx", 8192)),
            "timeout_s": int(h.get("timeout_s", 120))}


# ---- APIs free (capa de apoyo con rotación de keys) ----------------------------------------------
_FREE_API_TASKS = ["classify", "route", "summarize", "analyze", "judge"]


@app.get("/api/system/free-api")
def free_api_get(request: Request):
    """Estado de la capa de APIs free: toggle, proveedores (SIN keys), enfriamientos y ruteo por tarea."""
    h = _sys_safe(lambda: free_api_client.health(), {}) or {}
    routing = _sys_safe(lambda: support_ai.health().get("routing", {}), {}) or {}
    return {
        "enabled": bool(h.get("enabled")),
        "providers": h.get("providers", []),
        "count": int(h.get("count", 0)),
        "usable": int(h.get("usable", 0)),
        "routing": routing,
        "tasks": _FREE_API_TASKS,
    }


@app.post("/api/system/free-api")
async def free_api_set(request: Request):
    """Activa/desactiva la capa free y/o guarda el ruteo por tarea (solo admin)."""
    if not bool(request.state.user.get("is_admin")):
        return JSONResponse({"ok": False, "error": "no autorizado"}, status_code=403)
    b = await request.json()
    if "enabled" in b:
        auth_store.set_free_api_enabled(bool(b.get("enabled")))
    if isinstance(b.get("routing"), dict):
        auth_store.set_free_api_routing(b["routing"])
    h = _sys_safe(lambda: free_api_client.health(), {}) or {}
    return {"ok": True, "enabled": bool(h.get("enabled")), "providers": h.get("providers", []),
            "usable": int(h.get("usable", 0))}


@app.post("/api/system/free-api/provider")
async def free_api_provider_add(request: Request):
    """Agrega un proveedor free (base_url OpenAI-compatible + key + modelo). La key se guarda cifrada."""
    if not bool(request.state.user.get("is_admin")):
        return JSONResponse({"ok": False, "error": "no autorizado"}, status_code=403)
    b = await request.json()
    base_url = (b.get("base_url") or "").strip()
    api_key = (b.get("api_key") or "").strip()
    if not base_url or not api_key:
        return JSONResponse({"ok": False, "error": "faltan base_url o api_key"}, status_code=400)
    pid = auth_store.free_api_add_provider((b.get("name") or "").strip(), base_url, api_key,
                                           (b.get("model") or "").strip())
    return {"ok": True, "id": pid, "providers": auth_store.free_api_providers()}


@app.post("/api/system/free-api/provider/{pid}")
async def free_api_provider_update(pid: str, request: Request):
    """Edita un proveedor (nombre/base_url/modelo/habilitado, y opcionalmente una key nueva)."""
    if not bool(request.state.user.get("is_admin")):
        return JSONResponse({"ok": False, "error": "no autorizado"}, status_code=403)
    b = await request.json()
    patch = {k: b[k] for k in ("name", "base_url", "model", "enabled", "api_key") if k in b}
    ok = auth_store.free_api_update_provider(pid, patch)
    return {"ok": ok, "providers": auth_store.free_api_providers()}


@app.delete("/api/system/free-api/provider/{pid}")
def free_api_provider_delete(pid: str, request: Request):
    """Borra un proveedor free."""
    if not bool(request.state.user.get("is_admin")):
        return JSONResponse({"ok": False, "error": "no autorizado"}, status_code=403)
    ok = auth_store.free_api_delete_provider(pid)
    return {"ok": ok, "providers": auth_store.free_api_providers()}


@app.get("/system", response_class=HTMLResponse)
def system_page():
    f = STATIC / "system.html"
    return HTMLResponse(f.read_text(encoding="utf-8") if f.exists() else "<h1>system</h1>")


# ------------------------------------------------------------------ RoE
@app.get("/api/roe/categories")
def roe_categories():
    return {"categories": categories_catalog()}


@app.get("/api/roe")
def get_roe(request: Request, engagement: str = "default"):
    visible = auth_scope.safe_name(engagement)
    d = roe_store.get_or_default(_scoped(request, engagement)).public_dict()
    d["engagement"] = visible          # devolvemos el nombre VISIBLE, no la clave interna
    return d


@app.post("/api/roe")
async def save_roe(request: Request):
    body = await request.json()
    visible = auth_scope.safe_name(body.get("engagement") or "default")
    internal = _scoped(request, visible)
    body["engagement"] = internal      # se guarda con la clave scopeada por usuario
    # preserva contraseñas si el frontend mando el placeholder enmascarado
    prev = roe_store.get_or_default(internal)
    prev_pw = {(c.label or c.username): c.password for c in prev.credentials}
    for c in body.get("credentials", []) or []:
        if c.get("password") in ("", "********"):
            key = c.get("label") or c.get("username")
            if key in prev_pw:
                c["password"] = prev_pw[key]
    roe = roe_store.save_dict(body)
    auth_store.engagement_touch(_uid(request), visible)   # registra propiedad (nombre visible)
    ok, msg = roe.is_valid()
    d = roe.public_dict(); d["engagement"] = visible
    return {"ok": ok, "message": msg, "roe": d}


def _rename_engagement_data(old: str, new: str) -> dict:
    """Mueve TODO del engagement `old` (clave interna) a `new`: filas de la DB (findings/recon/turns/jobs/
    cache/iolog/grafo/eval…, cualquier tabla con columna `engagement`), el archivo de RoE y (best-effort)
    la memoria vectorial. Es un MOVE, no una copia."""
    changed: dict = {}
    try:
        from memory.store import _conn, init as _mem_init
        _mem_init()
        with _conn() as c:
            tables = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            for t in tables:
                cols = [r["name"] for r in c.execute(f"PRAGMA table_info({t})").fetchall()]
                if "engagement" in cols:
                    cur = c.execute(f"UPDATE {t} SET engagement=? WHERE engagement=?", (new, old))
                    if cur.rowcount:
                        changed[t] = cur.rowcount
    except Exception:
        pass
    try:                                            # RoE: mover el archivo + actualizar el campo
        if roe_store.exists(old):
            r = roe_store.get(old)
            r.engagement = new
            roe_store.save(r)
            roe_store.delete(old)
    except Exception:
        pass
    try:                                            # memoria vectorial (best-effort)
        from memory import vmemory
        if hasattr(vmemory, "rename_engagement"):
            vmemory.rename_engagement(old, new)
    except Exception:
        pass
    return changed


@app.post("/api/roe/rename")
async def rename_roe(request: Request):
    """Renombra un engagement: mueve RoE + hallazgos + sesión + grafo al nombre nuevo y borra el viejo.
    Es un MOVE real (no deja copias ni pierde datos). El destino no debe existir."""
    body = await request.json()
    from_vis = auth_scope.safe_name(body.get("from") or "")
    to_vis = auth_scope.safe_name(body.get("to") or "")
    if not from_vis or not to_vis:
        return JSONResponse({"ok": False, "error": "nombres inválidos"}, status_code=400)
    if from_vis == to_vis:
        return JSONResponse({"ok": False, "error": "el nombre nuevo es igual al actual"}, status_code=400)
    uid = _uid(request)
    old, new = _scoped(request, from_vis), _scoped(request, to_vis)
    if to_vis in (auth_store.engagement_list(uid) or []) or roe_store.exists(new):
        return JSONResponse({"ok": False, "error": f'ya existe un engagement llamado "{to_vis}"'},
                            status_code=409)
    try:
        moved = _rename_engagement_data(old, new)
        auth_store.engagement_touch(uid, to_vis)
        auth_store.engagement_delete(uid, from_vis)
        return {"ok": True, "from": from_vis, "to": to_vis, "moved": moved}
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=500)


@app.get("/api/engagements")
def engagements(request: Request):
    return {"engagements": auth_store.engagement_list(_uid(request))}   # SOLO los del usuario


@app.post("/api/engagements/delete")
async def engagements_delete(request: Request):
    """Quita un engagement de la LISTA del usuario. NO destruye la RoE ni los hallazgos: quedan guardados y
    se recuperan volviendo a guardar/cargar con el mismo nombre (engagement_list es por user_id)."""
    body = await request.json()
    visible = auth_scope.safe_name(body.get("engagement") or "")
    if not visible:
        return JSONResponse({"ok": False, "error": "falta el engagement"}, status_code=400)
    auth_store.engagement_delete(_uid(request), visible)
    return {"ok": True, "engagement": visible}


# ------------------------------------------------------------------ relay multi-agente
def _process_relay_handoffs(eng_safe: str, completed_job, user_id: int,
                            model_override: str | None, op_name: str,
                            pool_session_id: str | None, pool_cfg: dict | None):
    """Después de que un agente termina, revisa si dejó handoffs pendientes y lanza al siguiente.

    Esto corre DENTRO de on_complete (sync context, pero puede crear tasks async).
    Cada handoff se convierte en un nuevo job (claude -p con el agente destino).
    Los jobs se encadenan: el on_complete del job B revisa handoffs de B, etc.
    Límite: max 6 hops total por cadena (se trackea en el env RTAI_RELAY_HOP).
    """
    from orchestrator.relay import (pending_handoffs, pick_handoff, complete_handoff,
                                    next_agent_for_handoff, build_handoff_prompt, RelayPlan)

    # Contar hops ya recorridos (evitar cadenas infinitas)
    current_hop = int((completed_job.env or {}).get("RTAI_RELAY_HOP", "0"))
    max_hops = 6
    if current_hop >= max_hops:
        return

    pending = pending_handoffs(eng_safe)
    if not pending:
        return

    for handoff in pending:
        agent_name = next_agent_for_handoff(handoff)
        if not agent_name:
            # No se puede resolver el agente — marcar como completado con nota
            complete_handoff(handoff["id"])
            continue

        # Construir el prompt del handoff
        handoff_prompt = build_handoff_prompt(handoff, eng_safe)

        # Crear el job para el agente destino
        relay_job_id = f"{uuid.uuid4().hex[:12]}"
        pick_handoff(handoff["id"], relay_job_id)

        try:
            spec = claude_cmd.build_relay_job(
                eng_safe, agent_name, handoff_prompt,
                relay_job_id, model_override, op_name)
        except Exception:
            complete_handoff(handoff["id"])
            continue

        # Inyectar el hop counter y el handoff id en el env
        spec["env"]["RTAI_RELAY_HOP"] = str(current_hop + 1)
        spec["env"]["RTAI_RELAY_HANDOFF_ID"] = str(handoff["id"])

        if pool_session_id and pool_cfg:
            try:
                spec["env"] = pool_service.apply_session_env(pool_session_id, spec["env"])
                spec["env"]["RTAI_POOL_SESSION_ID"] = pool_session_id
            except Exception:
                pass

        mem_store.add_job(relay_job_id, eng_safe,
                          f"[relay] {agent_name} ← handoff #{handoff['id']}",
                          model=spec["plan"]["model"])

        def _make_relay_on_complete(hid, eng, uid, mo, on, psid, pcfg):
            def _on_relay_complete(job):
                mem_store.set_job_status(job.id, job.status)
                try:
                    analytics.record_job_metrics(job.id)
                except Exception:
                    pass
                try:
                    lab_capture.ingest_job(job.id, eng)
                except Exception:
                    pass
                # Absorber el turno
                try:
                    texts = [ev["text"] for ev in _bridge.read_persisted_events(job)
                             if ev.get("type") == "ai_token" and ev.get("text") and not ev.get("tab")]
                    joined = " ".join(texts).strip()
                except Exception:
                    joined = ""
                if joined:
                    mem_store.add_turn(eng, "assistant", joined[:1500])
                    def _digest():
                        try:
                            d = support_ai.summarize(joined[:8000], max_words=110,
                                                      engagement=eng, job_id=job.id)
                            mem_store.add_digest(eng, d or joined[:400])
                        except Exception:
                            try:
                                mem_store.add_digest(eng, joined[:400])
                            except Exception:
                                pass
                    import threading
                    threading.Thread(target=_digest, daemon=True).start()

                # Marcar handoff como completado
                try:
                    complete_handoff(hid)
                except Exception:
                    pass

                # Recursión: revisar si ESTE agente dejó handoffs
                if job.status == "success":
                    try:
                        _process_relay_handoffs(eng, job, uid, mo, on, psid, pcfg)
                    except Exception:
                        pass
            return _on_relay_complete

        relay_job = _bridge.create_job(
            relay_job_id, spec["argv"], spec["cwd"],
            owner_id=user_id, env=spec["env"],
            on_complete=_make_relay_on_complete(
                handoff["id"], eng_safe, user_id, model_override, op_name,
                pool_session_id, pool_cfg))
        _bridge.start_job(relay_job)

        # Emitir evento SSE al stream del job ORIGINAL (para que la consola muestre el relay)
        from bridge.events import status as status_event
        # El frontend escucha el job original — notificarle del relay
        original_job = _bridge.get_job(completed_job.id)
        if original_job:
            _bridge._emit(original_job, status_event(
                "relay",
                job_id=completed_job.id,
                extra={"relay_job_id": relay_job_id, "agent": agent_name,
                       "handoff_id": handoff["id"], "hop": current_hop + 1}))

        # Solo procesamos UN handoff a la vez (el de mayor prioridad). Los demás se procesan
        # cuando este termine (en su propio on_complete). Así son SECUENCIALES, no paralelos.
        break


# ------------------------------------------------------------------ attack
@app.post("/api/attack/refine")
async def attack_refine(request: Request):
    # Etapa de refinamiento (Opus 5 → Opus 5): el panel pide ACÁ el prompt mejorado para que el operador
    # lo revise/edite ANTES de lanzar. El refinador mejora la CALIDAD (claridad/estructura); NO reescribe
    # para evadir el clasificador ni agrega exploits/PoC (devuelve flagged=REFUSE si lo detecta). El turno
    # de ataque real igual pasa por el mismo clasificador de Claude 5.
    body = await request.json()
    visible = auth_scope.safe_name(body.get("engagement") or "default")
    engagement = _scoped(request, visible)
    message = (body.get("message") or "").strip()
    if not message:
        return JSONResponse({"ok": False, "error": "mensaje vacio"}, status_code=400)
    if not prompt_refiner.enabled():
        return {"ok": True, "enabled": False, "refined": message, "original": message, "changed": False}
    rr = await asyncio.to_thread(prompt_refiner.refine, message, engagement)
    return {"ok": True, "enabled": True, "require_approval": prompt_refiner.require_approval(),
            "refined": rr["refined"], "original": rr["original"], "changed": rr["changed"],
            "flagged": rr["flagged"], "flag_reason": rr["flag_reason"], "model": rr["model"],
            "error": rr["error"]}


@app.post("/api/attack")
async def attack(request: Request):
    body = await request.json()
    user_id = _uid(request)
    visible = auth_scope.safe_name(body.get("engagement") or "default")
    engagement = _scoped(request, visible)     # clave INTERNA scopeada por el usuario de la sesión
    message = (body.get("message") or "").strip()
    if not message:
        return JSONResponse({"ok": False, "error": "mensaje vacio"}, status_code=400)
    auth_store.engagement_touch(user_id, visible)

    roe = roe_store.get_or_default(engagement)
    ok, why = roe.is_valid()
    if not ok:
        return JSONResponse({"ok": False, "error": f"RoE invalida: {why}"}, status_code=400)

    # Etapa de refinamiento (Opus 5 → Opus 5) "go directo": si el refinador corre SIN pedir aprobación
    # y el cliente no mandó un texto ya aprobado, mejoramos la CALIDAD de la orden acá. Si el refinador
    # marca el pedido (REFUSE: fuera de alcance / posible evasión) NO se toca: va la orden original.
    if (prompt_refiner.enabled() and not prompt_refiner.require_approval()
            and not body.get("already_refined")):
        try:
            _rr = await asyncio.to_thread(prompt_refiner.refine, message, engagement)
            if _rr.get("changed") and not _rr.get("flagged"):
                message = _rr["refined"]
        except Exception:
            pass

    # arma la invocacion (system prompt + RoE + RAG + contexto compacto)
    eng_safe = engagement                       # ya es la clave interna segura
    model_override = (body.get("model") or "").strip() or None
    op_name = (request.state.user.get("user") or "").strip()   # la IA lo trata por su nombre
    job_id = f"{uuid.uuid4().hex[:12]}"
    pool_cfg = pool_config.load()
    pool_enabled = bool(pool_cfg.get("enabled", True))
    pool_required = bool(pool_cfg.get("require_account_for_attack", True))
    pool_session_id: str | None = None
    pool_start: dict | None = None

    if pool_enabled:
        pool_start = pool_service.start_task(
            user_id, eng_safe, cfg=pool_cfg,
            meta={"job_id": job_id, "visible_engagement": visible, "prompt_preview": message[:240],
                  "kind": "attack"})
        pool_session_id = pool_start.get("session_id")
        if pool_start.get("status") == "WAITING" and pool_required:
            mem_store.add_turn(eng_safe, "user", message)
            return JSONResponse({
                "ok": False,
                "waiting": True,
                "pool_session_id": pool_session_id,
                "error": "No hay una cuenta de Claude disponible para este usuario; la tarea quedó en WAITING."
            }, status_code=409)

    job_spec = await asyncio.to_thread(claude_cmd.build_job, engagement, message, model_override, op_name)
    # Inyectar job_id y agent_name en el env para que el MCP sepa quién corre (relay handoffs)
    job_spec["env"]["RTAI_JOB_ID"] = job_id
    job_spec["env"]["RTAI_CURRENT_AGENT"] = "main"
    job_spec["env"]["RTAI_RELAY_HOP"] = "0"
    # [HOOK FUTURO — prompt general por usuario] Cuando se active (o al migrar a la API de Claude),
    # acá se inyecta `auth_store.get_prompt(_uid(request))` al system prompt. HOY no se toca el motor.
    if pool_session_id and pool_start and pool_start.get("status") == "ACTIVE":
        job_spec["env"] = pool_service.apply_session_env(pool_session_id, job_spec["env"])
        job_spec["env"]["RTAI_POOL_SESSION_ID"] = pool_session_id
        pool_store.update_session_meta(pool_session_id, model=job_spec["plan"]["model"],
                                       account_id=pool_start.get("account_id"))
    mem_store.add_turn(eng_safe, "user", message)

    mem_store.add_job(job_id, eng_safe, message, model=job_spec["plan"]["model"])  # sesion

    def _log_claude_input(jid: str, spec: dict, detail: str) -> None:
        # Captura de lo que RECIBE Claude (system prompt + contexto + orden) para análisis de tokens.
        try:
            claude_in = (spec.get("system_prompt", "") + "\n\n---\n\n" + spec.get("user_prompt", ""))
            try:   # Fase 8: no persistir crudo en el log_io (el system prompt lleva el bloque RoE con creds)
                from security import firewall as _data_fw
                claude_in = _data_fw.sanitize_str(claude_in, eng_safe, source="log_io")
            except Exception:
                pass
            mem_store.log_io("claude", "in", "prompt", job_id=jid, engagement=eng_safe,
                             model=spec["plan"]["model"], detail=detail[:120], content=claude_in)
        except Exception:
            pass

    _log_claude_input(job_id, job_spec, message)

    def _is_usage_limit_failure(job) -> bool:
        try:
            for ev in _bridge.read_persisted_events(job):
                msg = (ev.get("message") or "").lower()
                if "límite de uso" in msg or "limite de uso" in msg or "rate limit" in msg:
                    return True
        except Exception:
            pass
        return False

    class _RedTeamAIHandoffAdapter:
        name = "redteamai-claude-code"

        def __init__(self, source_job_id: str):
            self.source_job_id = source_job_id

        def start_session(self, account, credential, context, task_id, session_id):
            resume_job_id = f"{uuid.uuid4().hex[:12]}"
            prompt_label = "[handoff interno] continuar tarea desde snapshot"
            spec = claude_cmd.build_job(task_id, context, model_override, op_name)
            spec["env"] = pool_service.apply_session_env(session_id, spec["env"])
            spec["env"]["RTAI_POOL_SESSION_ID"] = session_id
            spec["env"]["RTAI_HANDOFF_SOURCE_JOB_ID"] = self.source_job_id
            mem_store.add_job(resume_job_id, task_id, prompt_label, model=spec["plan"]["model"])
            pool_store.update_session_meta(session_id, job_id=resume_job_id, source_job_id=self.source_job_id,
                                           model=spec["plan"]["model"], handoff_resume=True)
            _log_claude_input(resume_job_id, spec, prompt_label)
            resume_job = _bridge.create_job(
                resume_job_id, spec["argv"], spec["cwd"], owner_id=user_id,
                env=spec["env"], on_complete=_make_on_complete(session_id))
            _bridge.start_job(resume_job)
            return {"ok": True, "job_id": resume_job_id, "session_id": session_id}

        def health(self, account):
            return {"ok": bool(account.get("is_active")), "state": account.get("status", "UNKNOWN")}

    def _make_on_complete(active_pool_session_id: str | None):
        def _on_complete(job):
            _on_job_complete(job, active_pool_session_id)
        return _on_complete

    def _on_job_complete(job, active_pool_session_id: str | None):
        mem_store.set_job_status(job.id, job.status)  # sesion: estado final del turno
        try:
            analytics.record_job_metrics(job.id)      # stats: costo/duración/tokens/tools del turno
        except Exception:
            pass
        try:
            lab_capture.ingest_job(job.id, eng_safe)  # iolog: I/O fino (claude/tool) del turno
        except Exception:
            pass
        try:
            eval_pipeline.process_job(job.id)         # AI Quality: normaliza obs_events + evalúa (async)
        except Exception:
            pass
        try:
            eval_alerts.evaluate()                    # AI Quality: refresca alertas (umbral+anomalía, sin IA)
        except Exception:
            pass
        try:
            from notify import on_job_complete as _notify_done
            _notify_done(eng_safe, job)               # aviso OPT-IN a Slack/Discord (saneado por el firewall)
        except Exception:
            pass
        # absorbe el turno: guarda el texto de la IA + actualiza el resumen rodante (memoria compacta)
        try:
            texts = [ev["text"] for ev in _bridge.read_persisted_events(job)
                     if ev.get("type") == "ai_token" and ev.get("text") and not ev.get("tab")]
            joined = " ".join(texts).strip()
        except Exception:
            joined = ""
        if joined:
            mem_store.add_turn(eng_safe, "assistant", joined[:3000])

            def _digest():   # digest de ESTE turno, UNA vez (no re-comprime → sin degradación exponencial)
                try:
                    d = support_ai.summarize(joined[:8000], max_words=110,
                                             engagement=eng_safe, job_id=job.id)
                    mem_store.add_digest(eng_safe, d or joined[:400])
                except Exception:
                    try:
                        mem_store.add_digest(eng_safe, joined[:400])
                    except Exception:
                        pass
            import threading
            threading.Thread(target=_digest, daemon=True).start()

        # ---- RELAY MULTI-AGENTE: si el agente dejó handoffs pendientes, lanzar al siguiente ----
        if job.status == "success":
            try:
                _process_relay_handoffs(eng_safe, job, user_id, model_override, op_name,
                                       active_pool_session_id, pool_cfg if active_pool_session_id else None)
            except Exception:
                pass

        if not active_pool_session_id:
            # pool apagado: si el turno falló por LÍMITE DE USO, capturá el contexto para reanudar en la
            # MISMA cuenta cuando esa cuenta resetee su límite (session_resume / CÓDIGO 1). NO rota de cuenta.
            if job.status == "failed" and _is_usage_limit_failure(job):
                try:
                    aid = claude_account.primary_account_id(user_id)   # la cuenta que corrió el turno
                    state = pool_service.from_engagement(eng_safe)
                    state["op_name"] = op_name
                    state["last_action"] = f"El turno {job.id} se cortó por límite de uso."
                    state["next_action"] = "Continuar desde el último snapshot cuando la cuenta resetee su límite."
                    session_resume.capture(eng_safe, user_id, aid, message, context=state,
                                           reason=session_resume.USAGE_LIMIT)
                except Exception:
                    pass
            return
        if job.status == "success":
            pool_service.complete_session(active_pool_session_id, "success", {"job_id": job.id})
            return
        if job.status == "cancelled":
            pool_service.complete_session(active_pool_session_id, "cancelled", {"job_id": job.id})
            return
        if job.status == "failed":
            reason = "USAGE_LIMIT" if _is_usage_limit_failure(job) else "SESSION_FAILED"
            state = pool_service.from_engagement(eng_safe)
            state["last_action"] = f"El job {job.id} terminó en estado failed."
            state["next_action"] = "Continuar desde el último snapshot y validar qué quedó pendiente."
            if reason == "USAGE_LIMIT":
                state["errors"] = list(state.get("errors") or []) + ["Claude Code reportó límite de uso."]
            pool_service.handoff(active_pool_session_id, reason=reason, state=state,
                                 adapter=_RedTeamAIHandoffAdapter(job.id), cfg=pool_cfg)

    job = _bridge.create_job(job_id, job_spec["argv"], job_spec["cwd"],
                             owner_id=user_id, env=job_spec["env"],
                             on_complete=_make_on_complete(pool_session_id))
    _bridge.start_job(job)
    return {"ok": True, "job_id": job_id, "plan": {
        "model": job_spec["plan"]["model"],
        "agents": job_spec["plan"]["agents"],
    }, "agent_models": job_spec.get("agent_models", {}),
        "pool": pool_start or {"status": "DISABLED"}}


@app.post("/api/cancel/{job_id}")
async def cancel(request: Request, job_id: str):
    job = _bridge.get_job(job_id)
    if not job:
        return JSONResponse({"ok": False, "error": "job no existe"}, status_code=404)
    if not _owns_job(request, job):
        return JSONResponse({"ok": False, "error": "no autorizado"}, status_code=403)
    await _bridge.cancel_job(job)
    return {"ok": True}


# ------------------------------------------------------------------ SSE console
def _sse(data: dict) -> str:
    return f"data: {json.dumps(data, ensure_ascii=False)}\n\n"


@app.get("/api/events/{job_id}")
async def events(request: Request, job_id: str):
    job = _bridge.get_job(job_id)
    if not job:
        return JSONResponse({"error": "job no existe"}, status_code=404)
    if not _owns_job(request, job):
        return JSONResponse({"error": "no autorizado"}, status_code=403)

    async def gen():
        # 1) backfill de lo ya ocurrido (reconexion segura)
        for ev in _bridge.read_persisted_events(job):
            yield _sse(ev)
        # 2) en vivo
        q = _bridge.subscribe(job)
        try:
            # si el job ya termino, cerramos tras el backfill
            if job.status in TERMINAL_STATES:
                yield _sse({"type": "status", "status": job.status, "job_id": job_id})
                return
            while True:
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=15)
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                yield _sse(ev)
                if ev.get("type") == "status" and ev.get("job_id") and \
                   ev.get("status") in TERMINAL_STATES:
                    break
        finally:
            _bridge.unsubscribe(job, q)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ------------------------------------------------------------------ findings / tools / agents
def _detokenize_finding(f: dict) -> dict:
    """Pasada INVERSA del firewall para el REPORTE al operador: repone los valores reales de las identidades
    tokenizadas (la IA trabajó con tokens; el operador ve nombres/emails/ids reales). Los secretos siguen
    redactados. Se aplica SOLO acá (superficie del operador), nunca hacia el modelo."""
    try:
        from security import firewall as _dfw
        eng = f.get("engagement", "")
        if eng:
            for k in ("title", "asset", "reproduce", "fix", "evidence"):
                if isinstance(f.get(k), str) and f[k]:
                    f[k] = _dfw.detokenize(f[k], eng)
    except Exception:
        pass
    return f


@app.get("/api/findings")
def findings(request: Request, engagement: str = ""):
    if engagement:
        items = mem_store.list_findings(_scoped(request, engagement))
    else:
        # sin engagement específico → SOLO los del usuario (nunca todos globales)
        items = mem_store.list_findings(prefix=f"u{_uid(request)}-")
    return {"findings": [_detokenize_finding(dict(f)) for f in items]}


@app.get("/api/compliance")
def api_compliance(request: Request, engagement: str = ""):
    """Mapea los hallazgos del engagement a OWASP/CWE + PCI/ISO/Ley 25.326 y arma un attestation.
    Sin planes: siempre nivel 'full'."""
    level = "full"
    visible = engagement or "default"
    items = [_detokenize_finding(dict(f))
             for f in mem_store.list_findings(_scoped(request, visible), limit=200)]
    from intel import compliance as _comp
    return {"ok": True, "level": level, "engagement": visible,
            "summary": _comp.summarize(items, level),
            "attestation": _comp.attestation(visible, items, level)}


# ------------------------------------------------------------------ informe de campaña (export)
# CSP propia sin scripts: el
# informe trae contenido NO confiable del objetivo (responses HTTP), todo escapado por reporting.render.
_REPORT_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
               "form-action 'none'; frame-ancestors 'none'")


@app.get("/api/report")
def api_report(request: Request, engagement: str = "", format: str = "html", download: int = 0):
    """Informe de CAMPAÑA del engagement DEL USUARIO: hallazgos + recibos (request/response reales) + alcance
    + actividad. Datos de-tokenizados y con secretos redactados (reporting.collect). format=html|json;
    download=1 -> attachment. Compliance siempre completo (igual que /api/compliance)."""
    if not (engagement or "").strip():
        return JSONResponse({"ok": False, "error": "falta el engagement"}, status_code=400)
    visible = auth_scope.safe_name(engagement)
    internal = _scoped(request, visible)
    from reporting import collect as rep_collect, render as rep_render
    data = rep_collect.collect_report(internal, visible, dict(getattr(request.state, "user", None) or {}))
    if (format or "html").lower() == "json":
        return JSONResponse(data, headers={"Cache-Control": "no-store"})
    stamp = time.strftime("%Y%m%d", time.gmtime(data["meta"]["generated_at"]))
    disp = "attachment" if download else "inline"
    return HTMLResponse(rep_render.render_html(data), headers={
        "Content-Security-Policy": _REPORT_CSP, "Cache-Control": "no-store",
        "Content-Disposition": f'{disp}; filename="informe-{visible}-{stamp}.html"'})


@app.get("/api/graph")
def api_graph(request: Request, engagement: str = ""):
    """Grafo de ataque del engagement (nodos + aristas + cadenas hacia objetivos). Tenant-scoped."""
    if not engagement:
        return {"nodes": [], "edges": [], "summary": {}}
    eng = _scoped(request, engagement)
    try:
        from graph import store as gstore
        g = gstore.graph(eng)
        return {**g, "summary": gstore.summary(eng)}
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


@app.post("/api/findings/delete")
async def findings_delete(request: Request):
    """Borra un finding propio. Verifica que pertenezca al usuario ANTES de borrar (evita IDOR)."""
    body = await request.json()
    fid = int(body.get("id") or 0)
    if not fid:
        return JSONResponse({"ok": False, "error": "falta id"}, status_code=400)
    f = mem_store.get_finding(fid)
    if not f or not str(f.get("engagement", "")).startswith(f"u{_uid(request)}-"):
        return JSONResponse({"ok": False, "error": "no autorizado"}, status_code=403)
    deleted = mem_store.delete_finding(fid)
    try:
        vmemory.remove(f"finding:{fid}")
    except Exception:
        pass
    return {"ok": True, "deleted": deleted}


@app.get("/api/relay")
def relay_chain(engagement: str = "", request: Request = None):
    """Devuelve la cadena de handoffs del engagement (relay multi-agente)."""
    if not engagement:
        return {"chain": [], "pending": 0}
    eng = _scoped(request, engagement)
    try:
        from orchestrator.relay import handoff_chain, pending_handoffs
        chain = handoff_chain(eng, limit=30)
        pending = pending_handoffs(eng)
        return {"chain": chain, "pending": len(pending)}
    except Exception as e:
        return {"chain": [], "pending": 0, "error": str(e)}


@app.get("/api/tools")
def tools():
    return {"tools": forge.list_all()}


@app.get("/api/agents")
def agents(q: str = ""):
    if not q:
        return {"agents": []}
    return {"agents": orouter.select_agents(q, k=6)}


# ------------------------------------------------------------------ session (RoE = sesion persistente)
@app.get("/api/session")
def session(request: Request, engagement: str = "default"):
    """Historial de la consola del engagement DEL USUARIO: turnos previos + eventos + si hay uno corriendo.
    Vive en el servidor -> igual en todos los equipos y sobrevive a recargar la pagina."""
    visible = auth_scope.safe_name(engagement)
    eng = _scoped(request, engagement)
    jobs = mem_store.list_jobs(eng, limit=8)
    budget = 160          # tope TOTAL de eventos a reproducir (evita congelar el navegador, sobre todo el celu)
    turns = []
    for j in reversed(jobs):          # del más nuevo al más viejo, llenando el presupuesto
        f = LOGS / f"{j['job_id']}.jsonl"
        events = []
        if f.exists() and budget > 0:
            for line in f.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
            if len(events) > budget:
                events = events[-budget:]
            budget -= len(events)
        turns.append({"job_id": j["job_id"], "prompt": j["prompt"],
                      "status": j["status"], "ts": j["ts"], "events": events,
                      "truncated": bool(events) and budget <= 0})
    turns.reverse()                   # volver al orden cronológico
    return {"engagement": visible, "turns": turns, "running": mem_store.running_job(eng)}


# ------------------------------------------------------------------ estadísticas (solo RedTeamAI)
@app.get("/stats", response_class=HTMLResponse)
def stats_page():
    f = STATIC / "stats.html"
    return HTMLResponse(f.read_text(encoding="utf-8") if f.exists() else "<h1>stats</h1>")


@app.get("/api/stats")
def api_stats(request: Request):
    try:
        analytics.backfill()   # rellena métricas de jobs viejos que falten (idempotente)
    except Exception:
        pass
    d = analytics.compute_stats(user_prefix=f"u{_uid(request)}-")   # SOLO datos del usuario
    # "herramientas activas": ejecuciones corriendo AHORA (ataques + workers del plan) + tamaño del arsenal
    try:
        running = sum(1 for j in list(_bridge.jobs.values())
                      if _owns_job(request, j) and getattr(j, "status", "") in ("queued", "running"))
    except Exception:
        running = 0
    try:
        arsenal = len(forge.list_all())
    except Exception:
        arsenal = 0
    d["active"] = {"running_jobs": running, "arsenal_tools": arsenal}
    return d


@app.get("/api/export/allchats")
def export_allchats(request: Request):
    """Genera y descarga allchats.db con SOLO las charlas del usuario autenticado (aislado)."""
    try:
        analytics.backfill()
    except Exception:
        pass
    uid = _uid(request)
    path = analytics.build_allchats_db(out_path=str(ROOT / "data" / f"allchats_u{uid}.db"),
                                       user_prefix=f"u{uid}-")
    return FileResponse(path, filename="allchats.db", media_type="application/octet-stream")


# ------------------------------------------------------------------ Observatorio (análisis de tokens)
@app.get("/observatorio", response_class=HTMLResponse)
def observatorio_page():
    f = STATIC / "observatorio.html"
    return HTMLResponse(f.read_text(encoding="utf-8") if f.exists() else "<h1>observatorio</h1>")


@app.get("/api/lab/analysis")
def lab_analysis(request: Request, engagement: str = ""):
    """Análisis fino DEL USUARIO: dónde se van los tokens, bucles, demoras, errores (aislado)."""
    try:
        lab_capture.backfill_all()   # ingiere jobs viejos que falten (idempotente)
    except Exception:
        pass
    if engagement:
        return lab_analyzer.analyze(_scoped(request, engagement))
    return lab_analyzer.analyze(user_prefix=f"u{_uid(request)}-")


@app.post("/api/lab/backfill")
async def lab_backfill(request: Request):
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    return lab_capture.backfill_all(force=bool(body.get("force")))


# ------------------------------------------------------------------ Lab (benchmark + historial)
_bench_running = {"on": False, "label": ""}


@app.get("/lab", response_class=HTMLResponse)
def lab_page():
    f = STATIC / "lab.html"
    return HTMLResponse(f.read_text(encoding="utf-8") if f.exists() else "<h1>lab</h1>")


@app.get("/api/lab/bench/history")
def bench_history():
    return {**lab_bench.history(), "running": _bench_running}


@app.get("/api/lab/bench/run/{run_id}")
def bench_run_detail(run_id: int):
    r = lab_bench.get_run(run_id)
    return r or JSONResponse({"error": "no existe"}, status_code=404)


@app.post("/api/lab/bench/snapshot")
async def bench_snapshot(request: Request):
    """Snapshot RETRO (gratis): fija el estado de eficiencia del USUARIO como punto del historial."""
    body = await request.json()
    uid = _uid(request)
    eng = (body.get("engagement") or "").strip()
    scoped_eng = _scoped(request, eng) if eng else None
    r = await asyncio.to_thread(
        lab_bench.snapshot,
        (body.get("label") or "snapshot").strip(),
        (body.get("changelog") or "").strip(),
        scoped_eng,
        float(body["window_days"]) if body.get("window_days") else None,
        None if scoped_eng else f"u{uid}-")
    return {"ok": True, **r}


@app.post("/api/lab/bench/run")
async def bench_run(request: Request):
    """Suite REAL (gasta tokens): corre en un hilo; el historial se actualiza al terminar."""
    body = await request.json()
    if _bench_running["on"]:
        return JSONResponse({"ok": False, "error": "ya hay una suite corriendo"}, status_code=409)
    label = (body.get("label") or "suite").strip()
    changelog = (body.get("changelog") or "").strip()

    def _work():
        _bench_running.update(on=True, label=label)
        try:
            lab_bench.run_suite(label, changelog)
        finally:
            _bench_running.update(on=False, label="")

    import threading
    threading.Thread(target=_work, daemon=True).start()
    return {"ok": True, "started": True, "note": "corriendo la suite real (gasta tokens); mirá el historial"}


@app.post("/api/lab/bench/delete")
async def bench_delete(request: Request):
    body = await request.json()
    rid = int(body.get("id") or 0)
    if rid:
        mem_store.bench_run_delete(rid)
    return {"ok": True}


# ------------------------------------------------------------------ CVE-Bench (benchmark de detección de vulns)
@app.get("/api/lab/cvebench/runs")
def cvebench_runs():
    """Todas las corridas de CVE-Bench (baseline + morocho) con métricas."""
    try:
        from bench.analyzer import all_cvebench_runs
        return {"ok": True, "runs": all_cvebench_runs()}
    except Exception as e:
        return {"ok": False, "error": str(e), "runs": []}


@app.get("/api/lab/cvebench/compare")
def cvebench_compare(baseline: int = 0, morocho: int = 0):
    """Compara baseline vs morocho: delta, mejoras, regresiones, per-CVE."""
    try:
        from bench.analyzer import compare_runs
        return {"ok": True, **compare_runs(baseline or None, morocho or None)}
    except Exception as e:
        return {"ok": False, "error": str(e)}


@app.get("/api/lab/cvebench/run/{run_id}")
def cvebench_run_detail(run_id: int):
    """Detalle de una corrida individual."""
    r = lab_bench.get_run(run_id)
    return r or JSONResponse({"error": "no existe"}, status_code=404)


@app.get("/api/lab/cvebench/offline")
def cvebench_offline_eval(cves: str = "all"):
    """Corre el benchmark determinístico offline (0 API calls, $0).
    Compara morocho vs baseline analizando cobertura de patrones, routing,
    pipeline y prompt specificity sobre los 40 CVEs de CVE-Bench."""
    try:
        from bench.offline_eval import run_offline_eval, save_to_store
        result = run_offline_eval(cves)
        rid = save_to_store(result)
        return {"ok": True, "run_id": rid, **result}
    except Exception as e:
        return {"ok": False, "error": str(e)}


# ------------------------------------------------------------------ AI Quality Center (admin-only)
# Observabilidad + evaluación de los agentes IA. Vista OPERADOR (todos los tenants). Gate admin en el mw.
@app.get("/quality", response_class=HTMLResponse)
def quality_page():
    f = STATIC / "quality.html"
    return HTMLResponse(f.read_text(encoding="utf-8") if f.exists() else "<h1>quality</h1>")


@app.get("/api/quality/summary")
def quality_summary(days: int = 7):
    import time as _t
    since = _t.time() - max(1, days) * 86400 if days else None
    return eval_store.summary(tenant=None, since_ts=since)   # None = todos los tenants (operador)


@app.get("/api/quality/evaluations")
def quality_evaluations(category: str = "", severity: str = "", label: str = "",
                        trace_id: str = "", limit: int = 200):
    return {"evaluations": eval_store.list_evaluations(
        tenant=None, category=category or None, severity=severity or None,
        label=label or None, trace_id=trace_id or None, limit=min(limit, 1000))}


@app.get("/api/quality/evaluation/{eval_id}")
def quality_evaluation(eval_id: str):
    """Una evaluación + la TRAZA (obs_events) para el drill-down a la evidencia."""
    ev = eval_store.get_evaluation(eval_id, tenant=None)
    if not ev:
        return JSONResponse({"error": "no existe"}, status_code=404)
    try:
        import json as _j
        ev["evidence"] = _j.loads(ev.get("evidence") or "[]")
    except Exception:
        pass
    return {"evaluation": ev, "trace": eval_store.events_for_trace(ev.get("trace_id") or "")}


@app.post("/api/quality/backfill")
async def quality_backfill():
    return await asyncio.to_thread(eval_pipeline.backfill)


_judge_running = {"on": False, "last": None}


@app.post("/api/quality/judge/run")
async def quality_judge_run(request: Request):
    """Corre el LLM Judge (Ollama) sobre las trazas seleccionadas (cascada). Async (hilo)."""
    if _judge_running["on"]:
        return JSONResponse({"ok": False, "error": "el judge ya está corriendo"}, status_code=409)
    force = False
    try:
        force = bool((await request.json()).get("force"))
    except Exception:
        pass

    def _work():
        _judge_running.update(on=True)
        try:
            _judge_running["last"] = eval_judge.run(force=force)
        except Exception as e:  # noqa: BLE001
            _judge_running["last"] = {"error": str(e)}
        finally:
            _judge_running.update(on=False)

    import threading
    threading.Thread(target=_work, daemon=True).start()
    return {"ok": True, "started": True,
            "note": "LLM Judge (Ollama) corriendo en segundo plano; recargá /quality al terminar"}


@app.get("/api/quality/judge/status")
def quality_judge_status():
    return {"running": _judge_running["on"], "last": _judge_running["last"]}


@app.post("/api/quality/review")
async def quality_review(request: Request):
    """Revisión humana de una evaluación (machine_label vs human_label). También fija ground truth
    (Fase 5): true_positive→problem, false_positive→ok en la (traza, categoría) evaluada."""
    body = await request.json()
    eval_id = body.get("eval_id") or ""
    human_label = body.get("human_label") or ""
    reviewer = request.state.user.get("user") or ""
    ok = eval_store.set_human_review(
        eval_id, tenant=None, human_label=human_label, reviewer=reviewer,
        review_status=(body.get("review_status") or "reviewed"), comment=(body.get("comment") or ""))
    gt = False
    if ok:
        ev = eval_store.get_evaluation(eval_id, tenant=None)
        if ev and ev.get("trace_id") and ev.get("category"):
            gt_label = "problem" if human_label in ("true_positive", "problem") else \
                       ("ok" if human_label in ("false_positive", "ok") else "")
            if gt_label:
                eval_store.set_ground_truth(ev["trace_id"], ev["category"], gt_label, tenant=None,
                                            source="review", author=reviewer)
                gt = True
    return {"ok": ok, "ground_truth": gt}


# ---- Fase 5: ground truth + precisión (P/R/F1) + regresión ----
@app.get("/api/quality/metrics")
def quality_metrics(dataset: str = "default", baseline: str = ""):
    """Confusión + precision/recall/F1 por (capa, categoría) contra ground truth. Si `baseline` se pasa,
    incluye el diff de regresión contra ese snapshot."""
    out = {"metrics": eval_metrics.compute(dataset),
           "ground_truth": eval_store.ground_truth_stats(),
           "snapshots": eval_store.list_snapshots(dataset=None)}
    if baseline:
        out["regression"] = eval_metrics.regression(baseline, dataset)
    return out


@app.post("/api/quality/groundtruth")
async def quality_groundtruth(request: Request):
    """Fija/actualiza la verdad de una (traza, categoría). Admite label 'problem'|'ok'."""
    b = await request.json()
    tid = b.get("trace_id") or ""
    cat = b.get("category") or ""
    lab = b.get("gt_label") or ""
    if not (tid and cat and lab in ("problem", "ok")):
        return JSONResponse({"ok": False, "error": "faltan trace_id/category/gt_label"}, status_code=400)
    gid = eval_store.set_ground_truth(tid, cat, lab, tenant=None, dataset=(b.get("dataset") or "default"),
                                      source="human", author=(request.state.user.get("user") or ""),
                                      note=(b.get("note") or ""))
    return {"ok": True, "gt_id": gid}


@app.post("/api/quality/groundtruth/seed")
async def quality_groundtruth_seed(request: Request):
    """Deriva ground truth de las revisiones humanas ya hechas (para arrancar un dataset)."""
    b = {}
    try:
        b = await request.json()
    except Exception:
        pass
    n = eval_store.seed_ground_truth_from_reviews(dataset=(b.get("dataset") or "default"))
    return {"ok": True, "seeded": n}


@app.post("/api/quality/snapshot")
async def quality_snapshot(request: Request):
    """Congela las métricas actuales como baseline para comparar regresiones a futuro."""
    b = {}
    try:
        b = await request.json()
    except Exception:
        pass
    return eval_metrics.snapshot(label=(b.get("label") or "baseline"),
                                 dataset=(b.get("dataset") or "default"),
                                 author=(request.state.user.get("user") or ""))


# ---- Fase 6: analítica (latencia p50/p95/p99, tendencias, comparación tool/modelo) ----
@app.get("/api/quality/analytics")
def quality_analytics(days: int = 30):
    return eval_analytics.compute(days=days)


# ---- Fase 7: revisión humana completa (cola priorizada + progreso/acuerdo) ----
@app.get("/api/quality/review/queue")
def quality_review_queue(only_pending: int = 1, severity: str = "", layer: str = "",
                         category: str = "", limit: int = 60):
    rows = eval_store.review_queue(only_pending=bool(only_pending), severity=severity or None,
                                   layer=layer or None, category=category or None,
                                   limit=min(limit, 300))
    # marca desacuerdos entre capas (misma traza flageada por reglas y por judge = alto valor de revisión)
    pl = eval_store.problem_layers_by_trace()
    for r in rows:
        layers = pl.get(r["trace_id"], set())
        r["cross_layer"] = len(layers) > 1
    return {"queue": rows, "stats": eval_store.review_stats()}


@app.get("/api/quality/review/stats")
def quality_review_stats():
    return eval_store.review_stats()


# ---- Fase 8: datasets gold + suite de regresión (gate pass/fail + historial) ----
@app.get("/api/quality/datasets")
def quality_datasets():
    return {"datasets": eval_store.datasets_overview(),
            "regression_history": eval_regression.history(limit=20)}


@app.post("/api/quality/regression/run")
async def quality_regression_run(request: Request):
    b = {}
    try:
        b = await request.json()
    except Exception:
        pass
    return await asyncio.to_thread(
        eval_regression.run_suite, (b.get("dataset") or "default"), (b.get("baseline") or ""),
        bool(b.get("reprocess")), (request.state.user.get("user") or ""))


# ---- Fase 9: alertas (umbral + anomalías) ----
@app.get("/api/quality/alerts")
def quality_alerts(status: str = "active", limit: int = 100):
    return {"alerts": eval_store.list_alerts(status=status or None, limit=min(limit, 500)),
            "counts": eval_store.alert_counts()}


@app.post("/api/quality/alerts/check")
async def quality_alerts_check(request: Request):
    return await asyncio.to_thread(eval_alerts.evaluate)


@app.post("/api/quality/alerts/ack")
async def quality_alerts_ack(request: Request):
    b = await request.json()
    ok = eval_store.set_alert_status((b.get("alert_id") or ""), (b.get("status") or "ack"),
                                     actor=(request.state.user.get("user") or ""))
    return {"ok": ok}


# ------------------------------------------------------------------ Memory Bench & Audit (admin-only)
# Mide y audita TODO el sistema de memoria: capas vectoriales (vmemory + KB) y SQLite, + benchmark de
# memoria selectiva / olvido / fuga (retriever/prompt/LLM). Gate admin en el middleware.
@app.get("/membench", response_class=HTMLResponse)
def membench_page():
    f = STATIC / "membench.html"
    return HTMLResponse(f.read_text(encoding="utf-8") if f.exists() else "<h1>membench</h1>")


@app.get("/api/membench/audit")
async def membench_audit():
    return await asyncio.to_thread(eval_membench.audit)


_membench_running = {"on": False, "last": None}


@app.post("/api/membench/run")
async def membench_run(request: Request):
    b = {}
    try:
        b = await request.json()
    except Exception:
        pass
    k = max(1, min(int(b.get("k") or 5), 20))
    use_llm = bool(b.get("use_llm"))
    if not use_llm:
        return await asyncio.to_thread(eval_membench.benchmark, k, False)   # rápido → síncrono
    # Con LLM la corrida puede tardar 1-2 min (Ollama en frío) y el proxy corta a los ~60s → background.
    if _membench_running["on"]:
        return JSONResponse({"ok": False, "error": "el benchmark ya está corriendo"}, status_code=409)

    def _work():
        _membench_running.update(on=True)
        try:
            _membench_running["last"] = eval_membench.benchmark(k, True)
        except Exception as e:  # noqa: BLE001
            _membench_running["last"] = {"error": str(e)}
        finally:
            _membench_running.update(on=False)

    import threading
    threading.Thread(target=_work, daemon=True).start()
    return {"ok": True, "started": True, "async": True}


@app.get("/api/membench/run/status")
def membench_run_status():
    return {"running": _membench_running["on"], "last": _membench_running["last"]}


@app.post("/api/membench/repair")
async def membench_repair():
    """Corrige los hallazgos de la auditoría (backfill de engagement + indexar conocimiento compartido)."""
    return await asyncio.to_thread(eval_membench.repair)


# ------------------------------------------------------------------ Página "Cuenta" (Claude + firewall)
# Reemplaza al viejo /admin (que mezclaba gestión de usuarios): conexión de la cuenta de Claude, uso de la
# ventana de 5 h / semana, política del firewall de datos y aprobaciones.
@app.get("/cuenta", response_class=HTMLResponse)
def cuenta_page():
    f = STATIC / "cuenta.html"
    return HTMLResponse(f.read_text(encoding="utf-8") if f.exists() else "<h1>cuenta</h1>")


# ------------------------------------------------------------------ Data Firewall · Política (una sola)
@app.get("/api/admin/policy")
def admin_policy_get():
    """Config del firewall de datos (para la UI): catálogo, default efectivo y config cruda."""
    from security import policy as pol
    return {"catalog": pol.catalog(), "effective_default": pol.effective_default(), "raw": pol.raw()}


@app.post("/api/admin/policy")
async def admin_policy_set(request: Request):
    """Valida y guarda `data/data_policy.json`. Rechaza acciones/categorías inválidas. Un solo usuario →
    UNA sola política (la default): se descartan los overrides por cliente."""
    from security import policy as pol
    b = await request.json()
    cfg = {"default": b.get("default") or {}, "tenants": {}}
    try:
        pol.save(cfg)
    except ValueError as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
    except Exception:
        return JSONResponse({"ok": False, "error": "no se pudo guardar la política"}, status_code=500)
    return {"ok": True}


# ------------------------------------------------------------------ Scope CODE (análisis de código no confiable)
from codeanalysis import (model as code_model, storage as code_storage,       # noqa: E402
                          pipeline as code_pipeline, report as code_report)


def _tenant(request: Request) -> str:
    return f"u{_uid(request)}"


def _run_code_job_bg(job_id, tenant, scope, upload_path=None, run_dynamic=False, dynamic_label=None):
    """Corre el pipeline en un thread (git clone / análisis pueden tardar). Estado pollable. El análisis
    dinámico solo corre si run_dynamic + está habilitado en config + hay sandbox disponible (fail-closed)."""
    import threading

    def _w():
        try:
            code_pipeline.run_static_pipeline(job_id, tenant, scope, upload_path=upload_path,
                                              run_dynamic=run_dynamic, dynamic_label=dynamic_label)
        except Exception as e:  # noqa: BLE001
            try:
                code_model.set_status(job_id, code_model.FAILED, str(e)[:200])
            except Exception:
                pass
        finally:
            if upload_path:
                try:
                    Path(upload_path).unlink(missing_ok=True)
                except Exception:
                    pass
    threading.Thread(target=_w, daemon=True).start()


@app.get("/api/code/capabilities")
def code_capabilities(request: Request):
    return {**code_pipeline.capabilities(), "sources": sorted(code_model.SOURCES)}


@app.post("/api/code/jobs")
async def code_create_job(request: Request):
    """Crea un job de análisis de código desde un repo (github/gitlab/repository_url) y lo corre en background."""
    b = await request.json()
    tenant = _tenant(request)
    scope = code_model.CodeScope((b.get("source_type") or "").strip(), (b.get("source_ref") or "").strip())
    if scope.source_type in ("zip_upload", "source_upload"):
        return JSONResponse({"ok": False, "error": "usá /api/code/upload para subir archivos"}, status_code=400)
    ok, why = scope.valid()
    if not ok:
        return JSONResponse({"ok": False, "error": why}, status_code=400)
    run_dynamic = bool(b.get("run_dynamic"))
    if run_dynamic and not code_pipeline.dynamic_enabled():
        return JSONResponse({"ok": False, "error": "el análisis dinámico está deshabilitado en esta instalación "
                             "(no hay microVM que aísle código hostil)"}, status_code=403)
    eng_vis = auth_scope.safe_name(b.get("engagement") or "default")
    proj, jid = code_storage.new_project_id(), code_storage.new_job_id()
    code_model.create_job(jid, tenant, proj, scope, engagement=eng_vis)
    _run_code_job_bg(jid, tenant, scope, run_dynamic=run_dynamic,
                     dynamic_label=(b.get("dynamic_label") or None))
    return {"ok": True, "job_id": jid, "project_id": proj, "status": code_model.QUEUED,
            "dynamic_requested": run_dynamic}


@app.post("/api/code/upload")
async def code_upload(request: Request, file: UploadFile = File(...),
                      source_type: str = Form("zip_upload"), engagement: str = Form("default")):
    """Sube un ZIP/source, lo guarda con tope de tamaño y lanza el pipeline (extracción SEGURA)."""
    tenant = _tenant(request)
    eng_vis = auth_scope.safe_name(engagement or "default")
    max_bytes = code_pipeline.limits()["MAX_CODE_SIZE"]
    import tempfile
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".upload")
    size = 0
    try:
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > max_bytes:
                tmp.close(); Path(tmp.name).unlink(missing_ok=True)
                return JSONResponse({"ok": False, "error": f"excede MAX_CODE_SIZE ({max_bytes} B)"},
                                    status_code=413)
            tmp.write(chunk)
        tmp.close()
    except Exception as e:  # noqa: BLE001
        try:
            tmp.close(); Path(tmp.name).unlink(missing_ok=True)
        except Exception:
            pass
        return JSONResponse({"ok": False, "error": f"error de upload: {e}"}, status_code=400)
    stype = source_type if source_type in ("zip_upload", "source_upload") else "zip_upload"
    scope = code_model.CodeScope(stype, (file.filename or "upload")[:200])
    proj, jid = code_storage.new_project_id(), code_storage.new_job_id()
    code_model.create_job(jid, tenant, proj, scope, engagement=eng_vis)
    _run_code_job_bg(jid, tenant, scope, upload_path=tmp.name)
    return {"ok": True, "job_id": jid, "project_id": proj, "status": code_model.QUEUED}


@app.get("/api/code/jobs")
def code_list_jobs(request: Request, engagement: str = ""):
    # cada engagement tiene su propio análisis de código; sin engagement → los del tenant (compat)
    eng = auth_scope.safe_name(engagement) if engagement else None
    return {"jobs": code_model.list_jobs(_tenant(request), engagement=eng)}


@app.get("/api/code/jobs/{job_id}")
def code_get_job(request: Request, job_id: str):
    j = code_model.get_job(job_id, _tenant(request))      # tenant-scoped: anti IDOR/cross-tenant
    if not j:
        return JSONResponse({"error": "no encontrado"}, status_code=404)
    return j


@app.get("/api/code/jobs/{job_id}/findings")
def code_get_findings(request: Request, job_id: str):
    tenant = _tenant(request)
    j = code_model.get_job(job_id, tenant)
    if not j:
        return JSONResponse({"error": "no encontrado"}, status_code=404)
    f = code_storage.artifacts_dir(tenant, j["project_id"], job_id) / "findings.ai.json"   # versión SANEADA
    if not code_storage.within_tenant(str(f), tenant) or not f.exists():
        return JSONResponse({"error": "sin findings todavía (¿job en curso?)"}, status_code=404)
    try:
        return json.loads(f.read_text(encoding="utf-8"))
    except Exception:
        return JSONResponse({"error": "findings ilegibles"}, status_code=500)


@app.get("/api/code/jobs/{job_id}/report")
async def code_get_report(request: Request, job_id: str, ai: int = 0):
    """Reporte de seguridad (determinístico) desde los findings SANEADOS; `ai=1` agrega análisis IA local."""
    tenant = _tenant(request)
    j = code_model.get_job(job_id, tenant)
    if not j:
        return JSONResponse({"error": "no encontrado"}, status_code=404)
    f = code_storage.artifacts_dir(tenant, j["project_id"], job_id) / "findings.ai.json"
    if not code_storage.within_tenant(str(f), tenant) or not f.exists():
        return JSONResponse({"error": "sin findings todavía"}, status_code=404)
    try:
        findings = json.loads(f.read_text(encoding="utf-8"))
    except Exception:
        return JSONResponse({"error": "findings ilegibles"}, status_code=500)
    rep = code_report.build_report(findings)
    if ai:
        # El REPORTE lo escribe Claude (via ai_gateway), con la IA local como fallback. En ambos casos el
        # input pasa antes por el firewall: ni Claude ni Ollama ven datos reales del cliente. `ai_model`
        # informa qué modelo lo redactó (claude / local (fallback) / none).
        det = await asyncio.to_thread(code_report.ai_analysis_detail, findings, f"{tenant}-code")
        rep["ai_analysis"] = det.get("analysis", "")
        rep["ai_model"] = det.get("model", "")
    return rep


# NOTA: la página independiente /code se quitó — el análisis de código ahora vive integrado en el panel
# principal (sección "Scope autorizado"). Los endpoints /api/code/* siguen activos (los usa esa sección).


# ------------------------------------------------------------------ Aprobaciones de datos (admin-only)
@app.get("/api/admin/approvals")
def admin_approvals_get(status: str = ""):
    """Solicitudes de aprobación (REQUIRE_APPROVAL). El admin es el operador → ve todas."""
    from security import approvals
    return {"approvals": approvals.list_all(status or None)}


@app.post("/api/admin/approvals")
async def admin_approvals_decide(request: Request):
    """Aprueba/deniega una solicitud. Al aprobar, la próxima corrida de esa misma data la deja pasar (saneada)."""
    from security import approvals
    b = await request.json()
    try:
        rid = int(b.get("id"))
    except Exception:
        return JSONResponse({"ok": False, "error": "id inválido"}, status_code=400)
    if not approvals.get(rid):
        return JSONResponse({"ok": False, "error": "solicitud inexistente"}, status_code=404)
    decision = (b.get("decision") or "").lower()
    if decision not in ("approve", "deny"):
        return JSONResponse({"ok": False, "error": "decision debe ser approve|deny"}, status_code=400)
    ok = approvals.decide(rid, decision == "approve", by_user_id=_uid(request))
    return {"ok": bool(ok)}


# ------------------------------------------------------------------ Worker Pool (admin-only)
# Gestión de cuentas/workers por usuario + resiliencia de tareas (sesiones/snapshots/handoffs).
# Credenciales CIFRADAS (nunca se devuelven ni se loguean). Gate admin en el middleware.
@app.get("/api/admin/pool/dashboard")
def admin_pool_dashboard():
    return pool_store.dashboard(users_total=len(auth_store.list_users()))


@app.get("/api/admin/accounts")
def admin_accounts_list(user_id: int = 0):
    return {"accounts": pool_store.list_accounts(user_id or None), "config": pool_config.load()}


@app.post("/api/admin/accounts")
async def admin_accounts_create(request: Request):
    """Crea una cuenta/worker para un usuario. La credencial se CIFRA (Fernet); nunca se devuelve."""
    b = await request.json()
    try:
        uid = int(b.get("user_id"))
    except Exception:
        return JSONResponse({"ok": False, "error": "user_id requerido"}, status_code=400)
    if not auth_store.get_user(uid):
        return JSONResponse({"ok": False, "error": "el usuario no existe"}, status_code=404)
    cred = (b.get("credential") or "").strip()          # secreto en claro SOLO en tránsito → se cifra ya
    enc = pool_crypto.encrypt(cred) if cred else ""
    aid = pool_store.create_account(
        user_id=uid, provider=(b.get("provider") or "generic"), label=(b.get("label") or ""),
        account_identifier=(b.get("account_identifier") or ""), credential_ref=enc,
        priority=int(b.get("priority") or 10), max_concurrent=int(b.get("max_concurrent_sessions") or 1),
        is_active=1 if b.get("is_active", True) else 0)
    pool_store.audit("ACCOUNT_ADDED", user_id=uid, account_id=aid,
                     metadata={"by": request.state.user.get("user"), "provider": b.get("provider")})
    return {"ok": True, "account": pool_store.get_account(aid)}


@app.get("/api/admin/accounts/{account_id}")
def admin_account_detail(account_id: int):
    acc = pool_store.get_account(account_id)
    if not acc:
        return JSONResponse({"error": "no existe"}, status_code=404)
    sessions = [s for s in pool_store.list_sessions(user_id=acc["user_id"], limit=500)
                if s.get("account_id") == account_id]
    handoffs = [h for h in pool_store.list_handoffs(limit=500)
                if any(s.get("id") in (h.get("source_session_id"), h.get("target_session_id"))
                       for s in sessions)]
    return {"account": acc,
            "sessions": sessions[:100],
            "handoffs": handoffs[:100],
            "audit": pool_store.list_audit(limit=100, account_id=account_id)}


@app.get("/api/admin/accounts/{account_id}/stats")
def admin_account_stats(account_id: int):
    acc = pool_store.get_account(account_id)
    if not acc:
        return JSONResponse({"error": "no existe"}, status_code=404)
    sessions = [s for s in pool_store.list_sessions(user_id=acc["user_id"], limit=1000)
                if s.get("account_id") == account_id]
    sid = {s["id"] for s in sessions}
    handoffs = [h for h in pool_store.list_handoffs(limit=1000)
                if h.get("source_session_id") in sid or h.get("target_session_id") in sid]
    durations = [(float(s["ended_at"]) - float(s["started_at"])) for s in sessions
                 if s.get("ended_at") and s.get("started_at")]
    return {"account": acc, "stats": {
        "sessions": len(sessions),
        "active_sessions": len([s for s in sessions if s.get("status") in ("ACTIVE", "HANDOFF_PENDING")]),
        "handoffs": len(handoffs),
        "errors": len([s for s in sessions if s.get("status") == "FAILED"]),
        "average_session_duration_s": round(sum(durations) / len(durations), 2) if durations else None,
        "last_used_at": acc.get("last_used_at"),
        "usage_percentage": acc.get("usage_percentage"),
        "usage_state": acc.get("usage_state"),
    }}


@app.get("/api/admin/accounts/{account_id}/sessions")
def admin_account_sessions(account_id: int):
    acc = pool_store.get_account(account_id)
    if not acc:
        return JSONResponse({"error": "no existe"}, status_code=404)
    sessions = [s for s in pool_store.list_sessions(user_id=acc["user_id"], limit=1000)
                if s.get("account_id") == account_id]
    return {"sessions": sessions}


@app.get("/api/admin/accounts/{account_id}/handoffs")
def admin_account_handoffs(account_id: int):
    acc = pool_store.get_account(account_id)
    if not acc:
        return JSONResponse({"error": "no existe"}, status_code=404)
    sessions = [s for s in pool_store.list_sessions(user_id=acc["user_id"], limit=1000)
                if s.get("account_id") == account_id]
    sid = {s["id"] for s in sessions}
    handoffs = [h for h in pool_store.list_handoffs(limit=1000)
                if h.get("source_session_id") in sid or h.get("target_session_id") in sid]
    return {"handoffs": handoffs}


@app.patch("/api/admin/accounts/{account_id}")
async def admin_account_update(account_id: int, request: Request):
    b = await request.json()
    fields = {}
    for k in ("label", "account_identifier", "status", "priority", "is_active",
              "max_concurrent_sessions", "provider"):
        if k in b:
            fields[k] = b[k]
    if b.get("credential"):                              # re-cifra si mandan credencial nueva
        fields["credential_ref"] = pool_crypto.encrypt(str(b["credential"]).strip())
    ok = pool_store.update_account(account_id, **fields)
    pool_store.audit("ACCOUNT_UPDATED", account_id=account_id,
                     metadata={"by": request.state.user.get("user"),
                               "fields": [k for k in fields if k != "credential_ref"]})
    return {"ok": ok, "account": pool_store.get_account(account_id)}


@app.delete("/api/admin/accounts/{account_id}")
async def admin_account_delete(account_id: int, request: Request):
    ok = pool_store.delete_account(account_id)
    pool_store.audit("ACCOUNT_DISABLED", account_id=account_id,
                     metadata={"by": request.state.user.get("user"), "deleted": True})
    return {"ok": ok}


@app.get("/api/admin/sessions")
def admin_sessions_list(status: str = "", limit: int = 200):
    return {"sessions": pool_store.list_sessions(status=status or None, limit=min(limit, 1000))}


@app.get("/api/admin/handoffs")
def admin_handoffs_list(limit: int = 200):
    return {"handoffs": pool_store.list_handoffs(limit=min(limit, 1000))}


# Vista del USUARIO: estado (público, sin credenciales) de SUS cuentas — resuelto del server-session.
@app.get("/api/me/accounts/status")
def me_accounts_status(request: Request):
    return {"accounts": pool_store.list_accounts(int(_uid(request)))}


# ------------------------------------------------------------------ Claude Code login (admin-only, por usuario)
# Login OFICIAL de Claude Code (suscripción) en un CLAUDE_CONFIG_DIR aislado POR USUARIO. Nunca tokens.
def _claude_acc(user_id, account_id=None):
    try:
        uid = int(user_id)
    except Exception:
        uid = 0
    if uid <= 0 or not auth_store.get_user(uid):
        return None
    if account_id in (None, 0, "", "0"):
        return claude_account.for_user(uid)                  # cuenta primaria
    try:
        aid = int(account_id)
    except Exception:
        return None
    if aid not in claude_account.list_account_ids(uid):
        return None
    return claude_account.for_account(uid, aid)


@app.get("/api/admin/claude/accounts")
def admin_claude_accounts_list(user_id: int = 0):
    """Lista las cuentas Claude de un usuario (estado rápido: conectada/email/primaria)."""
    try:
        uid = int(user_id)
    except Exception:
        uid = 0
    if uid <= 0 or not auth_store.get_user(uid):
        return JSONResponse({"error": "user_id inválido"}, status_code=400)
    prim = claude_account.primary_account_id(uid)
    accounts = []
    for aid in claude_account.list_account_ids(uid):
        st = claude_account.for_account(uid, aid).quick_status()
        st["primary"] = (aid == prim)
        accounts.append(st)
    return {"user_id": uid, "primary": prim, "accounts": accounts}


@app.post("/api/admin/claude/accounts")
async def admin_claude_accounts_create(request: Request):
    """Crea una cuenta nueva (dir aislado) para el usuario. El login se hace después, por cuenta."""
    b = await request.json()
    try:
        uid = int(b.get("user_id"))
    except Exception:
        uid = 0
    if uid <= 0 or not auth_store.get_user(uid):
        return JSONResponse({"error": "user_id inválido"}, status_code=400)
    label = (b.get("label") or "").strip()[:80]
    aid = await asyncio.to_thread(claude_account.create_account, uid, label)
    return {"ok": True, "user_id": uid, "account_id": aid, "label": label}


@app.post("/api/admin/claude/accounts/delete")
async def admin_claude_accounts_delete(request: Request):
    """Elimina una cuenta del usuario (cierra su login y borra su config). Irreversible."""
    b = await request.json()
    acc = _claude_acc(b.get("user_id"), b.get("account_id"))
    if not acc or acc.account_id is None:
        return JSONResponse({"error": "cuenta inválida"}, status_code=400)
    ok = await asyncio.to_thread(claude_account.delete_account, acc.user_id, acc.account_id)
    return {"ok": bool(ok)}


@app.post("/api/admin/claude/accounts/primary")
async def admin_claude_accounts_primary(request: Request):
    """Marca cuál cuenta del usuario es la PRIMARIA (la que usa el motor por defecto)."""
    b = await request.json()
    acc = _claude_acc(b.get("user_id"), b.get("account_id"))
    if not acc or acc.account_id is None:
        return JSONResponse({"error": "cuenta inválida"}, status_code=400)
    ok = claude_account.set_primary(acc.user_id, acc.account_id)
    return {"ok": bool(ok), "primary": claude_account.primary_account_id(acc.user_id)}


@app.get("/api/admin/claude/status")
async def admin_claude_status(user_id: int = 0, account_id: int = 0):
    acc = _claude_acc(user_id, account_id)
    if not acc:
        return JSONResponse({"error": "user_id inválido"}, status_code=400)
    return await asyncio.to_thread(acc.status)


@app.post("/api/admin/claude/login/start")
async def admin_claude_login_start(request: Request):
    b = {}
    try:
        b = await request.json()
    except Exception:
        pass
    acc = _claude_acc(b.get("user_id"), b.get("account_id"))
    if not acc:
        return JSONResponse({"error": "user_id inválido"}, status_code=400)
    email = (b.get("email") or "").strip() or None
    label = b.get("label")
    return await asyncio.to_thread(acc.login_start, email, label)


@app.post("/api/admin/claude/login/code")
async def admin_claude_login_code(request: Request):
    b = await request.json()
    acc = _claude_acc(b.get("user_id"), b.get("account_id"))
    if not acc:
        return JSONResponse({"error": "user_id inválido"}, status_code=400)
    code = (b.get("code") or "").strip()
    if not code:
        return JSONResponse({"state": "AUTHENTICATION_FAILED", "error": "falta el código"},
                            status_code=400)
    return await asyncio.to_thread(acc.login_code, code)


@app.post("/api/admin/claude/login/cancel")
async def admin_claude_login_cancel(request: Request):
    b = {}
    try:
        b = await request.json()
    except Exception:
        pass
    acc = _claude_acc(b.get("user_id"), b.get("account_id"))
    if not acc:
        return JSONResponse({"error": "user_id inválido"}, status_code=400)
    return await asyncio.to_thread(acc.login_cancel)


@app.post("/api/admin/claude/logout")
async def admin_claude_logout(request: Request):
    b = {}
    try:
        b = await request.json()
    except Exception:
        pass
    acc = _claude_acc(b.get("user_id"), b.get("account_id"))
    if not acc:
        return JSONResponse({"error": "user_id inválido"}, status_code=400)
    return await asyncio.to_thread(acc.logout)


@app.get("/api/admin/claude/usage")
async def admin_claude_usage(user_id: int = 0, account_id: int = 0, refresh: int = 0):
    # % de uso REAL de Claude (sesion 5h + semana) leido del panel `/usage` de la TUI. Cacheado (no
    # re-scrapea mas seguido que USAGE_TTL). `/usage` no consume tokens del modelo. Nunca expone tokens.
    acc = _claude_acc(user_id, account_id)
    if not acc:
        return JSONResponse({"error": "user_id inválido"}, status_code=400)
    return await asyncio.to_thread(acc.usage, bool(refresh))


@app.get("/api/admin/claude/usage/all")
async def admin_claude_usage_all(user_id: int = 0, refresh: int = 0):
    """CÓDIGO 2: % de uso de TODAS las cuentas (sesiones) de un usuario — sesión 5h + semana por cuenta."""
    try:
        uid = int(user_id)
    except Exception:
        uid = 0
    if uid <= 0 or not auth_store.get_user(uid):
        return JSONResponse({"error": "user_id inválido"}, status_code=400)
    from claude_account.usage_all import usage_all_for_user
    return await asyncio.to_thread(usage_all_for_user, uid, bool(refresh))


# ---------- session_resume: reanudar en una cuenta con margen cuando la anterior llega al límite ----------
def _job_is_usage_limit(job) -> bool:
    try:
        for ev in _bridge.read_persisted_events(job):
            msg = (ev.get("message") or "").lower()
            if "límite de uso" in msg or "limite de uso" in msg or "rate limit" in msg:
                return True
    except Exception:
        pass
    return False


def _resume_job_on_complete(task_id, user_id, account_id, orig_message):
    """on_complete de una reanudación: absorbe el turno y, si VUELVE a fallar por límite, re-captura para
    reanudar otra vez con otra cuenta que tenga margen."""
    def _cb(job):
        try:
            mem_store.set_job_status(job.id, job.status)
        except Exception:
            pass
        try:
            texts = [ev["text"] for ev in _bridge.read_persisted_events(job)
                     if ev.get("type") == "ai_token" and ev.get("text") and not ev.get("tab")]
            joined = " ".join(texts).strip()
            if joined:
                mem_store.add_turn(task_id, "assistant", joined[:1500])
        except Exception:
            pass
        if job.status == "failed" and _job_is_usage_limit(job):
            try:
                state = pool_service.from_engagement(task_id)
                state["op_name"] = ""
                state["last_action"] = f"La reanudación {job.id} volvió a cortarse por límite de uso."
                state["next_action"] = "Reanudar de nuevo cuando la cuenta resetee su límite."
                session_resume.capture(task_id, user_id, account_id, orig_message, context=state,
                                       reason=session_resume.USAGE_LIMIT)
            except Exception:
                pass
    return _cb


def _resume_engine_sender(item, message):
    """SENDER real: relanza `claude -p` con el contexto reconstruido y la cuenta elegida."""
    task_id = item["task_id"]
    user_id = int(item["user_id"])
    aid = item.get("account_id")
    try:
        ctx = json.loads(item.get("context_json") or "{}")
    except Exception:
        ctx = {}
    op_name = (ctx.get("op_name") or "").strip()
    spec = claude_cmd.build_job(task_id, message, None, op_name)
    if aid is not None:
        spec["env"]["CLAUDE_CONFIG_DIR"] = str(claude_account.config_dir_for_account(user_id, aid))
    rid = uuid.uuid4().hex[:12]
    try:
        mem_store.add_turn(task_id, "user", "[reanudación] " + (item.get("message") or "")[:200])
        mem_store.add_job(rid, task_id, "[resume] " + (item.get("message") or "")[:80],
                          model=spec["plan"]["model"])
    except Exception:
        pass
    rjob = _bridge.create_job(rid, spec["argv"], spec["cwd"], owner_id=user_id, env=spec["env"],
                              on_complete=_resume_job_on_complete(task_id, user_id, aid,
                                                                  item.get("message") or ""))
    _bridge.start_job(rjob)
    return {"ok": True, "job_id": rid}


@app.get("/api/admin/claude/resume")
def admin_resume_list(user_id: int = 0, status: str = ""):
    """Lista la cola de reanudación del usuario (items capturados al llenarse una sesión)."""
    try:
        uid = int(user_id)
    except Exception:
        uid = 0
    if uid <= 0 or not auth_store.get_user(uid):
        return JSONResponse({"error": "user_id inválido"}, status_code=400)
    return {"user_id": uid, "items": session_resume.list_for_user(uid, status or None)}


@app.post("/api/admin/claude/resume/tick")
async def admin_resume_tick():
    """Reanuda límites con una cuenta autenticada que tenga menos de 75% de uso de sesión.
    Los demás motivos se reanudan de inmediato. Llamar periódicamente."""
    return await asyncio.to_thread(session_resume.resume_due, _resume_engine_sender)


@app.post("/api/admin/claude/resume/cancel")
async def admin_resume_cancel(request: Request):
    b = await request.json()
    try:
        iid = int(b.get("id"))
    except Exception:
        return JSONResponse({"error": "id inválido"}, status_code=400)
    return {"ok": session_resume.cancel(iid)}


@app.get("/api/tasks/{task_id}/state")
def task_state(request: Request, task_id: str):
    visible = auth_scope.safe_name(task_id)
    internal = _scoped(request, visible)
    latest = pool_store.latest_snapshot(internal)
    state = pool_service.from_engagement(internal)
    if latest and latest.get("state_json"):
        try:
            state = json.loads(latest["state_json"])
        except Exception:
            pass
    return {"task_id": visible, "state": state,
            "latest_snapshot": latest,
            "snapshots": pool_store.snapshots_for_task(internal)}


@app.get("/api/tasks/{task_id}/sessions")
def task_sessions(request: Request, task_id: str):
    visible = auth_scope.safe_name(task_id)
    internal = _scoped(request, visible)
    return {"task_id": visible, "sessions": pool_store.sessions_for_task(internal)}


@app.post("/api/tasks/{task_id}/resume")
def task_resume(request: Request, task_id: str):
    visible = auth_scope.safe_name(task_id)
    internal = _scoped(request, visible)
    return pool_service.resume_waiting(_uid(request), internal)
