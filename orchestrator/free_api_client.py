"""free_api_client.py — Capa de APIs free (endpoints OpenAI-compatibles) para tareas CERRADAS de apoyo.

MISMA FILOSOFÍA que la IA local (ollama_client): estas APIs free SOLO hacen tareas cerradas con guard de
validación. NO son el cerebro que ataca (eso es SIEMPRE Claude Code). La diferencia con Ollama es que acá
los modelos son más grandes/capaces (Llama 70B, Gemini Flash, etc.) pero siguen siendo gratis — así el
trabajo de apoyo de esfuerzo intermedio/alto que hoy cae a Claude pago, se hace gratis.

ROTACIÓN (pedido del operador): el cliente carga N proveedores + keys (que el usuario configura con su
base_url OpenAI-compatible). Si una key se agota (429 / cupo / auth), se pone en enfriamiento y el MISMO
pedido se reemite al siguiente proveedor — como las tareas son single-shot sin estado, "el contexto" es
el mismo prompt, no se pierde nada. Round-robin para repartir carga entre keys.

Sin dependencias extra: urllib (stdlib). Las keys se guardan CIFRADAS en auth.store (Fernet).
"""
from __future__ import annotations

import json
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Enfriamientos (segundos) según el tipo de fallo.
_COOLDOWN_429 = 45.0          # rate-limit momentáneo: vuelve pronto
_COOLDOWN_QUOTA = 1800.0      # cupo agotado / auth: descansa largo (30 min)
_COOLDOWN_ERROR = 20.0        # error transitorio (red/5xx): reintento corto

# Estado runtime por proveedor (en memoria; se reinicia con el proceso).
_state_lock = threading.Lock()
_cooldown: dict[str, float] = {}     # pid -> epoch hasta el que está enfriándose
_fails: dict[str, int] = {}          # pid -> fallos consecutivos
_rr_index = 0                        # offset round-robin para repartir carga


class _RateLimited(Exception):
    pass


class _QuotaOrAuth(Exception):
    pass


def _store():
    from auth import store as auth_store  # import diferido (evita ciclos en el arranque)
    return auth_store


def enabled() -> bool:
    """Capa prendida (toggle del dueño) Y con al menos un proveedor usable."""
    try:
        st = _store()
        if not st.free_api_enabled():
            return False
        return bool(st.free_api_providers_internal())
    except Exception:
        return False


def _providers_ready() -> list[dict[str, Any]]:
    """Proveedores habilitados, con key, y que NO están en enfriamiento, en orden round-robin."""
    try:
        provs = _store().free_api_providers_internal()
    except Exception:
        return []
    now = time.time()
    with _state_lock:
        ready = [p for p in provs if _cooldown.get(p.get("id", ""), 0.0) <= now]
        global _rr_index
        if ready:
            off = _rr_index % len(ready)
            _rr_index = (_rr_index + 1) % max(1, len(ready))
            ready = ready[off:] + ready[:off]     # rota el punto de partida
    return ready


def _cool(pid: str, secs: float) -> None:
    with _state_lock:
        _cooldown[pid] = time.time() + secs
        _fails[pid] = _fails.get(pid, 0) + 1


def _ok(pid: str) -> None:
    with _state_lock:
        _fails[pid] = 0
        _cooldown.pop(pid, None)


def _endpoint(base_url: str) -> str:
    """El base_url que da el repo ya incluye /v1 (p.ej. https://api.groq.com/openai/v1). Le agregamos
    /chat/completions. Si el usuario ya puso la ruta completa, la respetamos."""
    b = (base_url or "").strip().rstrip("/")
    if b.endswith("/chat/completions"):
        return b
    return b + "/chat/completions"


def _call_provider(p: dict[str, Any], prompt: str, system: Optional[str], fmt_json: bool,
                   timeout_s: int, max_tokens: int) -> Optional[str]:
    """Una llamada OpenAI-compatible. Levanta _RateLimited / _QuotaOrAuth según el código; devuelve el
    texto o None si la respuesta no trae contenido."""
    messages: list[dict[str, str]] = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    body: dict[str, Any] = {
        "model": p.get("model") or "",
        "messages": messages,
        "temperature": 0.1,
        "max_tokens": int(max_tokens),
        "stream": False,
    }
    if fmt_json:
        body["response_format"] = {"type": "json_object"}
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        _endpoint(p.get("base_url", "")),
        data=data,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {p.get('api_key', '')}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as r:
            payload = json.loads(r.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        code = getattr(e, "code", 0)
        if code == 429:
            raise _RateLimited(f"429 {p.get('name')}")
        if code in (401, 402, 403):          # key mala / sin cupo / sin permiso
            raise _QuotaOrAuth(f"{code} {p.get('name')}")
        if code in (400, 404, 422):          # request/modelo inválido para ESTE proveedor
            raise _QuotaOrAuth(f"{code} {p.get('name')}")  # descansarlo: no sirve para esta tarea
        raise                                 # 5xx u otros -> transitorio (lo maneja el llamador)
    # algunos devuelven 200 con {"error": ...}
    if isinstance(payload, dict) and payload.get("error"):
        raise _QuotaOrAuth(str(payload.get("error"))[:120])
    try:
        choices = payload.get("choices") or []
        if not choices:
            return None
        msg = choices[0].get("message") or {}
        content = msg.get("content")
        if isinstance(content, list):        # algunos devuelven content en partes
            content = "".join(c.get("text", "") for c in content if isinstance(c, dict))
        usage = payload.get("usage") or {}
        return content, usage.get("prompt_tokens"), usage.get("completion_tokens")  # type: ignore[return-value]
    except Exception:
        return None


def _log_io(tag: str, provider: str, model: str, system: Optional[str], prompt: str,
            resp: Optional[str], dur_ms: int, pe: Any, ce: Any, is_error: bool,
            engagement: Optional[str], job_id: Optional[str]) -> None:
    try:
        from memory import store
        full_in = ((system + "\n\n") if system else "") + (prompt or "")
        mdl = f"{provider}:{model}" if model else provider
        store.log_io("free", "in", tag, job_id=job_id, engagement=engagement, model=mdl,
                     detail=(system or "")[:120], content=full_in, approx_tokens=pe, duration_ms=dur_ms)
        store.log_io("free", "out", tag, job_id=job_id, engagement=engagement, model=mdl,
                     content=(resp if resp is not None else ""), approx_tokens=ce,
                     duration_ms=dur_ms, is_error=is_error)
    except Exception:
        pass


def generate(prompt: str, system: Optional[str] = None, fmt_json: bool = False, *,
             timeout_s: int = 60, max_tokens: int = 1024, tag: str = "generate",
             engagement: Optional[str] = None, job_id: Optional[str] = None) -> Optional[str]:
    """Genera con el primer proveedor free disponible; rota ante 429/cupo/auth/5xx. Devuelve el texto o
    None si NINGÚN proveedor pudo responder (el llamador cae al siguiente tier)."""
    if not _store().free_api_enabled():
        return None
    ready = _providers_ready()
    if not ready:
        return None
    for p in ready:
        pid = p.get("id", "")
        t0 = time.time()
        try:
            res = _call_provider(p, prompt, system, fmt_json, timeout_s, max_tokens)
        except _RateLimited:
            _cool(pid, _COOLDOWN_429)
            continue
        except _QuotaOrAuth:
            _cool(pid, _COOLDOWN_QUOTA)
            continue
        except Exception as exc:                       # red / 5xx / timeout
            _cool(pid, _COOLDOWN_ERROR)
            _log_io(tag, p.get("name", ""), p.get("model", ""), system, prompt,
                    f"[free error] {exc}", int((time.time() - t0) * 1000), None, None, True,
                    engagement, job_id)
            continue
        dur = int((time.time() - t0) * 1000)
        if not res or res[0] is None:
            _cool(pid, _COOLDOWN_ERROR)                 # respondió vacío: descanso corto, probá otro
            continue
        content, pe, ce = res
        content = (content or "").strip()
        if not content:
            _cool(pid, _COOLDOWN_ERROR)
            continue
        _ok(pid)
        _log_io(tag, p.get("name", ""), p.get("model", ""), system, prompt, content, dur,
                pe, ce, False, engagement, job_id)
        return content
    return None


def health() -> dict[str, Any]:
    """Estado para el panel: prendido, y por proveedor si está disponible o enfriándose (sin pingear,
    para no quemar cupo)."""
    try:
        st = _store()
        on = st.free_api_enabled()
        provs = st.free_api_providers()
    except Exception:
        return {"enabled": False, "providers": [], "count": 0}
    now = time.time()
    out = []
    with _state_lock:
        for p in provs:
            pid = p.get("id", "")
            cd = _cooldown.get(pid, 0.0)
            out.append({
                "name": p.get("name", ""),
                "model": p.get("model", ""),
                "enabled": p.get("enabled", True),
                "has_key": p.get("has_key", False),
                "cooling": cd > now,
                "cooldown_s": max(0, int(cd - now)) if cd > now else 0,
                "fails": _fails.get(pid, 0),
            })
    usable = sum(1 for p in out if p["enabled"] and p["has_key"])
    return {"enabled": bool(on), "providers": out, "count": len(out), "usable": usable}
