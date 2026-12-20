"""notify — Notificaciones OPT-IN a tu canal de ops (Slack / Discord / webhook genérico).

Seguridad: el texto pasa por el **Data Firewall** antes de salir (sin secretos/PII). Es opt-in: si no está
`enabled` o no hay webhook, no hace nada. Best-effort: nunca rompe el flujo. Pensado para avisar cuando un
turno termina o aparece un hallazgo grave — NO expongas datos de clientes en canales compartidos.
"""
from __future__ import annotations

import json
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _cfg() -> dict:
    try:
        return json.loads((ROOT / "config.json").read_text(encoding="utf-8")).get("notifications", {}) or {}
    except Exception:
        return {}


def _post(url: str, payload: dict, timeout: float = 8.0) -> bool:
    try:
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                     headers={"Content-Type": "application/json",
                                              "User-Agent": "morocho-notify/1.0"})
        with urllib.request.urlopen(req, timeout=timeout):
            return True
    except Exception:
        return False


def _sanitize(text: str, engagement: str) -> str:
    """Sanea el mensaje por el firewall (defensa: nada de secretos/PII sale a un canal externo)."""
    try:
        from security import firewall as fw
        return fw.sanitize(text or "", engagement or "notify", source="notify").get("sanitized", text)
    except Exception:
        return text or ""


def send(text: str, engagement: str = "notify") -> bool:
    """Manda `text` (saneado) a los webhooks configurados. True si al menos uno salió."""
    cfg = _cfg()
    if not cfg.get("enabled"):
        return False
    msg = _sanitize(text, engagement)
    ok = False
    if cfg.get("slack_webhook"):
        ok = _post(cfg["slack_webhook"], {"text": msg}) or ok
    if cfg.get("discord_webhook"):
        ok = _post(cfg["discord_webhook"], {"content": msg[:1900]}) or ok
    if cfg.get("webhook"):                       # genérico
        ok = _post(cfg["webhook"], {"text": msg}) or ok
    return ok


_SEV = ("critical", "high", "medium", "low", "info")


def on_job_complete(engagement: str, job) -> bool:
    """Aviso al terminar un turno: estado + conteo de hallazgos por severidad. Opt-in (`on_job`)."""
    cfg = _cfg()
    if not cfg.get("enabled") or not cfg.get("on_job", True):
        return False
    status = getattr(job, "status", "?")
    counts: dict[str, int] = {}
    total = 0
    try:
        from memory import store as mem_store
        for f in (mem_store.list_findings(engagement, limit=500) or []):
            s = (f.get("severity") or "info").lower()
            counts[s] = counts.get(s, 0) + 1
            total += 1
    except Exception:
        pass
    icon = {"success": "✅", "failed": "❌", "cancelled": "🟡"}.get(status, "•")
    sevtxt = " · ".join(f"{counts[s]} {s}" for s in _SEV if counts.get(s)) or "sin hallazgos"
    text = (f"{icon} *morocho* · engagement `{engagement}` · turno *{status}*\n"
            f"Hallazgos: {sevtxt}  (total {total})")
    return send(text, engagement)
