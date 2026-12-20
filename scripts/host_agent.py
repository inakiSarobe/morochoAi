#!/usr/bin/env python3
"""host_agent.py — agente MÍNIMO en el HOST (WSL) para que el panel /system prenda servicios del host
que el contenedor NO puede lanzar (Burp GUI por WSLg, arreglar Ollama).

SEGURIDAD (a propósito, chico y cerrado):
  - Escucha SOLO en 127.0.0.1:9099 (loopback: nunca alcanzable desde la red, tampoco con WSL en modo
    mirrored). El CONTENEDOR lo alcanza por host.docker.internal:9099 (mismo canal que el puente de Burp).
  - Autentica por TOKEN aleatorio guardado en `scripts/.host_agent_token`. El contenedor lo LEE por el
    mount `:ro` del repo (/app/scripts/.host_agent_token); nadie más tiene el token.
  - Solo corre una WHITELIST FIJA de scripts (sin comandos arbitrarios, sin input del usuario en el cmd).
Arrancalo con:  bash scripts/host_agent_up.sh   (o directo: python3 host_agent.py)
"""
from __future__ import annotations

import json
import os
import secrets
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOKEN_FILE = ROOT / "scripts" / ".host_agent_token"
PORT = int(os.environ.get("RTAI_HOST_AGENT_PORT", "9099"))

# whitelist: acción -> comando FIJO (sin nada que venga del request)
ACTIONS: dict[str, list[str]] = {
    "burp": ["bash", str(ROOT / "scripts" / "burp.sh")],
    "ollama_fix": ["bash", str(ROOT / "scripts" / "ollama_fix.sh")],
}


def _token() -> str:
    try:
        if TOKEN_FILE.exists():
            t = TOKEN_FILE.read_text(encoding="utf-8").strip()
            if t:
                return t
    except Exception:
        pass
    tok = secrets.token_urlsafe(24)
    TOKEN_FILE.write_text(tok, encoding="utf-8")
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except Exception:
        pass
    return tok


TOKEN = _token()


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):   # silencio
        pass

    def _send(self, code: int, obj: dict):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/ping":
            self._send(200, {"ok": True, "agent": "morocho-host", "actions": sorted(ACTIONS)})
        else:
            self._send(404, {"ok": False})

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._send(400, {"ok": False, "error": "json inválido"})
        if not secrets.compare_digest(str(data.get("token", "")), TOKEN):
            return self._send(403, {"ok": False, "error": "token inválido"})
        cmd = ACTIONS.get(str(data.get("action", "")))
        if not cmd:
            return self._send(400, {"ok": False, "error": "acción no permitida"})
        env = dict(os.environ)
        env.setdefault("DISPLAY", ":0")
        env.setdefault("WAYLAND_DISPLAY", "wayland-0")
        env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=45, env=env)
            return self._send(200, {"ok": True, "output": (r.stdout + r.stderr)[-800:]})
        except subprocess.TimeoutExpired:
            return self._send(200, {"ok": True, "output": "lanzado (sigue abriendo en segundo plano)"})
        except Exception as e:  # noqa: BLE001
            return self._send(500, {"ok": False, "error": str(e)})


if __name__ == "__main__":
    print(f"[host_agent] escuchando en 127.0.0.1:{PORT} · token en {TOKEN_FILE}")
    ThreadingHTTPServer(("127.0.0.1", PORT), _H).serve_forever()
