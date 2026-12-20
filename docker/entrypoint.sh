#!/usr/bin/env bash
# Entrypoint del contenedor morochoai: prende TODO lo que vive adentro.
set -uo pipefail
cd /app

echo "[rtai] gateway=$RTAI_GATEWAY  (Ollama/Burp del host se alcanzan por ahi)"

# claude autenticado? (creds montadas del host)
if [ -f /root/.claude/.credentials.json ] || [ -f /root/.claude.json ]; then
  echo "[rtai] credenciales de claude montadas OK"
else
  echo "[rtai] AVISO: no hay credenciales de claude montadas (monta ~/.claude y ~/.claude.json)"
fi

# plantillas de nuclei en segundo plano (no bloquea el arranque)
( nuclei -update-templates -silent >/tmp/nuclei-update.log 2>&1 & ) || true

# reindexa agentes por si cambiaron via volumen
python orchestrator/agent_router.py index >/dev/null 2>&1 || true

PORT="$(python -c 'import json;print(json.load(open("/app/config.json"))["port"])' 2>/dev/null || echo 8710)"
# DENTRO del contenedor escucha en 0.0.0.0 a propósito: si escuchara en 127.0.0.1, el puerto publicado por
# Docker no le llegaría. Lo que limita el acceso a TU PC es docker-compose ("127.0.0.1:8711:8710"): desde
# afuera de la máquina no se puede entrar. (Sin Docker, scripts/start.sh usa el "host" de config.json.)
echo "[morochoai] escuchando en el puerto ${PORT} del contenedor → abrilo en http://localhost:8711"
cd /app/web
exec python -m uvicorn app:app --host 0.0.0.0 --port "${PORT}" --no-access-log
