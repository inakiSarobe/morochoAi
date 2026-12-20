#!/usr/bin/env bash
# Detiene el backend de morochoAi arrancado con scripts/start.sh (uvicorn en el puerto de morochoAi).
PORT="${MOROCHO_PORT:-8711}"
pids="$(pgrep -f "uvicorn app:app .*--port ${PORT}" 2>/dev/null)"
if [ -n "$pids" ]; then
  echo "$pids" | xargs -r kill
  echo "[+] morochoAi detenido (pids: $pids)"
else
  echo "[*] no habia backend de morochoAi corriendo en el puerto ${PORT}"
fi
