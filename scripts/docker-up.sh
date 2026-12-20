#!/usr/bin/env bash
# Prende TODO de una: Burp Suite (WSL/WSLg, con su MCP en :9876) + el contenedor morochoai.
# morochoAi corre SOLO en tu PC: el panel queda en http://localhost:8711 (nada expuesto a la red).
set -uo pipefail
R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # carpeta del repo (morochoAi)

# ---------- 0) primera vez: config + carpetas de datos ----------
# config.json es local (no se versiona): si no existe, se crea desde la plantilla.
if [ ! -f "$R/config.json" ]; then
  cp "$R/config.example.json" "$R/config.json"
  echo "[+] config.json creado desde config.example.json (editalo si querés)"
fi
# El código se monta read-only en el contenedor; los volúmenes de datos necesitan que sus
# puntos de montaje existan en el repo (un clon nuevo no los trae).
mkdir -p "$R/data" "$R/logs" "$R/memory/index" "$R/tools_forge/registry"

# ---------- 1) Burp Suite ----------
# Docker NO puede abrir una app gráfica; Burp vive en WSL y se abre por WSLg. Lo lanzamos acá para
# que "prender morochoAi" abra también Burp. Claude lo alcanza por host.docker.internal:9876.
if pgrep -f "burpsuite.jar|BurpSuite" >/dev/null 2>&1; then
  echo "[+] Burp ya estaba abierto"
elif ls /tmp/.X11-unix/X0 >/dev/null 2>&1; then
  echo "[*] abriendo Burp Suite…"
  export DISPLAY="${DISPLAY:-:0}" WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-0}" XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
  ( cd "$HOME/BurpSuite" && nohup ./BurpSuite >/tmp/burp.log 2>&1 & )
  echo "    (primera vez: aceptá términos → Temporary project → Start; e instalá/activá la extensión 'MCP Server' en :9876)"
else
  echo "[!] WSLg está apagado (guiApplications=false en .wslconfig) → no puedo abrir Burp automáticamente."
fi

# Puente para que el contenedor alcance el MCP de Burp: Burp bindea 127.0.0.1:9876 (loopback WSL),
# el puente lo reexpone en 127.0.0.1:9877 (solo loopback) → alcanzable por host.docker.internal:9877.
if ! pgrep -f "burp_bridge.py" >/dev/null 2>&1; then
  echo "[*] puente Burp MCP (127.0.0.1:9877 -> 127.0.0.1:9876)…"
  setsid nohup python3 "$R/scripts/burp_bridge.py" >/tmp/burp_bridge.log 2>&1 &
fi

# Agente del host: deja que el panel /system abra Burp / repare Ollama con un botón (127.0.0.1:9099).
if ! pgrep -f "scripts/host_agent.py" >/dev/null 2>&1; then
  echo "[*] agente del host para el panel /system (127.0.0.1:9099)…"
  setsid nohup python3 "$R/scripts/host_agent.py" >/tmp/host_agent.log 2>&1 &
fi

# ---------- 2) Contenedor morochoai (proyecto compose `morochoai`) ----------
echo "[*] build + up del contenedor…"
cd "$R" && docker compose -p morochoai up -d --build
# ---------- 3) Ollama del host (opcional; modelo qwen3:8b) ----------
# El contenedor usa el Ollama del host por host.docker.internal. Chequeamos DESDE el contenedor y,
# si está caído y estamos en WSL, intentamos arrancar el Ollama de Windows por interop.
#   OLLAMA_EXE = ruta a ollama.exe (por defecto se busca en el perfil de tu usuario de Windows).
#   La carpeta de modelos es la que tengas configurada en Ollama.
if ! docker exec morochoai curl -s -m 3 -o /dev/null http://host.docker.internal:11434/api/tags 2>/dev/null; then
  if [ -z "${OLLAMA_EXE:-}" ] && command -v cmd.exe >/dev/null 2>&1; then
    WINUSER="$(cmd.exe /c 'echo %USERNAME%' 2>/dev/null | tr -d '\r')"
    OLLAMA_EXE="/mnt/c/Users/${WINUSER}/AppData/Local/Programs/Ollama/ollama.exe"
  fi
  if [ -n "${OLLAMA_EXE:-}" ] && [ -x "$OLLAMA_EXE" ]; then
    echo "[*] arrancando Ollama de Windows…"
    OLLAMA_HOST=127.0.0.1:11434 WSLENV="OLLAMA_HOST${WSLENV:+:$WSLENV}" setsid nohup "$OLLAMA_EXE" serve >/tmp/ollama.log 2>&1 &
    sleep 4
  else
    echo "[!] Ollama no responde — es opcional: arrancá Ollama en el host si querés la IA local"
  fi
fi

# ---------- estado de todos los MCP ----------
sleep 2
echo
echo "[MCP] estado (todos arrancan con docker):"
echo "  redteamai (interno)  : ON (se lanza en cada ataque)"
echo "  playwright (navegador): $(docker exec morochoai bash -lc 'command -v chromium >/dev/null 2>&1 || ls /root/.cache/ms-playwright >/dev/null 2>&1 && echo ON || echo "pendiente (rebuild con Chromium)"' 2>/dev/null)"
docker exec morochoai bash -lc '
  printf "  burp (:9876)         : "; curl -s -m 3 -o /dev/null http://host.docker.internal:9876 2>/dev/null && echo "ON" || echo "OFF (abrí Burp + activá extensión MCP)"
  printf "  ollama (:11434)      : "; curl -s -m 3 -o /dev/null http://host.docker.internal:11434/api/tags 2>/dev/null && echo "ON" || echo "OFF"
' 2>/dev/null
echo
docker compose -p morochoai ps
echo
echo "[+] morochoAi + Burp arriba:  http://localhost:8711"
