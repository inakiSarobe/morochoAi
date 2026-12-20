#!/usr/bin/env bash
# Levanta SOLO Burp Suite (WSLg) + el puente MCP (127.0.0.1:9877 -> 127.0.0.1:9876) para el contenedor.
# Uso:  wsl bash <carpeta de morochoAi>/scripts/burp.sh
R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # carpeta del repo (morochoAi)

if pgrep -f "burpsuite.jar|BurpSuite" >/dev/null 2>&1; then
  echo "[+] Burp ya está abierto"
elif ls /tmp/.X11-unix/X0 >/dev/null 2>&1; then
  echo "[*] abriendo Burp Suite…"
  export DISPLAY="${DISPLAY:-:0}" WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-0}" XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
  ( cd "$HOME/BurpSuite" && setsid nohup ./BurpSuite >/tmp/burp.log 2>&1 & )
  echo "    (1ra vez: Next → Start Burp (Temporary project); y activá la extensión 'MCP Server' en :9876)"
else
  echo "[!] WSLg apagado (guiApplications=false en .wslconfig) → no puedo abrir Burp."
fi

# puente: Burp bindea [::ffff:127.0.0.1]:9876; el puente lo reexpone en 127.0.0.1:9877 (solo loopback)
if ! pgrep -f "burp_bridge.py" >/dev/null 2>&1; then
  echo "[*] puente Burp MCP (127.0.0.1:9877 -> 127.0.0.1:9876)…"
  setsid nohup python3 "$R/scripts/burp_bridge.py" >/tmp/burp_bridge.log 2>&1 &
else
  echo "[+] puente ya corriendo"
fi

sleep 2
printf "[estado] MCP de Burp (:9876 desde el contenedor): "
docker exec morochoai curl -s -m 3 -o /dev/null http://host.docker.internal:9876 2>/dev/null \
  && echo "ON ✅" || echo "OFF (abrí el proyecto en Burp + activá la extensión 'MCP Server')"
