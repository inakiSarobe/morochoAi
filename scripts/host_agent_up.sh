#!/usr/bin/env bash
# Arranca el agente del host (para que el panel /system pueda abrir Burp / reparar Ollama solo).
# Uso:  bash <carpeta de morochoAi>/scripts/host_agent_up.sh
if pgrep -f "scripts/host_agent.py" >/dev/null 2>&1; then
  echo "[+] host_agent ya está corriendo"
  exit 0
fi
setsid nohup python3 "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/host_agent.py" >/tmp/host_agent.log 2>&1 < /dev/null &
sleep 1
if pgrep -f "scripts/host_agent.py" >/dev/null 2>&1; then
  echo "[*] host_agent lanzado en 127.0.0.1:9099 (el panel /system ya puede abrir Burp/Ollama)"
else
  echo "[!] no arrancó; ver /tmp/host_agent.log"; tail -5 /tmp/host_agent.log 2>/dev/null
fi
