#!/usr/bin/env bash
# Reinicia el Ollama de Windows (desde WSL) escuchando SOLO en 127.0.0.1:11434 (no se expone a la red);
# el contenedor lo alcanza igual por host.docker.internal → loopback de Windows.
# Lo usa el botón "reparar Ollama" del panel /system (vía scripts/host_agent.py).
# (WSLENV hace que OLLAMA_HOST llegue al proceso de Windows.)
#   OLLAMA_EXE = ruta a ollama.exe (por defecto se busca en el perfil de tu usuario de Windows).
if [ -z "${OLLAMA_EXE:-}" ]; then
  WINUSER="$(cmd.exe /c 'echo %USERNAME%' 2>/dev/null | tr -d '\r')"
  OLLAMA_EXE="/mnt/c/Users/${WINUSER}/AppData/Local/Programs/Ollama/ollama.exe"
fi
if [ ! -x "$OLLAMA_EXE" ]; then
  echo "[!] no encontré ollama.exe en $OLLAMA_EXE — definí OLLAMA_EXE con la ruta correcta"
  exit 1
fi

echo "== cerrando Ollama actual =="
taskkill.exe /F /IM "ollama app.exe" >/dev/null 2>&1 && echo "  cerrado: ollama app.exe (tray)"
taskkill.exe /F /IM ollama.exe >/dev/null 2>&1 && echo "  cerrado: ollama.exe (server)"
sleep 2

echo "== relanzando en 127.0.0.1:11434 =="
OLLAMA_HOST=127.0.0.1:11434 WSLENV="OLLAMA_HOST${WSLENV:+:$WSLENV}" setsid nohup "$OLLAMA_EXE" serve >/tmp/ollama.log 2>&1 &
# esperar a que levante
for i in $(seq 1 15); do
  docker exec morochoai curl -s -m 2 -o /dev/null http://host.docker.internal:11434/api/tags 2>/dev/null && break
  sleep 1
done

echo "== modelos que ve AHORA (desde el contenedor) =="
docker exec morochoai curl -s -m 4 http://host.docker.internal:11434/api/tags 2>/dev/null | python3 -c "import sys,json;d=json.load(sys.stdin);print('  ', [m['name'] for m in d.get('models',[])] or 'VACIO')"
