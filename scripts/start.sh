#!/usr/bin/env bash
# Arranca morochoAi SIN Docker: (1) Ollama, (2) indice de agentes, (3) backend web (uvicorn).
# Escucha SOLO en localhost (config.json → "host": "127.0.0.1"), puerto 8711 (MOROCHO_PORT para cambiarlo).
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # carpeta del repo (morochoAi)
[ -f "$ROOT/config.json" ] || { cp "$ROOT/config.example.json" "$ROOT/config.json"; echo "[+] config.json creado desde config.example.json"; }
HOST="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("host","127.0.0.1"))' "$ROOT/config.json" 2>/dev/null || echo 127.0.0.1)"
PORT="${MOROCHO_PORT:-8711}"
cd "$ROOT"
mkdir -p "$ROOT/logs"

# 1) Ollama local (para tareas cerradas con guard; si no arranca, el sistema cae a Claude)
if ! curl -s -o /dev/null http://127.0.0.1:11434/api/tags 2>/dev/null; then
  echo "[*] arrancando ollama serve…"
  (nohup ollama serve >"$ROOT/logs/ollama.log" 2>&1 &)
  sleep 2
fi
ollama list 2>/dev/null | grep -q "qwen2.5" || echo "[!] modelo qwen2.5 no encontrado (ollama pull qwen2.5:7b) — opcional"

# 2) indice RAG de agentes
python3 orchestrator/agent_router.py index >/dev/null 2>&1 && echo "[+] indice de agentes OK"

# 3) backend
export PYTHONPATH="$ROOT"
echo "[+] morochoAi en http://localhost:${PORT}  (escuchando en ${HOST})"
cd "$ROOT/web"
exec python3 -m uvicorn app:app --host "$HOST" --port "$PORT" --no-access-log
