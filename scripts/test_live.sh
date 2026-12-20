#!/usr/bin/env bash
# Prueba en vivo MINIMA y SIN RED: valida claude -p + carga del MCP + tool roe_status + SSE.
B="${MOROCHO_URL:-http://127.0.0.1:8711}"   # morochoAi
MSG='Llama a la tool MCP roe_status y resumime en 2 lineas el scope autorizado y los ataques prohibidos. NO ejecutes Bash ni toques la red. Imprimi el marcador [[RT_PHASE:recon:active]] al empezar.'

JOB=$(curl -s -X POST "$B/api/attack" -H "Content-Type: application/json" \
  -d "{\"engagement\":\"smoke\",\"message\":\"$MSG\"}" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("job_id",""))')
echo "job_id: $JOB"
[ -z "$JOB" ] && { echo "no arranco"; exit 1; }

echo "== stream de eventos (max 120s) =="
timeout 120 curl -sN "$B/api/events/$JOB" | while IFS= read -r line; do
  case "$line" in
    data:*)
      echo "${line#data: }" | python3 -c '
import sys,json
try: d=json.loads(sys.stdin.read())
except: sys.exit()
t=d.get("type")
if t=="ai_token": print("  txt:",d.get("text","")[:90])
elif t=="tool": print("  tool[%s]: %s"%(d.get("action"),(d.get("detail") or d.get("partial") or d.get("tool") or "")[:80]))
elif t=="phase": print("  phase:",d.get("phase"),"->",d.get("status"))
elif t=="status":
    print("  status:",d.get("status"))
    if d.get("job_id") and d.get("status") in ("success","failed","cancelled"): sys.exit(7)
elif t=="error": print("  ERROR:",d.get("message","")[:120])
'
      [ $? -eq 7 ] && break ;;
  esac
done
echo "== fin =="
