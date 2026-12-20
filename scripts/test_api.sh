#!/usr/bin/env bash
B="${MOROCHO_URL:-http://127.0.0.1:8711}"   # morochoAi
j() { python3 -c 'import sys,json;d=json.load(sys.stdin);print(json.dumps(d,ensure_ascii=False)[:400])'; }
echo "== GET / (SPA) =="; curl -s "$B/" | grep -o "<title>[^<]*</title>"
echo "== GET /api/health =="; curl -s "$B/api/health" | j
echo "== GET /api/roe/categories =="; curl -s "$B/api/roe/categories" | python3 -c 'import sys,json;print("categorias:",len(json.load(sys.stdin)["categories"]))'
echo "== GET /api/roe?engagement=acme-demo =="; curl -s "$B/api/roe?engagement=acme-demo" | python3 -c 'import sys,json;d=json.load(sys.stdin);print("scope_in:",[s["value"] for s in d["scope_in"]],"| forbidden:",len(d["forbidden"]),"| creds pw enmascarada:",[c["password"] for c in d["credentials"]])'
echo "== GET /api/agents?q=... =="; curl -s "$B/api/agents?q=sql%20injection%20e%20idor%20en%20api" | python3 -c 'import sys,json;print("RAG:",[a["agent"] for a in json.load(sys.stdin)["agents"]])'
echo "== GET /api/findings?engagement=acme-demo =="; curl -s "$B/api/findings?engagement=acme-demo" | python3 -c 'import sys,json;f=json.load(sys.stdin)["findings"];print("findings:",len(f), "->", [x["title"] for x in f][:3])'
echo "== GET /api/tools =="; curl -s "$B/api/tools" | python3 -c 'import sys,json;t=json.load(sys.stdin)["tools"];print("tools:",[x["name"] for x in t])'
echo "== POST /api/roe (guardar test) =="; curl -s -X POST "$B/api/roe" -H "Content-Type: application/json" -d '{"engagement":"smoke","scope_in":[{"kind":"domain","value":"demo.test"}],"forbidden":["ddos","destructive"]}' | j
