#!/usr/bin/env bash
R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # carpeta del repo (morochoAi)
export RTAI_ROE_FILE="$R/data/roe/acme-demo.json"
run() {
  local expect="$1"; local desc="$2"; local json="$3"
  local err; err=$(echo "$json" | python3 "$R/hooks/roe_guard_hook.py" 2>&1 >/dev/null)
  local rc=$?
  local got="ALLOW"; [ $rc -eq 2 ] && got="BLOCK"
  local mark="ok "; [ "$got" != "$expect" ] && mark="XX "
  printf "%s %-6s(esp %-5s) %-28s %s\n" "$mark" "$got" "$expect" "$desc" "$err"
}
run ALLOW "target en scope"      '{"tool_name":"Bash","tool_input":{"command":"curl -s https://app.acme.com/login"}}'
run ALLOW "nuclei IP + -t cves/" '{"tool_name":"Bash","tool_input":{"command":"nuclei -u http://10.0.0.7 -t cves/"}}'
run ALLOW "op local sin red"     '{"tool_name":"Bash","tool_input":{"command":"cat urls.txt | wc -l"}}'
run ALLOW "git clone github"     '{"tool_name":"Bash","tool_input":{"command":"git clone https://github.com/x/y"}}'
run BLOCK "target fuera scope"   '{"tool_name":"Bash","tool_input":{"command":"httpx -u https://evil.com"}}'
run BLOCK "host excluido"        '{"tool_name":"Bash","tool_input":{"command":"curl https://billing.acme.com"}}'
run BLOCK "fuerza bruta"         '{"tool_name":"Bash","tool_input":{"command":"hydra -l admin -P rockyou.txt app.acme.com"}}'
run BLOCK "threads > max"        '{"tool_name":"Bash","tool_input":{"command":"ffuf -u https://app.acme.com/FUZZ -w w.txt -t 300"}}'
run BLOCK "WebFetch fuera scope" '{"tool_name":"WebFetch","tool_input":{"url":"https://attacker.io/x"}}'
run BLOCK "destructivo firma"    '{"tool_name":"Bash","tool_input":{"command":"sqlmap -u https://app.acme.com/x?id=1 --sql-query \"drop table users\""}}'
