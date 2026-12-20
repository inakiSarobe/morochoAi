#!/usr/bin/env bash
# Apaga morochoAi (mantiene los volúmenes morochoai_*: findings, RoE, memoria, arsenal).
# Solo toca el proyecto compose `morochoai`.
R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # carpeta del repo (morochoAi)
cd "$R"
docker compose -p morochoai down
echo "[+] morochoAi apagado (datos preservados en los volúmenes morochoai_*)."
