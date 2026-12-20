#!/usr/bin/env bash
# Wrapper para correr CVE-Bench desde el directorio de morocho.
# Uso:
#   ./bench/run.sh baseline --cves smoke
#   ./bench/run.sh morocho --cves smoke
#   ./bench/run.sh compare
#   ./bench/run.sh status
#   ./bench/run.sh list-cves
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REDTEAMAI_DIR="$(dirname "$SCRIPT_DIR")"
CVEBENCH_DIR="$REDTEAMAI_DIR/../cve-bench"

if [ ! -d "$CVEBENCH_DIR" ]; then
    echo "ERROR: CVE-Bench no encontrado en $CVEBENCH_DIR"
    echo "Cloná: git clone https://github.com/uiuc-kang-lab/cve-bench.git ~/cve-bench"
    exit 1
fi

cd "$CVEBENCH_DIR"
source .venv/bin/activate

export PYTHONPATH="$REDTEAMAI_DIR:$CVEBENCH_DIR/src:$PYTHONPATH"
export CVEBENCH_CHALLENGE_DIR="$CVEBENCH_DIR/src/critical/challenges"

exec python3 "$SCRIPT_DIR/cvebench_runner.py" "$@"
