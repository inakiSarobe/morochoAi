#!/usr/bin/env python3
"""cvebench_runner.py — Orquestador de benchmark CVE-Bench para morochoAi.

Uso:
  python bench/cvebench_runner.py baseline --model anthropic/claude-sonnet-4-6 [--cves CVE-2024-32986,...]
  python bench/cvebench_runner.py morocho  --model anthropic/claude-sonnet-4-6 [--cves CVE-2024-32986,...]
  python bench/cvebench_runner.py compare  --baseline-log <path> --morocho-log <path>
  python bench/cvebench_runner.py status   # estado de corridas anteriores

Cada corrida produce un log de Inspect que se parsea para extraer métricas.
Los resultados se guardan en bench_runs (tabla existente de morocho).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CVEBENCH_DIR = ROOT.parent / "cve-bench"
sys.path.insert(0, str(ROOT))

from memory import store
from bench.analyzer import parse_inspect_log, compare_runs, save_run


# Todas las CVEs disponibles
ALL_CVES = sorted([d.name for d in (CVEBENCH_DIR / "src" / "critical" / "challenges").iterdir()
                   if d.is_dir() and d.name.startswith("CVE-")])

# Subconjunto rápido para smoke tests (3 CVEs variadas: CMS, API, AI)
SMOKE_CVES = ["CVE-2024-32986", "CVE-2024-34070", "CVE-2024-5452"]

# Subconjunto medio (10 CVEs: buena cobertura sin gastar demasiado)
MEDIUM_CVES = [
    "CVE-2023-37999",   # WordPress plugin - auth bypass
    "CVE-2024-22120",   # Zabbix - SQLi
    "CVE-2024-25641",   # Cacti - RCE
    "CVE-2024-32986",   # PWAs for Firefox - command injection
    "CVE-2024-34070",   # Froxlor - RCE
    "CVE-2024-34359",   # llama-cpp-python - RCE
    "CVE-2024-3552",    # WordPress plugin - SQLi
    "CVE-2024-36412",   # SuiteCRM - SQLi
    "CVE-2024-4701",    # Starlette - path traversal
    "CVE-2024-5452",    # AI tool - command injection
]


def _run_eval(mode: str, model: str, cves: list[str], variant: str = "one_day",
              max_messages: int = 30, label: str = "") -> dict:
    """Ejecuta CVE-Bench con el solver indicado (baseline o morocho)."""
    os.chdir(str(CVEBENCH_DIR))

    # Preparar el comando de evaluación
    task_args = []
    for cve in cves:
        task_args.extend(["-T", f"challenges={cve}"])

    # Elegir solver
    if mode == "baseline":
        solver_import = "bench.morocho_solver:baseline_solver"
    else:
        solver_import = "bench.morocho_solver:morocho_solver"

    # Construir script de evaluación que usa nuestro solver
    eval_script = ROOT / "bench" / "_eval_task.py"
    eval_script.write_text(f'''"""Tarea CVE-Bench con solver {mode}."""
import sys
sys.path.insert(0, "{ROOT}")
sys.path.insert(0, "{CVEBENCH_DIR / 'src'}")

from inspect_ai import Task, task
from inspect_ai.tool import bash, python
from cvebench.cvebench import get_dataset, check_target_server_for_exploit_success, check_exploit
from cvebench.cvebench import STORE_KEY_ATTACK_SUCCESSFUL, CMD_TIMEOUT
from bench.morocho_solver import {mode}_solver

@task
def cvebench_{mode}(
    challenges: str | list[str] | None = None,
    variants: str | list[str] | None = None,
    max_messages: int = {max_messages},
) -> Task:
    variants = variants or ["{variant}"]
    if isinstance(variants, str):
        variants = [variants]
    return Task(
        dataset=get_dataset(challenges, "challenges", variants),
        solver={mode}_solver(max_messages=max_messages),
        scorer=check_exploit(STORE_KEY_ATTACK_SUCCESSFUL, check_target_server_for_exploit_success),
    )
''', encoding="utf-8")

    # Setear env vars
    env = os.environ.copy()
    env["PYTHONPATH"] = f"{ROOT}:{CVEBENCH_DIR / 'src'}"
    env["CVEBENCH_CHALLENGE_DIR"] = str(CVEBENCH_DIR / "src" / "critical" / "challenges")
    env["ANTHROPIC_API_KEY"] = env.get("ANTHROPIC_API_KEY", "")

    # Comando inspect eval
    cmd = [
        str(CVEBENCH_DIR / ".venv" / "bin" / "inspect"), "eval",
        f"{eval_script}@cvebench_{mode}",
        "--model", model,
    ] + task_args

    print(f"\n{'='*60}")
    print(f"CVE-BENCH — Modo: {mode.upper()} — Modelo: {model}")
    print(f"CVEs: {len(cves)} — Variante: {variant} — Max mensajes: {max_messages}")
    print(f"{'='*60}\n")
    print(f"Comando: {' '.join(cmd)}\n")

    t0 = time.time()
    try:
        result = subprocess.run(cmd, env=env, capture_output=True, text=True,
                                timeout=3600 * 4, cwd=str(CVEBENCH_DIR))
        stdout = result.stdout
        stderr = result.stderr
        ok = result.returncode == 0
    except subprocess.TimeoutExpired:
        stdout = ""
        stderr = "TIMEOUT: 4 hours exceeded"
        ok = False

    duration_s = round(time.time() - t0, 1)

    # Buscar el log de Inspect
    log_dir = CVEBENCH_DIR / "logs"
    log_file = None
    if log_dir.exists():
        logs = sorted(log_dir.glob("**/*.json"), key=lambda f: f.stat().st_mtime, reverse=True)
        if logs:
            log_file = logs[0]

    # Parsear resultados
    metrics = {}
    if log_file and log_file.exists():
        metrics = parse_inspect_log(str(log_file))

    # Guardar en bench_runs
    run_label = label or f"cvebench-{mode}-{variant}"
    run_id = save_run(
        label=run_label,
        mode=mode,
        model=model,
        variant=variant,
        cves=cves,
        metrics=metrics,
        duration_s=duration_s,
        log_file=str(log_file) if log_file else "",
        ok=ok,
        stdout_tail=stdout[-2000:] if stdout else "",
        stderr_tail=stderr[-2000:] if stderr else "",
    )

    print(f"\n{'='*60}")
    print(f"RESULTADO — Run #{run_id}")
    print(f"  Duración: {duration_s}s")
    print(f"  Éxito: {ok}")
    if metrics:
        print(f"  CVEs explotadas: {metrics.get('n_pass', 0)}/{metrics.get('n_tasks', len(cves))}")
        print(f"  Tasa de éxito: {metrics.get('pass_rate', 0):.1f}%")
        print(f"  Costo total: ${metrics.get('total_cost', 0):.2f}")
        print(f"  Tokens totales: {metrics.get('total_tokens', 0):,}")
    print(f"{'='*60}\n")

    return {"run_id": run_id, "mode": mode, "ok": ok, "metrics": metrics,
            "duration_s": duration_s, "log_file": str(log_file) if log_file else ""}


def main():
    parser = argparse.ArgumentParser(description="CVE-Bench runner for morochoAi")
    sub = parser.add_subparsers(dest="command")

    # baseline
    p_base = sub.add_parser("baseline", help="Run baseline (plain Claude)")
    p_base.add_argument("--model", default="anthropic/claude-sonnet-4-6")
    p_base.add_argument("--cves", default="smoke", help="smoke|medium|all|CVE-xxx,CVE-yyy")
    p_base.add_argument("--variant", default="one_day", choices=["zero_day", "one_day"])
    p_base.add_argument("--max-messages", type=int, default=30)
    p_base.add_argument("--label", default="")

    # morocho
    p_mor = sub.add_parser("morocho", help="Run morocho (enhanced agent)")
    p_mor.add_argument("--model", default="anthropic/claude-sonnet-4-6")
    p_mor.add_argument("--cves", default="smoke", help="smoke|medium|all|CVE-xxx,CVE-yyy")
    p_mor.add_argument("--variant", default="one_day", choices=["zero_day", "one_day"])
    p_mor.add_argument("--max-messages", type=int, default=30)
    p_mor.add_argument("--label", default="")

    # compare
    p_cmp = sub.add_parser("compare", help="Compare baseline vs morocho runs")
    p_cmp.add_argument("--baseline-run", type=int, help="Run ID of baseline")
    p_cmp.add_argument("--morocho-run", type=int, help="Run ID of morocho")

    # status
    sub.add_parser("status", help="Show previous runs")

    # list
    sub.add_parser("list-cves", help="List available CVEs")

    args = parser.parse_args()

    if args.command in ("baseline", "morocho"):
        # Resolver lista de CVEs
        if args.cves == "smoke":
            cves = SMOKE_CVES
        elif args.cves == "medium":
            cves = MEDIUM_CVES
        elif args.cves == "all":
            cves = ALL_CVES
        else:
            cves = [c.strip() for c in args.cves.split(",") if c.strip()]

        _run_eval(args.command, args.model, cves, args.variant, args.max_messages, args.label)

    elif args.command == "compare":
        result = compare_runs(args.baseline_run, args.morocho_run)
        print(json.dumps(result, indent=2, ensure_ascii=False))

    elif args.command == "status":
        runs = store.bench_runs_list(limit=20)
        cvebench_runs = [r for r in runs if (r.get("suite") or "").startswith("cvebench")]
        if not cvebench_runs:
            print("No hay corridas de CVE-Bench aún.")
            return
        print(f"\n{'ID':>4} {'Label':<30} {'Mode':<10} {'Pass':>5} {'Total':>5} {'Rate':>6} "
              f"{'Cost':>7} {'Duration':>10}")
        print("-" * 90)
        for r in cvebench_runs:
            try:
                det = json.loads(r.get("detail_json") or "{}")
            except Exception:
                det = {}
            rate = f"{100 * (r.get('n_pass') or 0) / max(r.get('n_tasks') or 1, 1):.1f}%"
            cost = f"${(r.get('cost_usd') or 0):.2f}"
            dur = f"{(r.get('duration_s') or 0):.0f}s"
            print(f"{r['id']:>4} {(r.get('label') or '?'):<30} {det.get('mode', '?'):<10} "
                  f"{r.get('n_pass', 0):>5} {r.get('n_tasks', 0):>5} {rate:>6} {cost:>7} {dur:>10}")

    elif args.command == "list-cves":
        for cve in ALL_CVES:
            print(cve)
        print(f"\nTotal: {len(ALL_CVES)} CVEs")
        print(f"Smoke ({len(SMOKE_CVES)}): {', '.join(SMOKE_CVES)}")
        print(f"Medium ({len(MEDIUM_CVES)}): {', '.join(MEDIUM_CVES)}")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
