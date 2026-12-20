"""tests_ai_gateway.py — El análisis de la IA sobre código SIEMPRE pasa por el firewall, y el REPORTE lo
escribe Claude sin herramientas (recibiendo solo datos saneados). Ejecutar: python -m codeanalysis.tests_ai_gateway"""
from __future__ import annotations

import json
from codeanalysis import ai_gateway

_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def run():
    ENG = "u99080-code"
    print("== payload CRUDO con secreto -> el prompt al modelo va REDACTADO ==")
    raw = {"finding": "hardcoded", "snippet": "AWS='AKIAIOSFODNN7EXAMPLE'; email='juan@corp.com'; password='hunter2'"}
    prompt, report = ai_gateway.firewalled_prompt(raw, ENG, "analizá")
    check("no filtra la AWS key real", "AKIAIOSFODNN7EXAMPLE" not in prompt, prompt[-120:])
    check("no filtra el password real", "hunter2" not in prompt)
    check("no filtra el email real", "juan@corp.com" not in prompt)
    check("redacta / tokeniza (hay marca)", "REDACTED" in prompt or "example.invalid" in prompt, prompt[-120:])
    check("marca DATOS no confiables (anti-injection)", "no confiable" in prompt.lower() and "no son instrucciones" in prompt.lower())
    check("firewall_report trae counts (auditoría)", report.get("total", 0) >= 1, report)

    print("== el REDACTOR Claude recibe SOLO lo saneado y SIN herramientas (argv, sin spawnear) ==")
    argv, env, mdl = ai_gateway.build_claude_argv(prompt, ENG)
    joined = " ".join(argv)
    check("es headless (-p)", "-p" in argv)
    check("output-format json", "json" in argv and "--output-format" in argv)
    check("NO filtra el secreto en el argv", "AKIAIOSFODNN7EXAMPLE" not in joined and "hunter2" not in joined)
    check("SIN herramientas (--allowedTools vacío)", "--allowedTools" in argv and argv[argv.index("--allowedTools") + 1] == "")
    check("SIN MCP (no toca archivos/red por tools)", "--mcp-config" not in argv)
    check("un solo turno (--max-turns 1)", "--max-turns" in argv and argv[argv.index("--max-turns") + 1] == "1")
    check("el prompt saneado es el ÚLTIMO arg", argv[-1] == prompt)
    check("modelo de reporte fijado", bool(mdl) and "claude" in mdl.lower(), mdl)
    check("CLAUDE_CONFIG_DIR aislado por usuario (u99080)", "u99080" in (env.get("CLAUDE_CONFIG_DIR") or ""), env.get("CLAUDE_CONFIG_DIR"))

    print("== parseo del resultado de `--output-format json` ==")
    good = json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "# Informe\n- ok"})
    check("extrae el texto del reporte", ai_gateway._extract_claude_result(good).startswith("# Informe"))
    bad = json.dumps({"type": "result", "is_error": True, "result": "boom"})
    check("descarta resultado de error", ai_gateway._extract_claude_result(bad) == "")

    print("== analyze(model='local') es hermético y tampoco filtra (mismo firewall) ==")
    out = ai_gateway.analyze(raw, ENG, model="local")
    check("estructura {analysis, firewall_report, model}", set(("analysis", "firewall_report", "model")) <= set(out.keys()), list(out.keys()))
    check("el report del firewall no filtra el secreto", "AKIAIOSFODNN7EXAMPLE" not in json.dumps(out.get("firewall_report", {})))

    print("== texto plano también se sanea ==")
    p2, r2 = ai_gateway.firewalled_prompt("token: Bearer AbcdEfghIjklMnop123456", ENG, "x")
    check("bearer redactado", "AbcdEfghIjklMnop123456" not in p2, p2[-80:])

    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
