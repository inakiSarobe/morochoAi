"""tests_output_firewall.py — Fase 8: saneo en el bridge (Output Firewall + anti-fuga de persistencia).
Ejecutar: python -m security.tests_output_firewall"""
from __future__ import annotations

import json
from pathlib import Path

from bridge import bridgepass as bp, events as ev, BridgeManager
from security import tokenizer

ENG = "u99003-obtest"
_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def _clean():
    tokenizer.init()
    with tokenizer._conn() as c:
        c.execute("DELETE FROM firewall_tokens WHERE engagement=?", (ENG,))


def run():
    _clean()

    print("== _sanitize_wire: saneo de campos de texto del evento ==")
    w = bp._sanitize_wire({"type": "ai_token", "text": "el admin es juan.perez@empresa.com"}, ENG)
    check("email en ai_token (Output Firewall) -> sintético", "@example.invalid" in w["text"] and "juan.perez" not in w["text"], w["text"])
    w = bp._sanitize_wire({"type": "tool", "partial": "resp: password=SuperSecreta123"}, ENG)
    check("secreto en tool.partial -> redactado", "REDACTED" in w["partial"] and "SuperSecreta123" not in w["partial"], w["partial"])
    w = bp._sanitize_wire({"type": "tool", "detail": "curl -H 'Authorization: Bearer AbcdEfghIjklMnop123456'"}, ENG)
    check("bearer en tool.detail -> redactado", "REDACTED" in w["detail"] and "AbcdEfgh" not in w["detail"], w["detail"])
    w = bp._sanitize_wire({"type": "result", "finding": {"title": "user maria@x.com es admin", "severity": "high"}}, ENG)
    check("PII en finding.title -> sintético", "@example.invalid" in w["finding"]["title"], w["finding"]["title"])
    w = bp._sanitize_wire({"type": "ai_token", "text": "a@b.com"}, None)
    check("sin engagement -> no toca", w["text"] == "a@b.com")

    print("== _sanitize_raw_line: stream-json crudo, JSON-aware ==")
    raw = json.dumps({"type": "user", "message": {"content": [
        {"type": "tool_result", "content": "{\"email\":\"cliente@corp.com\",\"password_hash\":\"$2b$12$abcdefghijklmnopqrstuv\"}"}]}})
    out = bp._sanitize_raw_line(raw + "\n", ENG)
    check("raw: email saneado", "cliente@corp.com" not in out, out[:120])
    check("raw: hash redactado", "$2b$12$abcdefghijklmnopqrstuv" not in out, out[:120])
    check("raw: sigue siendo JSON válido", json.loads(out.strip()).get("type") == "user")
    nonjson = "ruido de shell no-json\n"
    check("raw no-JSON -> intacto", bp._sanitize_raw_line(nonjson, ENG) == nonjson)

    print("== integración: _emit persiste el evento SANEADO ==")
    tmp = Path("/tmp/_ob_test_jobs")
    tmp.mkdir(parents=True, exist_ok=True)
    mgr = BridgeManager(tmp)
    job = mgr.create_job("obtest1", ["true"], None, env={"RTAI_ENGAGEMENT": ENG})
    mgr._emit(job, ev.ai_token("claude", "encontré a pedro@empresa.com con rol admin"))
    persisted = job.events_file.read_text(encoding="utf-8")
    check("evento persistido saneado (no hay email real)", "pedro@empresa.com" not in persisted, persisted[:160])
    check("evento persistido tiene el sintético", "@example.invalid" in persisted)
    import shutil
    shutil.rmtree(tmp, ignore_errors=True)

    _clean()
    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
