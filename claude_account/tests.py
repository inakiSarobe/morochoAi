"""tests.py — Tests del login de Claude Code POR USUARIO (cada uno en su CLAUDE_CONFIG_DIR aislado).

Ejecutar: python -m claude_account.tests   (dentro del contenedor).
Usa config_dirs temporales; NO completa un login real (captura la URL y cancela).
"""
from __future__ import annotations

import shutil
from pathlib import Path

from claude_account import (
    ClaudeCodeAccount, for_user, for_account, config_dir_for_user, config_dir_for_account,
    user_dir, list_account_ids, create_account, delete_account, primary_account_id, set_primary,
    engine_env_overrides_for_engagement, _URL_RE, MARKER,
)

TMP = Path("/app/data/__claude_acct_test")
_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def run():
    if TMP.exists():
        shutil.rmtree(TMP, ignore_errors=True)
    dir7 = TMP / "u7"
    acc = ClaudeCodeAccount(7, config_dir=dir7)

    print("== config_dir aislado en el env ==")
    env = acc.env({"PATH": "/bin"})
    check("CLAUDE_CONFIG_DIR apunta al dir del usuario", env.get("CLAUDE_CONFIG_DIR") == str(dir7), env.get("CLAUDE_CONFIG_DIR"))
    check("no pisa otras vars", env.get("PATH") == "/bin")

    print("== estado inicial: NOT_AUTHENTICATED (dir fresco) ==")
    st = acc.status()
    check("state NOT_AUTHENTICATED", st["state"] == "NOT_AUTHENTICATED", st.get("state"))
    check("loggedIn False", st["loggedIn"] is False)
    check("config_dir reportado", st.get("config_dir") == str(dir7))
    check("user_id reportado", st.get("user_id") == 7, st.get("user_id"))

    print("== seguridad: el status NO expone tokens/credenciales ==")
    blob = str(st).lower()
    check("sin 'token'/'credential'/'secret'", "token" not in blob and "credential" not in blob and "secret" not in blob, list(st.keys()))

    print("== etiqueta persiste en el dir del usuario ==")
    acc.set_label("cuenta de prueba")
    check("get_label lee lo guardado", acc.get_label() == "cuenta de prueba", acc.get_label())
    check("status incluye label", acc.status().get("label") == "cuenta de prueba")

    print("== regex de URL matchea el formato real de OAuth ==")
    sample = ("If the browser didn't open, visit: https://claude.com/cai/oauth/authorize?code=true&"
              "client_id=abc&response_type=code&redirect_uri=https%3A%2F%2Fplatform.claude.com&state=xyz")
    m = _URL_RE.search(sample)
    check("captura la URL", m and m.group(0).startswith("https://claude.com/") and "oauth/authorize" in m.group(0))

    print("== engine_env_overrides_for_engagement: SIEMPRE fija el dir del usuario dueño del engagement ==")
    ov7 = engine_env_overrides_for_engagement("u7-acme-corp")
    check("engagement u7 -> dir de u7", ov7.get("CLAUDE_CONFIG_DIR") == str(config_dir_for_user(7)), ov7)
    ov3 = engine_env_overrides_for_engagement("u3-otra")
    check("engagement u3 -> dir de u3 (distinto)", ov3.get("CLAUDE_CONFIG_DIR") == str(config_dir_for_user(3)) and ov3 != ov7, ov3)
    ovX = engine_env_overrides_for_engagement("sin-prefijo")
    check("sin prefijo -> dir 'default' (nunca vacío, ya no hay ~/.claude global)", ovX.get("CLAUDE_CONFIG_DIR", "").endswith("default"), ovX)

    print("== aislamiento: distintos usuarios -> distintos config_dir ==")
    check("config_dir_for_user separa por id", config_dir_for_user(7) != config_dir_for_user(8))
    check("for_user devuelve instancia estable (registro)", for_user(99) is for_user(99))

    print("== persistencia: el marcador sobrevive a 'reinicio' (nueva instancia mismo dir) ==")
    acc._set_marker(True)
    acc2 = ClaudeCodeAccount(7, config_dir=dir7)
    check("nueva instancia ve is_authenticated=True", acc2.is_authenticated() is True)
    acc2._set_marker(False)
    check("tras logout marker -> is_authenticated=False", acc.is_authenticated() is False)

    print("== INTEGRACIÓN: login_start captura una URL REAL del CLI (y cancelamos) ==")
    res = acc.login_start(label="etiqueta login")
    got_url = bool(res.get("login_url")) and "oauth/authorize" in (res.get("login_url") or "")
    check("login_start devolvió URL real", got_url, res.get("state"))
    check("estado WAITING_FOR_BROWSER", res.get("state") == "WAITING_FOR_BROWSER", res.get("state"))
    check("login_start guardó la etiqueta", acc.get_label() == "etiqueta login", acc.get_label())
    # la URL NO se persiste en ninguna tabla (solo se devuelve en memoria)
    acc.login_cancel()
    check("tras cancelar: no autenticado", acc.status()["state"] in ("NOT_AUTHENTICATED", "AUTHENTICATION_FAILED"))

    print("== MULTI-CUENTA: crear / listar / primaria / borrar (usuario de prueba 987654) ==")
    TU = 987654
    shutil.rmtree(user_dir(TU), ignore_errors=True)
    check("sin cuentas al inicio", list_account_ids(TU) == [], list_account_ids(TU))
    a1 = create_account(TU, "recon")
    a2 = create_account(TU, "auditor")
    check("crea a1,a2 incrementales", (a1, a2) == (1, 2), (a1, a2))
    check("list_account_ids -> [1,2]", list_account_ids(TU) == [1, 2], list_account_ids(TU))
    check("primaria = primera creada (1)", primary_account_id(TU) == 1, primary_account_id(TU))
    check("etiqueta guardada por cuenta", for_account(TU, 2).get_label() == "auditor")
    check("dirs por cuenta distintos", config_dir_for_account(TU, 1) != config_dir_for_account(TU, 2))
    set_primary(TU, 2)
    check("set_primary(2) aplica", primary_account_id(TU) == 2, primary_account_id(TU))
    check("motor usa la PRIMARIA (a2)",
          engine_env_overrides_for_engagement(f"u{TU}-x")["CLAUDE_CONFIG_DIR"] == str(config_dir_for_account(TU, 2)))
    delete_account(TU, 2)
    check("borrar a2 -> queda [1]", list_account_ids(TU) == [1], list_account_ids(TU))
    check("primaria re-apunta a la que queda (1)", primary_account_id(TU) == 1, primary_account_id(TU))
    a3 = create_account(TU, "tercera")
    check("nuevo id NO reusa el borrado (3, no 2)", a3 == 3, a3)
    shutil.rmtree(user_dir(TU), ignore_errors=True)

    print("== MIGRACIÓN layout viejo (archivos en u{id}/) -> u{id}/a1/ ==")
    TM = 987655
    shutil.rmtree(user_dir(TM), ignore_errors=True)
    ud = user_dir(TM)
    ud.mkdir(parents=True, exist_ok=True)
    (ud / ".credentials.json").write_text("{}", encoding="utf-8")
    (ud / ".rtai_connected").write_text("", encoding="utf-8")
    ids = list_account_ids(TM)                     # dispara la migración
    check("migra a [1]", ids == [1], ids)
    check("mueve .credentials.json a a1", (config_dir_for_account(TM, 1) / ".credentials.json").exists())
    check("marca primaria=1", primary_account_id(TM) == 1)
    check("no re-migra (idempotente)", list_account_ids(TM) == [1])
    shutil.rmtree(user_dir(TM), ignore_errors=True)

    shutil.rmtree(TMP, ignore_errors=True)
    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
