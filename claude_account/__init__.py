"""claude_account — Login OFICIAL de Claude Code POR USUARIO, cada uno en su CLAUDE_CONFIG_DIR aislado.

- Usa el mecanismo real del CLI: `claude auth login --claudeai` (suscripción), `claude auth status --json`,
  `claude auth logout`. NO API key, NO setup-token, NO pegar tokens internos.
- Cada usuario de la plataforma tiene su propio dir: `data/claude-accounts/u{user_id}/` (volumen rtai_data
  → persistente). Al seleccionar otro usuario, cambia el CLAUDE_CONFIG_DIR. NO hay pool/rotación/selección
  para pasar límites: cada tenant tiene UNA cuenta con su login. (En tu uso actual, con un solo usuario,
  es efectivamente un solo config dir.)
- Ya NO se depende del `~/.claude` global (se quitó el bind del docker-compose).

Seguridad: nunca se devuelven ni loguean tokens/credenciales. La API solo expone estado + email/plan de la
propia cuenta (no son secretos) + la URL temporal de login (no se persiste).
"""
from __future__ import annotations

import json
import os
import re
import signal
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

try:
    _CFG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
except Exception:
    _CFG = {}
CLAUDE_BIN = (_CFG.get("engine") or {}).get("claude_bin", "claude")
BASE_DIR = ROOT / ((_CFG.get("engine") or {}).get("account_base_dir") or "data/claude-accounts")
MARKER = ".rtai_connected"
LABEL_FILE = ".rtai_label"
USAGE_FILE = ".rtai_usage.json"          # ultimo /usage bueno (cache persistente)
USAGE_TTL = 300                          # s: no re-scrapeamos la TUI mas seguido que esto
PRIMARY_FILE = ".rtai_primary"           # guarda el account_id de la cuenta primaria del usuario
MAXID_FILE = ".rtai_maxid"               # high-water mark: los ids son MONÓTONOS (nunca se reusa uno borrado)
_AID_RE = re.compile(r"^a(\d+)$")        # subdirs de cuenta: a1, a2, ...
_URL_RE = re.compile(r"https://claude\.com/[^\s\"']+oauth/authorize\?[^\s\"']+")
_UID_RE = re.compile(r"^u(\d+)-")
# --- parseo del panel `/usage` de la TUI (sesion 5h + semana), tolerante a espacios/compresion ---
_USAGE_SESSION_RE = re.compile(r"Current session.*?(\d+)\s*%\s*used.*?Resets\s+([^\r\n│]+)", re.S)
_USAGE_WEEK_RE = re.compile(r"Current week.*?(\d+)\s*%\s*used.*?Resets\s+([^\r\n│]+)", re.S)

NOT_AUTHENTICATED = "NOT_AUTHENTICATED"
AUTHENTICATING = "AUTHENTICATING"
WAITING_FOR_BROWSER = "WAITING_FOR_BROWSER"
AUTHENTICATED = "AUTHENTICATED"
AUTHENTICATION_FAILED = "AUTHENTICATION_FAILED"


def user_dir(user_id: int) -> Path:
    """Carpeta raíz del usuario; adentro van las cuentas a1, a2, … (y el marcador de primaria)."""
    return BASE_DIR / f"u{int(user_id)}"


def config_dir_for_account(user_id: int, account_id: int) -> Path:
    """CLAUDE_CONFIG_DIR aislado de UNA cuenta del usuario."""
    return user_dir(user_id) / f"a{int(account_id)}"


def config_dir_for_user(user_id: int) -> Path:
    """Back-compat: el dir de la cuenta PRIMARIA del usuario."""
    return config_dir_for_account(user_id, primary_account_id(user_id) or 1)


def _audit(event: str, user_id: int | None = None, meta: dict | None = None) -> None:
    try:
        from pool import store as pool_store
        pool_store.audit(event, user_id=user_id, metadata=meta or {})     # NUNCA secretos
    except Exception:
        pass


def _strip_ansi(raw: bytes) -> str:
    """Texto legible desde la salida cruda de la TUI (saca secuencias ANSI/escape y control)."""
    t = raw.decode("utf-8", "replace")
    t = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", t)
    t = re.sub(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\)", "", t)
    t = re.sub(r"\x1b[=>()][0-9A-B]?", "", t)
    t = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", t)
    return t


def _seed_onboarding(config_dir: Path) -> None:
    """Siembra en el `.claude.json` los flags que saltean el onboarding (tema/login/trust) para que la TUI
    llegue directo al prompt. Merge idempotente: NO pisa `oauthAccount` ni credenciales."""
    cj = config_dir / ".claude.json"
    try:
        d = json.loads(cj.read_text(encoding="utf-8")) if cj.exists() else {}
    except Exception:
        d = {}
    d.setdefault("hasCompletedOnboarding", True)
    d.setdefault("theme", "dark")
    if not d.get("numStartups"):
        d["numStartups"] = 25
    d.setdefault("bypassPermissionsModeAccepted", True)
    proj = d.setdefault("projects", {})
    p = proj.setdefault(str(config_dir), {})
    p["hasTrustDialogAccepted"] = True
    p.setdefault("hasCompletedProjectOnboarding", True)
    try:
        cj.write_text(json.dumps(d), encoding="utf-8")
    except Exception:
        pass


def _parse_usage(text: str) -> dict[str, Any] | None:
    """Extrae del panel `/usage`: sesion (ventana 5h) y semana, cada una con % y hora de reset.
    Devuelve None si no encontro ninguna de las dos (p.ej. la TUI no llego al panel)."""
    def _last(rx):
        ms = list(rx.finditer(text))
        return ms[-1] if ms else None
    ms, mw = _last(_USAGE_SESSION_RE), _last(_USAGE_WEEK_RE)
    if not ms and not mw:
        return None
    out: dict[str, Any] = {}
    if ms:
        out["session"] = {"pct": int(ms.group(1)), "resets": ms.group(2).strip(" ·─|\r\n\t")}
    if mw:
        out["week"] = {"pct": int(mw.group(1)), "resets": mw.group(2).strip(" ·─|\r\n\t")}
    return out


class _LoginSession:
    """Un proceso `claude auth login` vivo bajo PTY, esperando el código del navegador."""

    def __init__(self, config_dir: Path):
        self.config_dir = config_dir
        self.pid: int | None = None
        self.fd: int | None = None
        self.state = AUTHENTICATING
        self.url: str | None = None
        self.error: str | None = None
        self.started_at = time.time()

    def start(self, email: str | None = None) -> dict[str, Any]:
        import pty
        import select
        self.config_dir.mkdir(parents=True, exist_ok=True)
        args = [CLAUDE_BIN, "auth", "login", "--claudeai"]
        if email:
            args += ["--email", email]
        pid, fd = pty.fork()
        if pid == 0:
            os.environ["CLAUDE_CONFIG_DIR"] = str(self.config_dir)
            try:
                os.execvp(CLAUDE_BIN, args)
            except Exception:
                os._exit(127)
        self.pid, self.fd = pid, fd
        buf = b""
        t0 = time.time()
        while time.time() - t0 < 25:
            r, _, _ = select.select([fd], [], [], 0.5)
            if r:
                try:
                    data = os.read(fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                buf += data
                m = _URL_RE.search(buf.decode("utf-8", "replace"))
                if m:
                    self.url = m.group(0)
                    self.state = WAITING_FOR_BROWSER
                    return {"state": self.state, "url": self.url}
        self.error = "no se pudo obtener la URL de login (¿claude no arrancó?)"
        self.state = AUTHENTICATION_FAILED
        self._kill()
        return {"state": self.state, "error": self.error}

    def submit_code(self, code: str) -> dict[str, Any]:
        import select
        if self.fd is None or self.pid is None:
            return {"state": AUTHENTICATION_FAILED, "error": "no hay login en curso"}
        try:
            os.write(self.fd, (code.strip() + "\n").encode("utf-8"))
        except OSError:
            return {"state": AUTHENTICATION_FAILED, "error": "no pude enviar el código al proceso"}
        t0 = time.time()
        while time.time() - t0 < 40:
            try:
                wpid, _ = os.waitpid(self.pid, os.WNOHANG)
            except ChildProcessError:
                wpid = self.pid
            if wpid == self.pid:
                break
            r, _, _ = select.select([self.fd], [], [], 0.5)
            if r:
                try:
                    os.read(self.fd, 4096)
                except OSError:
                    break
        self._close_fd()
        return {"state": self.state}

    def cancel(self) -> None:
        self._kill()
        self.state = NOT_AUTHENTICATED

    def _close_fd(self):
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None

    def _kill(self):
        if self.pid:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.kill(self.pid, sig)
                    time.sleep(0.2)
                except (ProcessLookupError, OSError):
                    break
        self._close_fd()

    def snapshot(self) -> dict[str, Any]:
        return {"state": self.state, "url": self.url, "error": self.error}


class ClaudeCodeAccount:
    """La cuenta Claude Code de UN usuario: su config_dir aislado + ciclo de login."""

    def __init__(self, user_id: int, account_id: int | None = None, config_dir: Path | None = None):
        self.user_id = int(user_id)
        self.account_id = int(account_id) if account_id is not None else None
        if config_dir is not None:
            self.config_dir = Path(config_dir)
        elif self.account_id is not None:
            self.config_dir = config_dir_for_account(self.user_id, self.account_id)
        else:
            self.config_dir = user_dir(self.user_id)
        self._login: _LoginSession | None = None
        self._lock = threading.Lock()
        self._usage_lock = threading.Lock()
        self._usage_cache: dict[str, Any] | None = None       # ultimo resultado en memoria (con ts)

    def env(self, base: dict[str, str] | None = None) -> dict[str, str]:
        e = dict(base if base is not None else os.environ)
        e["CLAUDE_CONFIG_DIR"] = str(self.config_dir)
        return e

    def _run(self, args: list[str], timeout: int = 25):
        import subprocess
        self.config_dir.mkdir(parents=True, exist_ok=True)
        return subprocess.run([CLAUDE_BIN] + args, env=self.env(), capture_output=True,
                              text=True, timeout=timeout)

    def get_label(self) -> str:
        try:
            return (self.config_dir / LABEL_FILE).read_text(encoding="utf-8").strip()
        except Exception:
            return ""

    def set_label(self, label: str) -> None:
        try:
            self.config_dir.mkdir(parents=True, exist_ok=True)
            (self.config_dir / LABEL_FILE).write_text((label or "").strip(), encoding="utf-8")
        except Exception:
            pass

    def status(self) -> dict[str, Any]:
        _audit("CLAUDE_AUTH_STATUS_CHECKED", self.user_id)
        try:
            p = self._run(["auth", "status", "--json"], timeout=20)
            data = json.loads((p.stdout or "").strip() or "{}")
        except Exception:
            return {"state": "UNKNOWN", "loggedIn": False, "user_id": self.user_id,
                    "account_id": self.account_id, "config_dir": str(self.config_dir),
                    "label": self.get_label(), "error": "no pude consultar el estado de Claude Code"}
        logged = bool(data.get("loggedIn"))
        self._set_marker(logged)
        login = self._login.snapshot() if self._login else None
        st = AUTHENTICATED if logged else (login["state"] if login and login["state"] in
                                           (AUTHENTICATING, WAITING_FOR_BROWSER, AUTHENTICATION_FAILED)
                                           else NOT_AUTHENTICATED)
        return {
            "state": st, "loggedIn": logged, "user_id": self.user_id, "account_id": self.account_id,
            "label": self.get_label(),
            "authMethod": data.get("authMethod"), "subscriptionType": data.get("subscriptionType"),
            "email": data.get("email"), "orgName": data.get("orgName"),
            "config_dir": str(self.config_dir),
            "login_url": login["url"] if (login and st == WAITING_FOR_BROWSER) else None}

    def quick_status(self) -> dict[str, Any]:
        """Estado RÁPIDO sin invocar el CLI (para listar muchas cuentas): marcador + email del .claude.json."""
        email = None
        try:
            d = json.loads((self.config_dir / ".claude.json").read_text(encoding="utf-8"))
            oa = d.get("oauthAccount") or {}
            email = oa.get("emailAddress") or oa.get("email")
        except Exception:
            pass
        authed = self.is_authenticated()
        return {"user_id": self.user_id, "account_id": self.account_id, "label": self.get_label(),
                "authenticated": authed, "email": email,
                "state": AUTHENTICATED if authed else NOT_AUTHENTICATED,
                "config_dir": str(self.config_dir)}

    def is_authenticated(self) -> bool:
        return (self.config_dir / MARKER).exists()

    def _set_marker(self, on: bool) -> None:
        try:
            mk = self.config_dir / MARKER
            if on:
                self.config_dir.mkdir(parents=True, exist_ok=True)
                mk.write_text("", encoding="utf-8")
            elif mk.exists():
                mk.unlink()
        except Exception:
            pass

    # ---------------------------------------------------------------- uso (scrape del panel `/usage`)
    def _account_email(self) -> str | None:
        try:
            d = json.loads((self.config_dir / ".claude.json").read_text(encoding="utf-8"))
            oa = d.get("oauthAccount") or {}
            return oa.get("emailAddress") or oa.get("email")
        except Exception:
            return None

    def _usage_file_read(self) -> dict[str, Any] | None:
        try:
            return json.loads((self.config_dir / USAGE_FILE).read_text(encoding="utf-8"))
        except Exception:
            return None

    def _usage_file_write(self, data: dict[str, Any]) -> None:
        try:
            self.config_dir.mkdir(parents=True, exist_ok=True)
            (self.config_dir / USAGE_FILE).write_text(json.dumps(data), encoding="utf-8")
        except Exception:
            pass

    def _scrape_usage(self, max_wait: float = 20.0) -> dict[str, Any] | None:
        """Abre la TUI de Claude Code (dir del usuario), manda `/usage`, captura el panel y lo parsea.
        `/usage` NO consume tokens del modelo (solo consulta el estado de limites del servidor). Devuelve
        {'session':..., 'week':...} o None si no pudo llegar al panel. Mata el proceso al terminar."""
        import pty
        import select
        import struct
        import fcntl
        import termios
        _seed_onboarding(self.config_dir)
        pid, fd = pty.fork()
        if pid == 0:
            os.environ["CLAUDE_CONFIG_DIR"] = str(self.config_dir)
            os.environ["TERM"] = "xterm-256color"
            try:
                os.chdir(str(self.config_dir))
            except Exception:
                pass
            try:
                os.execvp(CLAUDE_BIN, [CLAUDE_BIN])
            except Exception:
                os._exit(127)
        try:
            fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 45, 130, 0, 0))
        except Exception:
            pass
        buf = b""
        trust_done = False
        usage_sent = False
        usage_t: float | None = None
        t0 = time.time()
        try:
            while time.time() - t0 < max_wait:
                r, _, _ = select.select([fd], [], [], 0.3)
                if r:
                    try:
                        data = os.read(fd, 65536)
                    except OSError:
                        break
                    if not data:
                        break
                    buf += data
                c = _strip_ansi(buf)
                if not trust_done and "trust this folder" in c.lower():
                    os.write(fd, b"\r")           # default = "Yes, I trust this folder"
                    trust_done = True
                    time.sleep(0.3)
                    continue
                # "listo para escribir": tolerante a cambios de UI entre versiones del CLI. Antes bastaba
                # "for shortcuts" (pie viejo); v2.1.258 muestra "auto mode on (shift+tab to cycle)" y el
                # prompt "❯". Detectamos cualquiera de esas señales.
                cl = c.lower()
                ready = ("for shortcuts" in cl or "shift+tab" in cl or "auto mode" in cl or "❯" in c)
                if not usage_sent and ready and (time.time() - t0 > 3):
                    time.sleep(0.4)
                    os.write(fd, b"/usage")
                    time.sleep(0.4)
                    os.write(fd, b"\r")
                    usage_sent = True
                    usage_t = time.time()
                    continue
                if usage_sent and usage_t and (time.time() - usage_t > 6):
                    break
        finally:
            try:
                os.write(fd, b"\x03")
                time.sleep(0.1)
            except OSError:
                pass
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                os.waitpid(pid, 0)
            except (ChildProcessError, OSError):
                pass
            try:
                os.close(fd)
            except OSError:
                pass
        return _parse_usage(_strip_ansi(buf))

    def usage(self, force: bool = False, max_wait: float = 20.0) -> dict[str, Any]:
        """% de uso real de Claude (sesion 5h + semana). Cacheado (`USAGE_TTL`): no re-scrapea la TUI mas
        seguido que eso. Si no esta autenticado -> ok:false. Si el scrape falla pero hay un ultimo-bueno
        en disco, lo devuelve marcado `stale:true`. NUNCA expone tokens (solo % y hora de reset)."""
        base = {"user_id": self.user_id, "account_id": self.account_id, "label": self.get_label(),
                "email": self._account_email(), "authenticated": self.is_authenticated(),
                "config_dir": str(self.config_dir)}
        if not self.is_authenticated():
            return {**base, "ok": False, "reason": "not_authenticated"}
        now = time.time()
        # hidratar el cache en memoria desde disco (para que el TTL sobreviva reinicios del contenedor)
        if self._usage_cache is None:
            disk = self._usage_file_read()
            if disk and ("session" in disk or "week" in disk):
                self._usage_cache = disk
        # cache en memoria fresca
        cm = self._usage_cache
        if cm and not force and (now - cm.get("ts", 0) < USAGE_TTL):
            return {**base, **cm, "ok": True, "stale": False, "cached": True}
        # un solo scrape a la vez por cuenta; si otro hilo lo tiene, devolvemos lo ultimo conocido
        if not self._usage_lock.acquire(blocking=False):
            last = self._usage_cache or self._usage_file_read()
            if last:
                return {**base, **{k: last[k] for k in ("session", "week", "ts") if k in last},
                        "ok": True, "stale": True, "refreshing": True}
            return {**base, "ok": False, "reason": "refreshing"}
        try:
            _audit("CLAUDE_USAGE_CHECKED", self.user_id)
            parsed = None
            try:
                parsed = self._scrape_usage(max_wait=max_wait)
            except Exception:
                parsed = None
            if parsed:
                rec = {**parsed, "ts": now}
                self._usage_cache = rec
                self._usage_file_write(rec)
                return {**base, **rec, "ok": True, "stale": False, "cached": False}
            # fallo el scrape: caer al ultimo-bueno del disco
            last = self._usage_file_read()
            if last and ("session" in last or "week" in last):
                self._usage_cache = last
                return {**base, **{k: last[k] for k in ("session", "week", "ts") if k in last},
                        "ok": True, "stale": True, "reason": "scrape_failed_last_good"}
            return {**base, "ok": False, "reason": "no_usage_panel"}
        finally:
            self._usage_lock.release()

    def login_start(self, email: str | None = None, label: str | None = None) -> dict[str, Any]:
        with self._lock:
            if label is not None:
                self.set_label(label)
            if self._login:
                self._login.cancel()
            self._login = _LoginSession(self.config_dir)
            _audit("CLAUDE_LOGIN_STARTED", self.user_id, {"config_dir": str(self.config_dir)})
            res = self._login.start(email=email)
            if res.get("url"):
                _audit("CLAUDE_LOGIN_URL_CREATED", self.user_id)
            elif res.get("error"):
                _audit("CLAUDE_LOGIN_FAILED", self.user_id, {"reason": "no_url"})
            return {"state": res.get("state"), "login_url": res.get("url"), "error": res.get("error"),
                    "user_id": self.user_id}

    def login_code(self, code: str) -> dict[str, Any]:
        with self._lock:
            if not self._login:
                return {"state": AUTHENTICATION_FAILED, "error": "no hay login en curso"}
            self._login.submit_code(code)
        st = self.status()                       # VERIFICACIÓN REAL (no el exit code)
        if st.get("loggedIn"):
            if self._login:
                self._login.state = AUTHENTICATED
            _audit("CLAUDE_LOGIN_COMPLETED", self.user_id,
                   {"authMethod": st.get("authMethod"), "subscriptionType": st.get("subscriptionType")})
        else:
            if self._login:
                self._login.state = AUTHENTICATION_FAILED
            _audit("CLAUDE_LOGIN_FAILED", self.user_id, {"reason": "status_not_logged_in"})
        return st

    def login_cancel(self) -> dict[str, Any]:
        with self._lock:
            if self._login:
                self._login.cancel()
                self._login = None
            _audit("CLAUDE_LOGIN_CANCELLED", self.user_id)
        return self.status()

    def logout(self) -> dict[str, Any]:
        with self._lock:
            try:
                self._run(["auth", "logout"], timeout=20)
            except Exception:
                pass
            self._set_marker(False)
            self._login = None
            _audit("CLAUDE_LOGOUT", self.user_id)
        return self.status()


# ---------------- registro + gestión de MÚLTIPLES cuentas por usuario ----------------
# Un usuario puede tener varias cuentas (a1, a2, …), cada una en su CLAUDE_CONFIG_DIR aislado. Es para
# correr TAREAS DISTINTAS en paralelo (recon en una, auditoría en otra), NO rotación por límite de uso.
_ACCOUNTS: dict[tuple[int, int], ClaudeCodeAccount] = {}
_REG_LOCK = threading.Lock()
_MIG_LOCK = threading.Lock()


def _migrate_legacy(user_id: int) -> None:
    """Migra el layout viejo (UNA cuenta con archivos directo en u{id}/) a u{id}/a1/. Idempotente."""
    ud = user_dir(user_id)
    if not ud.exists():
        return
    with _MIG_LOCK:
        try:
            entries = list(ud.iterdir())
        except Exception:
            return
        if any(p.is_dir() and _AID_RE.match(p.name) for p in entries):
            return                                        # ya migrado / ya multi-cuenta
        if not any((ud / n).exists() for n in (".credentials.json", ".claude.json", MARKER)):
            return                                        # sin login legacy → nada que migrar
        import shutil
        a1 = ud / "a1"
        a1.mkdir(parents=True, exist_ok=True)
        for p in entries:
            if p.name in ("a1", PRIMARY_FILE):
                continue
            try:
                shutil.move(str(p), str(a1 / p.name))
            except Exception:
                pass
        _write_primary(user_id, 1)


def list_account_ids(user_id: int) -> list[int]:
    """IDs de las cuentas del usuario (migra el layout viejo si hace falta)."""
    _migrate_legacy(user_id)
    ids: list[int] = []
    try:
        for p in user_dir(user_id).iterdir():
            m = _AID_RE.match(p.name)
            if p.is_dir() and m:
                ids.append(int(m.group(1)))
    except Exception:
        pass
    return sorted(ids)


def _write_primary(user_id: int, account_id: int) -> None:
    try:
        ud = user_dir(user_id)
        ud.mkdir(parents=True, exist_ok=True)
        (ud / PRIMARY_FILE).write_text(str(int(account_id)), encoding="utf-8")
    except Exception:
        pass


def primary_account_id(user_id: int) -> int | None:
    """La cuenta primaria (la que usa el motor por defecto). Si el archivo apunta a una borrada, cae a la 1ra."""
    ids = list_account_ids(user_id)
    if not ids:
        return None
    try:
        p = int((user_dir(user_id) / PRIMARY_FILE).read_text(encoding="utf-8").strip())
        if p in ids:
            return p
    except Exception:
        pass
    return ids[0]


def set_primary(user_id: int, account_id: int) -> bool:
    if int(account_id) in list_account_ids(user_id):
        _write_primary(user_id, account_id)
        return True
    return False


def next_account_id(user_id: int) -> int:
    """Id MONÓTONO: nunca reusa uno borrado (usa un high-water mark en disco)."""
    ids = list_account_ids(user_id)
    hi = max(ids) if ids else 0
    try:
        hi = max(hi, int((user_dir(user_id) / MAXID_FILE).read_text(encoding="utf-8").strip()))
    except Exception:
        pass
    return hi + 1


def for_account(user_id: int, account_id: int) -> ClaudeCodeAccount:
    key = (int(user_id), int(account_id))
    with _REG_LOCK:
        acc = _ACCOUNTS.get(key)
        if acc is None:
            acc = ClaudeCodeAccount(user_id, account_id)
            _ACCOUNTS[key] = acc
        return acc


def for_user(user_id: int) -> ClaudeCodeAccount:
    """Back-compat: la cuenta PRIMARIA del usuario (a la que apunta el motor por defecto)."""
    return for_account(user_id, primary_account_id(user_id) or 1)


def create_account(user_id: int, label: str = "") -> int:
    """Crea una cuenta nueva (dir aislado) y devuelve su account_id. NO inicia login (eso es aparte)."""
    aid = next_account_id(user_id)
    config_dir_for_account(user_id, aid).mkdir(parents=True, exist_ok=True)
    try:
        (user_dir(user_id) / MAXID_FILE).write_text(str(aid), encoding="utf-8")   # avanza el high-water mark
    except Exception:
        pass
    if label:
        for_account(user_id, aid).set_label(label)
    if primary_account_id(user_id) is None:
        _write_primary(user_id, aid)
    _audit("CLAUDE_ACCOUNT_CREATED", user_id, {"account_id": aid, "label": (label or "")[:80]})
    return aid


def delete_account(user_id: int, account_id: int) -> bool:
    """Elimina una cuenta: cancela el login en curso + cierra su login (best-effort) + borra su dir.
    Re-apunta la primaria si hacía falta."""
    aid = int(account_id)
    if aid not in list_account_ids(user_id):
        return False
    acc = for_account(user_id, aid)
    try:
        acc.login_cancel()                                # mata el login interactivo (PTY) si está en curso:
    except Exception:                                     # si no, ese proceso RE-CREA el dir tras el rmtree
        pass                                              # y la cuenta "no se borra" (reaparece).
    try:
        acc.logout()                                      # cierra la sesión de Claude antes de borrar
    except Exception:
        pass
    import shutil
    shutil.rmtree(config_dir_for_account(user_id, aid), ignore_errors=True)
    with _REG_LOCK:
        _ACCOUNTS.pop((int(user_id), aid), None)
    rest = list_account_ids(user_id)                       # si borramos la primaria y quedan otras → re-apuntar
    if rest:
        try:
            cur = int((user_dir(user_id) / PRIMARY_FILE).read_text(encoding="utf-8").strip())
        except Exception:
            cur = None
        if cur not in rest:
            _write_primary(user_id, rest[0])
    _audit("CLAUDE_ACCOUNT_DELETED", user_id, {"account_id": aid})
    return True


def _uid_from_engagement(engagement: str) -> int | None:
    m = _UID_RE.match(engagement or "")
    return int(m.group(1)) if m else None


def engine_env_overrides_for_engagement(engagement: str) -> dict[str, str]:
    """Env para el motor: fija CLAUDE_CONFIG_DIR a la cuenta PRIMARIA del usuario dueño del engagement.
    (Asignar una cuenta específica por tarea es el paso futuro para el paralelismo recon/auditor.) Si no hay
    cuenta conectada, ese dir está sin auth y `claude -p` falla con 'no autenticado' hasta conectar una."""
    uid = _uid_from_engagement(engagement)
    if uid is None:
        return {"CLAUDE_CONFIG_DIR": str(BASE_DIR / "default")}
    aid = primary_account_id(uid) or 1
    return {"CLAUDE_CONFIG_DIR": str(config_dir_for_account(uid, aid))}
