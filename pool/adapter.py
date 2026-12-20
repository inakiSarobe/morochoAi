"""adapter.py — Interfaz de PROVEEDOR (worker) + helpers seguros para Claude Code.

El núcleo del pool NO sabe con qué IA corre: le habla SOLO a esta interfaz. Portar a otro proveedor =
implementar esta clase para ese proveedor (autenticar, invocar, inyectar contexto).

Para Claude Code, este módulo soporta fuentes oficiales por variable de entorno (API key, bearer token,
OAuth token de CI o perfil local). No toca ni intercambia archivos como ~/.claude/.credentials.json.
El `FakeAdapter` sigue siendo solo para los tests del núcleo.
"""
from __future__ import annotations

import json
from typing import Any, Protocol


class ProviderAdapter(Protocol):
    name: str

    def start_session(self, account: dict[str, Any], credential: str | None,
                      context: str, task_id: str, session_id: str) -> dict[str, Any]:
        """Arranca/continúa la tarea en el worker con el contexto inyectado. Devuelve un handle/estado.
        `credential` es el secreto descifrado (uso interno, NUNCA se loguea/retorna)."""
        ...

    def health(self, account: dict[str, Any]) -> dict[str, Any]:
        """Salud de la cuenta/worker (para el selector). Sin números inventados."""
        ...


class FakeAdapter:
    """Adaptador de referencia para TESTS: registra qué contexto se inyectó, sin llamar a ninguna IA."""

    name = "fake"

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def start_session(self, account, credential, context, task_id, session_id) -> dict[str, Any]:
        # nunca guardamos la credencial; solo si estaba presente
        self.calls.append({"account_id": account.get("id"), "task_id": task_id,
                           "session_id": session_id, "had_credential": bool(credential),
                           "context_chars": len(context or "")})
        return {"ok": True, "started": True, "session_id": session_id}

    def health(self, account) -> dict[str, Any]:
        return {"ok": bool(account.get("is_active")), "state": account.get("status", "UNKNOWN")}


_DEFAULT: ProviderAdapter = FakeAdapter()


def default() -> ProviderAdapter:
    return _DEFAULT


def set_default(adapter: ProviderAdapter) -> None:
    global _DEFAULT
    _DEFAULT = adapter


_PROVIDER_ALIASES = {
    "claude": "anthropic_api_key",
    "claude_code": "anthropic_api_key",
    "claude-code": "anthropic_api_key",
    "claude_code_api_key": "anthropic_api_key",
    "anthropic": "anthropic_api_key",
    "anthropic_api_key": "anthropic_api_key",
    "anthropic_auth_token": "anthropic_auth_token",
    "claude_code_auth_token": "anthropic_auth_token",
    "claude_code_oauth_token": "claude_code_oauth_token",
    "anthropic_profile": "anthropic_profile",
    "generic": "generic",
}

_SECRET_ENV_KEYS = {"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"}
_NON_SECRET_ENV_KEYS = {"ANTHROPIC_BASE_URL", "ANTHROPIC_PROFILE"}
_ALLOWED_ENV_KEYS = _SECRET_ENV_KEYS | _NON_SECRET_ENV_KEYS


def provider_kind(account: dict[str, Any] | None) -> str:
    """Normaliza el provider configurado por admin a un modo conocido."""
    raw = str((account or {}).get("provider") or "generic").strip().lower()
    return _PROVIDER_ALIASES.get(raw, raw)


def safe_env_metadata(account: dict[str, Any] | None) -> dict[str, str]:
    """Metadatos no secretos útiles para auditoría/debug dentro del proceso Claude."""
    if not account:
        return {}
    return {
        "RTAI_POOL_ACCOUNT_ID": str(account.get("id") or ""),
        "RTAI_POOL_ACCOUNT_PROVIDER": str(account.get("provider") or ""),
        "RTAI_POOL_ACCOUNT_LABEL": str(account.get("label") or account.get("account_identifier") or "")[:120],
    }


def _credential_payload(credential: str | None) -> dict[str, str]:
    """Permite credenciales simples o JSON con env vars explícitas.

    JSON aceptado, por ejemplo:
      {"ANTHROPIC_API_KEY":"sk-ant-...", "ANTHROPIC_BASE_URL":"https://gateway.example"}

    Solo se copian claves de una allowlist cerrada.
    """
    if not credential:
        return {}
    s = str(credential).strip()
    if not s:
        return {}
    if s.startswith("{"):
        try:
            raw = json.loads(s)
        except json.JSONDecodeError:
            return {}
        if not isinstance(raw, dict):
            return {}
        return {k: str(v) for k, v in raw.items() if k in _ALLOWED_ENV_KEYS and v}
    return {"_raw": s}


def apply_account_env(base_env: dict[str, str], account: dict[str, Any] | None,
                      credential: str | None) -> dict[str, str]:
    """Devuelve una copia de `base_env` con la credencial de la cuenta seleccionada aplicada.

    Soporta mecanismos oficiales de Claude Code:
    - `ANTHROPIC_API_KEY` para llaves de Anthropic Console.
    - `ANTHROPIC_AUTH_TOKEN` para gateways/proxies con bearer token.
    - `CLAUDE_CODE_OAUTH_TOKEN` para scripts/CI generados con `claude setup-token`.
    - `ANTHROPIC_PROFILE` para perfiles Anthropic/federación ya presentes en la máquina.

    No escribe archivos de credenciales y no devuelve secretos en metadatos.
    """
    env = dict(base_env or {})
    env.update(safe_env_metadata(account))
    kind = provider_kind(account)
    payload = _credential_payload(credential)

    for k in _ALLOWED_ENV_KEYS:
        if k in payload:
            env[k] = payload[k]

    raw = payload.get("_raw")
    if raw:
        if kind == "anthropic_auth_token":
            env["ANTHROPIC_AUTH_TOKEN"] = raw
        elif kind == "claude_code_oauth_token":
            env["CLAUDE_CODE_OAUTH_TOKEN"] = raw
        elif kind == "anthropic_profile":
            env["ANTHROPIC_PROFILE"] = raw
        elif kind in {"anthropic_api_key", "generic"}:
            # `generic` queda compatible con cuentas creadas antes del selector de provider.
            env["ANTHROPIC_API_KEY"] = raw

    if kind == "anthropic_profile" and not env.get("ANTHROPIC_PROFILE"):
        ident = str((account or {}).get("account_identifier") or "").strip()
        if ident:
            env["ANTHROPIC_PROFILE"] = ident

    return env
