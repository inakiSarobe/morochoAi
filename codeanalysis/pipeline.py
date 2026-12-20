"""pipeline.py — Orquestador del scope `code` (modo ESTÁTICO; el dinámico está apagado).

Encadena las primitivas ya testeadas, actualizando el estado del job en cada etapa:
    queued → acquiring → quarantined → scanning → static_analysis → (dynamic: SKIP) → sanitizing → completed
Produce 2 artefactos: findings.raw.json (server-side, con snippets) y findings.ai.json (SANEADO para la IA).
Sin planes: capacidades FIJAS (todas las fuentes, sin cuotas). Aislado por tenant. NO ejecuta código del proyecto.
"""
from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from codeanalysis import model, storage, acquire, secrets_scan, staticscan, depscan, sandbox
from security import firewall as fw   # sanitización para la IA (reusa el AI Data Firewall)

ROOT = Path(__file__).resolve().parents[1]

# --- capacidades FIJAS (instalación de un solo usuario, sin planes ni cuotas) ---------------------------
# Todas las fuentes habilitadas (github/gitlab/repository_url/zip_upload/source_upload). El análisis DINÁMICO
# queda APAGADO por defecto: no hay microVM que aísle código hostil. Override opcional en config.json →
# "code": {"limits": {"MAX_CODE_SIZE": …, "MAX_FILES": …, "MAX_DYNAMIC_RUNTIME": …}, "dynamic_enabled": false}
_DEFAULT_LIMITS = {"MAX_CODE_SIZE": 500 * 1024 * 1024, "MAX_FILES": 100_000, "MAX_DYNAMIC_RUNTIME": 120}


def _code_cfg() -> dict:
    try:
        return (json.loads((ROOT / "config.json").read_text(encoding="utf-8")).get("code") or {})
    except Exception:
        return {}


def limits() -> dict:
    """Límites técnicos del análisis (tamaño/archivos/tiempo), no cuotas de uso."""
    out = dict(_DEFAULT_LIMITS)
    over = _code_cfg().get("limits")
    if isinstance(over, dict):
        for k, v in over.items():
            try:
                out[k] = int(v)
            except Exception:
                pass
    return out


def dynamic_enabled() -> bool:
    return bool(_code_cfg().get("dynamic_enabled", False))


def capabilities() -> dict:
    """Lo que expone /api/code/capabilities."""
    caps = ["CODE_STATIC_ANALYSIS", "GITHUB_IMPORT", "GITLAB_IMPORT", "REPO_URL_IMPORT", "SOURCE_UPLOAD"]
    if dynamic_enabled():
        caps.append("CODE_DYNAMIC_ANALYSIS")
    return {"caps": caps, "limits": limits()}


# ALLOWLIST de comandos dinámicos (NO hay execute() arbitrario — Requisito). El caller pasa una ETIQUETA.
_DYNAMIC_ALLOWLIST = {
    "python_tests": ["sh", "-c", "cd /src && python -m pytest -q 2>&1 | tail -50 || true"],
    "node_tests": ["sh", "-c", "cd /src && npm test --silent 2>&1 | tail -50 || true"],
    "detonate_observe": ["sh", "-c", "echo '[detonate]'; ls -la /src 2>&1 | head -50"],
}


def _maybe_dynamic(job_id: str, tenant: str, tree, run_dynamic: bool, dynamic_label: str | None):
    """Etapa dinámica OPCIONAL: solo si se pide, está habilitada en config, hay sandbox disponible y el comando
    está en la allowlist. La telemetría se SANEA antes de exponerla. Ejecuta en un sandbox EFÍMERO (se destruye)."""
    provider = sandbox.get_provider(dynamic=bool(run_dynamic))
    if not run_dynamic:
        return {"executed": False, "provider": provider.name, "reason": "análisis dinámico no solicitado"}
    if not dynamic_enabled():
        return {"executed": False, "provider": provider.name,
                "reason": "análisis dinámico deshabilitado en esta instalación"}
    avail, why = provider.is_available()
    if not avail:
        return {"executed": False, "provider": provider.name, "reason": why}
    inner = _DYNAMIC_ALLOWLIST.get(dynamic_label or "")
    if not inner:
        return {"executed": False, "provider": provider.name,
                "reason": f"comando '{dynamic_label}' no está en la allowlist"}
    model.set_status(job_id, model.DYNAMIC)
    spec = sandbox.SandboxSpec(job_id=job_id, tenant_id=tenant, project_dir=str(tree),
                               timeout_s=limits().get("MAX_DYNAMIC_RUNTIME") or 120, network="none")
    res = provider.run(spec, inner)
    tele = res.telemetry or {}
    try:   # SANEA la telemetría (por si el output trae secretos/PII) antes de la IA/operador
        tele = json.loads(fw.sanitize(json.dumps(tele, ensure_ascii=False), f"{tenant}-code",
                                      source="sandbox")["sanitized"])
    except Exception:
        pass
    return {"executed": res.executed, "provider": res.provider, "ok": res.ok, "reason": res.reason,
            "exit_code": res.exit_code, "execution_time_s": res.execution_time_s, "telemetry": tele}


def _fail(job_id, status, reason):
    model.set_status(job_id, status, error=reason)
    return {"ok": False, "status": status, "error": reason, "job_id": job_id}


def run_static_pipeline(job_id: str, tenant: str, scope: model.CodeScope,
                        upload_path: str | None = None, run_dynamic: bool = False,
                        dynamic_label: str | None = None) -> dict:
    """Corre el pipeline estático completo para un job ya creado. Devuelve un resumen."""
    job = model.get_job(job_id, tenant)
    if not job:
        return {"ok": False, "error": "job inexistente o de otro tenant"}

    ok, why = scope.valid()
    if not ok:
        return _fail(job_id, model.REJECTED, why)

    project = job["project_id"]
    qdir = storage.quarantine_dir(tenant, project, job_id, create=True)

    # --- adquisición ---
    model.set_status(job_id, model.ACQUIRING)
    if scope.source_type in ("zip_upload", "source_upload"):
        if not upload_path or not Path(upload_path).exists():
            return _fail(job_id, model.FAILED, "falta el archivo subido")
        lim = limits()
        max_bytes = lim["MAX_CODE_SIZE"]
        max_files = lim["MAX_FILES"]
        acq = acquire.acquire_upload(upload_path, str(qdir),
                                     limits=archive_limits(max_bytes, max_files))
    else:
        acq = acquire.acquire_git(scope.source_ref, str(qdir))
    if not acq.ok:
        # SSRF/extracción/validación rechazadas → REJECTED (input hostil), lo demás → FAILED
        st = model.REJECTED if ("SSRF" in acq.reason or "rechaz" in acq.reason or "inválid" in acq.reason) \
            else model.FAILED
        return _fail(job_id, st, acq.reason)
    # el árbol real: para git quedó en <quarantine>/src; para upload, en <quarantine>
    tree = qdir / "src" if (qdir / "src").is_dir() else qdir
    model.set_status(job_id, model.QUARANTINED)

    # --- scanning de secretos ---
    model.set_status(job_id, model.SCANNING)
    sec = secrets_scan.scan_tree(str(tree))

    # --- análisis estático + dependencias (SBOM → vulns/typosquatting/supply-chain) ---
    model.set_status(job_id, model.STATIC)
    st = staticscan.analyze(str(tree))
    dep_findings = depscan.scan(st.dependencies)

    # --- análisis DINÁMICO (opcional, en sandbox efímero; apagado por defecto / no disponible sin microVM) ---
    dynamic = _maybe_dynamic(job_id, tenant, tree, run_dynamic, dynamic_label)

    # --- ensamblar findings + sanitizar para la IA ---
    model.set_status(job_id, model.SANITIZING)
    findings = {
        "job_id": job_id, "commit_sha": acq.commit_sha, "source_hash": acq.source_hash,
        "source_type": scope.source_type, "languages": st.languages,
        "dependencies": st.dependencies,
        "secret_findings": [asdict(f) for f in sec.findings],
        "static_findings": st.findings,
        "dependency_findings": dep_findings,
        "attack_surface": st.entry_points,   # entry-points remotos (dónde entra el input → alcanzabilidad)
        "env_files": sec.env_files,
        "dynamic": dynamic,
        "counts": {"secrets": len(sec.findings), "static": len(st.findings),
                   "dep_vulns": len(dep_findings), "dependencies": len(st.dependencies),
                   "files": st.files_scanned,
                   "entrypoints": (st.entry_points or {}).get("count", 0),
                   "static_high_conf": sum(1 for f in st.findings if (f.get("confidence") or 0) >= 8)},
    }
    adir = storage.artifacts_dir(tenant, project, job_id, create=True)
    (adir / "findings.raw.json").write_text(json.dumps(findings, ensure_ascii=False, indent=1), encoding="utf-8")

    # versión SANEADA para la IA (redacta PII/secretos residuales; el repo es UNTRUSTED_EXTERNAL_DATA)
    eng = f"{tenant}-code"
    ai_view = fw.sanitize(json.dumps(findings, ensure_ascii=False), eng, source="code")
    (adir / "findings.ai.json").write_text(ai_view["sanitized"], encoding="utf-8")

    total = len(sec.findings) + len(st.findings) + len(dep_findings)
    model.set_result(job_id, acq.commit_sha, acq.source_hash, total)
    model.set_status(job_id, model.COMPLETED)
    return {"ok": True, "status": model.COMPLETED, "job_id": job_id,
            "commit_sha": acq.commit_sha, "counts": findings["counts"],
            "artifacts": {"raw": str(adir / "findings.raw.json"), "ai": str(adir / "findings.ai.json")}}


def archive_limits(max_bytes: int, max_files: int):
    from codeanalysis.archive import ExtractLimits
    return ExtractLimits(max_total_bytes=max_bytes, max_files=max_files)
