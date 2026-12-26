"""
bridgepass.py — Motor de ejecución y streaming de PASS (el "bridge").

QUÉ HACE
    Ejecuta procesos (típicamente `claude -p`), lee su salida línea por línea, la traduce a eventos
    tipados (con claude_parser) y los (1) persiste en un archivo por job y (2) transmite a los
    suscriptores conectados (SSE). Maneja el ciclo de vida del job (queued→running→success/failed/
    cancelled).

POR QUÉ ES PROPIO DE PASS (aislamiento — ADR 0002)
    Está inspirado en el JobManager+SSE de H1, pero es una implementación NUEVA y async (asyncio),
    sin dependencias de aquel proyecto. Vive en `bridge/`, no importa nada de `app`: el backend le
    inyecta la configuración (así el bridge es una capa baja reutilizable y testeable con un
    "claude falso").

DISEÑO
    - Un solo event loop (asyncio): no hacen falta locks; todo corre en el loop.
    - Cada job persiste sus eventos en `<jobs_dir>/<job_id>.jsonl` (una línea JSON por evento),
      lo que permite "backfill" al reconectar.
    - Los suscriptores reciben eventos por una `asyncio.Queue`. Si un consumidor es lento y su cola
      se llena, se descartan eventos (el frontend reconstruye desde el archivo + deduplica por id).
"""

from __future__ import annotations

import json
import time
import asyncio
import inspect
import datetime
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any, Callable

from bridge.events import Event, status as status_event, error as error_event
from bridge.claude_parser import parse_claude_line

# Estados que terminan un job (señal de fin para el stream SSE).
TERMINAL_STATES = {"success", "failed", "cancelled"}


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# ---- Output Firewall / anti-fuga de persistencia (Fase 8) --------------------------------------------
# Sanea el texto que sale del modelo/tools ANTES de transmitirlo a la consola y persistirlo (eventos +
# raw.jsonl). Import PEREZOSO con fallback a identidad: el bridge NO depende duro de `security` (sigue
# testeable con un "claude falso" y desacoplado — ADR 0002). `security` es una lib hoja (no importa app).
def _fw_str(text: str | None, engagement: str | None) -> str | None:
    if not text or not engagement:
        return text
    try:
        from security import firewall as _fw
        return _fw.sanitize_str(text, engagement, source="bridge")
    except Exception:
        return text


def _sanitize_wire(wire: dict[str, Any], engagement: str | None) -> dict[str, Any]:
    """Sanea los campos con texto del evento (salida del modelo y de las tools) antes de persistir/emitir."""
    if not engagement:
        return wire
    for k in ("text", "partial", "detail", "message"):
        v = wire.get(k)
        if isinstance(v, str) and v:
            wire[k] = _fw_str(v, engagement)
    f = wire.get("finding")
    if isinstance(f, dict) and isinstance(f.get("title"), str):
        f["title"] = _fw_str(f["title"], engagement)
    return wire


def _sanitize_raw_line(line: str, engagement: str | None) -> str:
    """Sanea una línea del stream-json crudo antes de guardarla en <job>.raw.jsonl (telemetría admin).
    JSON-aware (preserva estructura). Líneas enormes → pasada rápida de secretos (acota el costo)."""
    if not engagement or not line.strip().startswith("{"):
        return line
    nl = "\n" if line.endswith("\n") else ""
    body = line[:-1] if nl else line
    try:
        if len(body) > 200_000:
            from eval.redact import redact as _redact
            return _redact(body, engagement) + nl
        from security import firewall as _fw
        return _fw.sanitize(body, engagement, source="raw")["sanitized"] + nl
    except Exception:
        return line


@dataclass
class Job:
    """Un trabajo del bridge (una ejecución de `claude -p`, o cualquier proceso que emita stream-json)."""

    id: str
    argv: list[str]                       # comando a ejecutar (lista de args, sin shell)
    cwd: str | None                       # directorio de trabajo del proceso
    events_file: Path                     # persistencia de eventos (JSONL) para backfill
    owner_id: int | None = None           # usuario dueño (para autorizar el acceso al stream)
    project_id: int | None = None
    env: dict[str, str] | None = None
    status: str = "queued"
    created_at: str = field(default_factory=_now_iso)
    started_at: str | None = None
    ended_at: str | None = None
    returncode: int | None = None
    # Callback opcional que se ejecuta cuando el job TERMINA (sync o async). Lo usa el backend para
    # "absorber" el turno (guardar la respuesta de Claude en la memoria de conversación). El bridge
    # sólo lo invoca; no sabe qué hace (así sigue desacoplado — ADR).
    on_complete: Callable[["Job"], Any] | None = None

    # runtime (no se serializa)
    process: asyncio.subprocess.Process | None = None
    task: asyncio.Task | None = None
    subscribers: list[asyncio.Queue] = field(default_factory=list)


class BridgeManager:
    """
    Administra los jobs: crearlos, ejecutarlos, transmitir sus eventos y cancelarlos.
    Se instancia una vez (el backend le pasa la carpeta de jobs).
    """

    def __init__(self, jobs_dir: Path):
        self.jobs_dir = Path(jobs_dir)
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self.jobs: dict[str, Job] = {}

    # ---------------------------------------------------------------- creación / arranque
    def create_job(self, job_id: str, argv: list[str], cwd: str | None,
                   owner_id: int | None = None, project_id: int | None = None,
                   env: dict[str, str] | None = None,
                   on_complete: Callable[[Job], Any] | None = None) -> Job:
        """Registra un job en estado 'queued' (todavía no arranca el proceso)."""
        job = Job(
            id=job_id,
            argv=argv,
            cwd=cwd,
            events_file=self.jobs_dir / f"{job_id}.jsonl",
            owner_id=owner_id,
            project_id=project_id,
            env=env,
            on_complete=on_complete,
        )
        # Arranca limpio el archivo de eventos (por si se reusa un id).
        job.events_file.write_text("", encoding="utf-8")
        self.jobs[job_id] = job
        return job

    def start_job(self, job: Job) -> None:
        """Lanza la ejecución del job como tarea asíncrona en el loop actual."""
        if job.task is None:
            job.task = asyncio.create_task(self._run(job))

    def get_job(self, job_id: str) -> Job | None:
        return self.jobs.get(job_id)

    # ------------------------------------------------------------------------ ejecución
    async def _run(self, job: Job) -> None:
        """Corre el proceso del job, parsea su salida y emite eventos hasta que termina."""
        job.status = "running"
        job.started_at = _now_iso()
        self._emit(job, status_event("running", job_id=job.id))

        # Estado del parser para ESTE job (persiste entre líneas): ata subagentes→pestaña y guarda el
        # motivo de cierre del último `result` (para marcar la run incompleta en el estado final).
        # Se declara ACÁ (fuera del try) para poder leerlo tras cerrarse el proceso.
        parse_state: dict = {}
        try:
            proc = await asyncio.create_subprocess_exec(
                *job.argv,
                cwd=job.cwd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,  # unimos stderr para no perder errores
                env=job.env,
                # límite del StreamReader por línea: el default de asyncio es 64KB y una sola línea de
                # stream-json (resultado de un subagente, lectura grande de JS, tool_result enorme) puede
                # superarlo → readline() lanzaba "chunk is longer than limit" y CAÍA todo el job. 64MB.
                limit=64 * 1024 * 1024,
            )
            job.process = proc
            assert proc.stdout is not None

            # RAW: guardamos el stream-json COMPLETO de claude (sin truncar) en <job>.raw.jsonl.
            # Es la fuente de verdad para medir el I/O real de cada tool (bash/lectura) — de ahí
            # sale "dónde se van los tokens". Los eventos SSE sí se truncan (para no inundar el navegador).
            raw_file = job.events_file.parent / f"{job.id}.raw.jsonl"
            rf = raw_file.open("w", encoding="utf-8")
            # TIMINGS: un wall-clock por línea del stream, alineado 1:1 con raw.jsonl (mismo nº de líneas,
            # mismo orden). Sin parsear nada acá (barato). La captura empareja tool_use→tool_result por
            # tool_use_id y saca la duración REAL de cada tool (lo único que no estaba instrumentado).
            tf_file = job.events_file.parent / f"{job.id}.timings.jsonl"
            tf = tf_file.open("w", encoding="utf-8")
            eng = (job.env or {}).get("RTAI_ENGAGEMENT")   # para sanear con el tokenizer del engagement
            try:
                # Leemos línea por línea; cada línea puede producir 0..N eventos.
                while True:
                    raw = await proc.stdout.readline()
                    if not raw:
                        break
                    line = raw.decode("utf-8", errors="replace")
                    try:
                        # Fase 8: el raw.jsonl NO guarda datos crudos del cliente (Requisito 13/14).
                        safe = _sanitize_raw_line(line if line.endswith("\n") else line + "\n", eng)
                        rf.write(safe)
                        tf.write(f"{time.time():.3f}\n")   # llegada de ESTA línea (para latencia de tool)
                    except Exception:
                        pass
                    for ev in parse_claude_line(line, parse_state):
                        self._emit(job, ev)
            finally:
                for _f in (rf, tf):
                    try:
                        _f.close()
                    except Exception:
                        pass

            job.returncode = await proc.wait()
        except Exception as exc:  # noqa: BLE001 (queremos capturar cualquier fallo de ejecución)
            self._emit(job, error_event(f"Error ejecutando el job: {exc}"))
            job.returncode = -1

        # Estado final: cancelado tiene prioridad; si no, depende del código de salida.
        if job.status == "cancelled":
            final = "cancelled"
        else:
            final = "success" if job.returncode == 0 else "failed"
        job.status = final
        job.ended_at = _now_iso()
        # Evento de estado FINAL con job_id: es la señal definitiva de fin para el stream SSE.
        # Si el proceso salió 0 pero el último `result` quedó INCOMPLETO (corte por tope de turnos o un
        # tool sin terminar), lo marcamos acá para que la consola NO lo muestre como un éxito mudo.
        final_extra: dict = {"returncode": job.returncode}
        lr = (parse_state.get("last_result") or {}) if isinstance(parse_state, dict) else {}
        # También incompleta si quedaron tools/subagentes CANCELADOS al final: el "Tool call not completed"
        # puede llegar DESPUÉS del `result` (p.ej. subagentes en paralelo que el runtime corta al cerrar),
        # y ahí el result ya salió como "success". `stopped_tool` queda marcado hasta el cierre del proceso.
        stopped_late = bool(parse_state.get("stopped_tool")) if isinstance(parse_state, dict) else False
        if final == "success" and (lr.get("incomplete") or stopped_late):
            final_extra.update(
                incomplete=True,
                stop_reason=lr.get("stop_reason") or "quedó trabajo sin terminar (subagentes/tools cancelados)",
                num_turns=lr.get("num_turns"))
        self._emit(job, status_event(final, job_id=job.id, extra=final_extra))

        # Callback de cierre (ej: absorber el turno en la memoria). No debe romper el job si falla.
        if job.on_complete is not None:
            try:
                result = job.on_complete(job)
                if inspect.isawaitable(result):
                    await result
            except Exception as exc:  # noqa: BLE001
                self._emit(job, error_event(f"on_complete falló: {exc}"))

    # ------------------------------------------------------------------------ cancelación
    async def cancel_job(self, job: Job) -> None:
        """Marca el job como cancelado y termina el proceso si sigue vivo."""
        job.status = "cancelled"
        if job.process is not None and job.process.returncode is None:
            try:
                job.process.terminate()
            except ProcessLookupError:
                pass

    # ---------------------------------------------------------- publicación / suscripción
    def _emit(self, job: Job, event: Event) -> None:
        """Persiste el evento (JSONL) y lo entrega a cada suscriptor conectado."""
        wire = event.to_wire()
        # Output Firewall (Fase 8): saneamos el texto del modelo/tools ANTES de persistirlo y transmitirlo
        # a la consola (Requisito 12/13/14). Los eventos persistidos alimentan memoria/digests/analytics,
        # así que esto cierra L2/L3/L5 de una.
        wire = _sanitize_wire(wire, (job.env or {}).get("RTAI_ENGAGEMENT") if job.env else None)
        # 1) Persistir (para backfill al reconectar).
        with job.events_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(wire, ensure_ascii=False) + "\n")
        # 2) Entregar a suscriptores vivos (sin bloquear: si la cola está llena, se descarta).
        for queue in list(job.subscribers):
            try:
                queue.put_nowait(wire)
            except asyncio.QueueFull:
                pass

    def subscribe(self, job: Job) -> asyncio.Queue:
        """Devuelve una cola nueva que recibirá los eventos futuros del job."""
        queue: asyncio.Queue = asyncio.Queue(maxsize=1000)
        job.subscribers.append(queue)
        return queue

    def unsubscribe(self, job: Job, queue: asyncio.Queue) -> None:
        if queue in job.subscribers:
            job.subscribers.remove(queue)

    def read_persisted_events(self, job: Job) -> list[dict[str, Any]]:
        """Lee todos los eventos ya guardados del job (para el backfill al conectar)."""
        if not job.events_file.exists():
            return []
        out: list[dict[str, Any]] = []
        for line in job.events_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out
