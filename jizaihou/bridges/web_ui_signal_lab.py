"""Offline signal tools and two cancellable, bounded recorder workers."""
import codecs
from concurrent.futures import CancelledError, ThreadPoolExecutor
from dataclasses import asdict, is_dataclass
import logging
import math
from pathlib import Path
import re
import secrets
import threading
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from jizaihou.bridges.web_ui import HttpJsonError, _redact, read_json_body, send_json
from jizaihou.bridges.web_ui_audit import _redact as redact_audit
from jizaihou.signal.benchmark import BaselineStubDetector, SignalBenchmarkRunner
from jizaihou.signal.collector import SignalCorpusCollector
from jizaihou.signal.recorder import NativeProcessVitalProbe, ScopeFlightRecorder
from jizaihou.signal.schema import SignalPhase


class _CancellationProbe(NativeProcessVitalProbe):
    """Interrupt at a recorder pulse so its own finally reaps the process tree."""
    def __init__(self, cancel):
        super().__init__()
        self.cancel = cancel

    def sample(self, pid, ts_ms):
        if self.cancel.is_set(): raise CancelledError()
        return super().sample(pid, ts_ms)


def register_signal_lab_plugin(workbench, *, collector=None, benchmark_factory=None, recorder_factory=None):
    engine = workbench.engine
    home = Path(engine.kernel.home).resolve()
    collector = collector if collector is not None else SignalCorpusCollector()
    benchmark_factory = benchmark_factory or SignalBenchmarkRunner
    recorder_factory = recorder_factory or (lambda cancel: ScopeFlightRecorder(probe=_CancellationProbe(cancel)))
    pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="signal-lab")
    lock, bench_lock = threading.RLock(), threading.Lock()
    jobs, reserved = {}, set()
    closed = False

    def text(value, limit=500, *, empty=False):
        if not isinstance(value, str) or (not empty and not value.strip()) or len(value) > limit or "\x00" in value:
            raise HttpJsonError(400, "invalid_text")
        return value

    def number(value, low, high, *, integer=True):
        if (type(value) not in ((int,) if integer else (int, float)) or not math.isfinite(value) or not low <= value <= high):
            raise HttpJsonError(400, "invalid_number")
        return value

    def local(value):
        raw = Path(text(value, 2048))
        if ".." in raw.parts: raise HttpJsonError(400, "path_forbidden")
        candidate = home / raw
        if not candidate.is_relative_to(home) or any(p.is_symlink() or p.is_junction() for p in (candidate, *candidate.parents)):
            raise HttpJsonError(400, "path_forbidden")
        result = candidate.resolve()
        if not result.is_relative_to(home): raise HttpJsonError(400, "path_forbidden")
        return result

    def corpus(body):
        path = local(body.get("corpus_dir", "signal_lab_corpus"))
        if path.exists() and not path.is_dir(): raise HttpJsonError(400, "invalid_corpus")
        for tier in ("a", "b", "c"):
            folder = local(str(path / ("tier_" + tier)))
            if folder.exists():
                for entry in folder.iterdir(): local(str(entry))
        return path

    def metadata(body):
        meta = {k: text(body.get(k), 120) for k in ("episode_id", "tier", "track", "software", "log_format")}
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,120}", meta["episode_id"]) or meta["tier"] not in ("A", "B", "C"):
            raise HttpJsonError(400, "invalid_episode")
        meta["expected_phase"] = SignalPhase(body.get("expected_phase", "SETTLED_DONE"))
        return meta

    def output(meta):
        path = corpus({})
        target = local(str(path / ("tier_" + meta["tier"].lower()) / (meta["episode_id"] + ".json")))
        if target.exists(): raise HttpJsonError(409, "episode_exists")
        return path

    def summary(bundle):
        return _redact(redact_audit(asdict(bundle.meta)))

    def run_job(job, argv, meta, options):
        result, status, error = None, "completed", None
        try:
            if job["cancel"].is_set(): raise CancelledError()
            bundle = recorder_factory(job["cancel"]).record_command(argv, **meta, **options)
            with lock:
                if job["cancel"].is_set(): raise CancelledError()
                collector._save(bundle, output(meta), meta["tier"])
                result = summary(bundle)
                engine.audit_ledger.append("signal_lab_recorded", result)
        except CancelledError:
            status = "cancelled"
        except Exception as exc:
            # Persist only the error type; command output and credentials never enter job history.
            status, error = "failed", type(exc).__name__
            logging.getLogger(__name__).error("Signal lab recording failed: %s", error)
        finally:
            with lock:
                job.update(status=status, result=result, error=error, elapsed_ms=round((time.monotonic() - job["started"]) * 1000))
                reserved.discard((meta["tier"], meta["episode_id"]))

    def view(job):
        return {key: job[key] for key in ("job_id", "status", "episode_id", "result", "error")} | dict(
            elapsed_ms=job.get("elapsed_ms", round((time.monotonic() - job["started"]) * 1000)))

    def dispatch(request, action, body, query):
        if action in ("audit", "bench"):
            path = corpus(body)
            if action == "audit":
                report = collector.audit_corpus(path)
                return {key: report[key] for key in ("ok", "schema_valid", "clean_room_valid", "episode_count", "total_bytes")} | dict(
                    total_lines=report["line_count"], errors=(report["schema_errors"] + report["clean_room_findings"])[:200])
            tolerance = number(body.get("settle_tolerance_ms", 200), 50, 2000)
            budget = number(body.get("budget_ms", 2000), 200, 10000)
            if not bench_lock.acquire(blocking=False): raise HttpJsonError(409, "bench_in_progress")
            try:
                metrics, detector = [], BaselineStubDetector()
                def predict(episode):
                    prediction = detector.predict(episode)
                    if len(metrics) < 200:
                        metrics.append(dict(index=len(metrics), phase=prediction.final_phase, settled_at_ms=prediction.settled_at_ms,
                                            template_count=len(set(prediction.template_ids)), sketch_bytes=len(prediction.cold_start_sketch.encode("utf-8"))))
                    return prediction
                report = benchmark_factory(settle_tolerance_ms=tolerance, budget_ms=budget).run(path, detector=SimpleNamespace(predict=predict))
                return dict(report=asdict(report) if is_dataclass(report) else report, episodes=metrics)
            finally: bench_lock.release()
        with lock:
            if closed: raise HttpJsonError(503, "signal_lab_stopped")
            if action == "jobs":
                job_id = query.get("job_id", [None])[0]
                if job_id is not None:
                    if job_id not in jobs: raise HttpJsonError(404, "job_not_found")
                    return dict(job=view(jobs[job_id]))
                return dict(jobs=[view(job) for job in reversed(list(jobs.values()))])
            if action == "jobs/cancel":
                job = jobs.get(text(body.get("job_id")))
                if job is None: raise HttpJsonError(404, "job_not_found")
                if job["status"] == "running": job["cancel"].set(); job["status"] = "cancelling"
                return dict(job=view(job))
            meta = metadata(body)
            key = (meta["tier"], meta["episode_id"])
            if key in reserved: raise HttpJsonError(409, "episode_exists")
            out = output(meta)
            if action == "ingest":
                path = local(body.get("log_path"))
                if not path.is_file() or path.suffix.lower() not in (".log", ".txt", ".jsonl", ".json", ".out", ".err", ".csv"):
                    raise HttpJsonError(400, "invalid_log")
                decoder = codecs.getincrementaldecoder("utf-8")("strict")
                with path.open("rb") as stream:
                    while block := stream.read(65536):
                        if b"\x00" in block: raise HttpJsonError(400, "binary_log")
                        decoder.decode(block)
                    decoder.decode(b"", final=True)
                long_lived = body.get("long_lived", False)
                if type(long_lived) is not bool: raise HttpJsonError(400, "invalid_boolean")
                bundle = collector.recorder.ingest_log_file(path, **meta,
                            max_lines=number(body.get("max_lines", 2000), 1, 2000), long_lived=long_lived)
                collector._save(bundle, out, meta["tier"])
                result = summary(bundle); engine.audit_ledger.append("signal_lab_ingested", result)
                return dict(episode=result)
            if body.get("confirm") != "record": raise HttpJsonError(400, "confirmation_required")
            argv = body.get("argv")
            if not isinstance(argv, list) or not 1 <= len(argv) <= 16: raise HttpJsonError(400, "invalid_argv")
            for index, arg in enumerate(argv): text(arg, 2048, empty=index > 0)
            options = dict(timeout_sec=number(body.get("timeout_sec", 10), 1, 30, integer=False),
                           sample_interval_ms=number(body.get("sample_interval_ms", 100), 50, 1000))
            if sum(j["status"] in ("running", "cancelling") for j in jobs.values()) >= 2:
                raise HttpJsonError(429, "record_limit")
            while len(jobs) >= 32:
                del jobs[next(jid for jid, job in jobs.items() if job["status"] not in ("running", "cancelling"))]
            jid = secrets.token_hex(12)
            job = dict(job_id=jid, status="running", episode_id=meta["episode_id"], started=time.monotonic(), cancel=threading.Event(), result=None, error=None)
            jobs[jid] = job; reserved.add(key)
            pool.submit(run_job, job, argv, meta, options)
            send_json(request, 202, dict(job_id=jid, status="running"))

    common = {"episode_id", "tier", "track", "software", "log_format", "expected_phase"}
    allowed = {"audit": {"corpus_dir"}, "bench": {"corpus_dir", "settle_tolerance_ms", "budget_ms"},
               "ingest": common | {"log_path", "max_lines", "long_lived"},
               "record": common | {"argv", "confirm", "timeout_sec", "sample_interval_ms"}, "jobs": set(), "jobs/cancel": {"job_id"}}

    def handle(request):
        parsed = urlsplit(request.path); action = parsed.path.removeprefix("/api/signal-lab/")
        body = {} if request.command == "GET" else read_json_body(request)
        if body.keys() - allowed[action]: raise HttpJsonError(400, "unknown_field")
        with lock:
            if closed: raise HttpJsonError(503, "signal_lab_stopped")
        try:
            result = dispatch(request, action, body, parse_qs(parsed.query, keep_blank_values=True))
            return _redact(redact_audit(result)) if result is not None else None
        except HttpJsonError: raise
        except PermissionError: raise HttpJsonError(403, "permission_denied") from None
        except FileExistsError: raise HttpJsonError(409, "episode_exists") from None
        except (ValueError, TypeError, OSError): raise HttpJsonError(400, "invalid_signal_lab_request") from None

    def stop():
        nonlocal closed
        with lock:
            closed = True
            for job in jobs.values(): job["cancel"].set()
        pool.shutdown(wait=True)

    workbench.register_ui_plugin("signal_lab", title="信号实验室", module_url="/plugins/signal_lab.js", order=22, icon="SL", plugin_name="signal_lab")
    for action in allowed:
        workbench.register_api_route("GET" if action == "jobs" else "POST", "/api/signal-lab/" + action,
                                     handle, plugin_name="signal_lab", read_only=action in ("audit", "bench", "jobs"))
    workbench.register_stop_hook(stop, plugin_name="signal_lab")
