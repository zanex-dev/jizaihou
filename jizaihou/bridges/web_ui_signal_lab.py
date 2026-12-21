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
from urllib.parse import parse_qs, unquote, urlsplit

from jizaihou.bridges.web_ui import HttpJsonError, _redact, read_json_body, send_json
from jizaihou.bridges.web_ui_audit import _redact as redact_audit
from jizaihou.signal.benchmark import BaselineStubDetector, SignalBenchmarkRunner
from jizaihou.signal.collector import LOGHUB_2K_DATASETS, LOGHUB_MAX_FILE_BYTES, SignalCorpusCollector
from jizaihou.signal.recorder import NativeProcessVitalProbe, ScopeFlightRecorder
from jizaihou.signal.schema import SignalPhase
from jizaihou.signal.templates import extract_template_slots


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
        if (type(value) not in ((int,) if integer else (int, float)) or not low <= value <= high or not math.isfinite(value)):
            raise HttpJsonError(400, "invalid_number")
        return value

    def local(value):
        raw = Path(text(unquote(text(value, 2048)), 2048))
        if ".." in raw.parts or any(":" in part for part in raw.parts if part != raw.anchor) or (raw.drive and not raw.is_absolute()):
            raise HttpJsonError(400, "path_forbidden")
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
        result = asdict(bundle.meta)
        if bundle.meta.source_kind == "log_file":
            result.update(time_basis=(bundle.truth.key_variables or {}).get("time_basis", "unknown"),
                          exit_code=bundle.truth.exit_code)
        return _redact(redact_audit(result))

    def import_options(body):
        long_lived = body.get("long_lived", False)
        if type(long_lived) is not bool: raise HttpJsonError(400, "invalid_boolean")
        options = dict(long_lived=long_lived, max_lines=number(body.get("max_lines", 2000), 1, 2000))
        if "exit_code" in body:
            options["exit_code"] = number(body["exit_code"], -2147483648, 4294967295)
        return options

    def source_files(source, datasets):
        for dataset in datasets:
            for suffix in (".log", ".log_structured.csv"):
                for path in (source / dataset / (dataset + "_2k" + suffix), source / (dataset + "_2k" + suffix)):
                    path = local(str(path))
                    if path.exists() and (not path.is_file() or path.stat().st_size > LOGHUB_MAX_FILE_BYTES):
                        raise HttpJsonError(400, "invalid_source_file")

    def run_collect(job, tier, path, options):
        status, error, result = "completed", None, None
        try:
            worker = SignalCorpusCollector(recorder=recorder_factory(job["cancel"]))
            save = worker._save
            def save_checked(bundle, corpus_dir, output_tier):
                # Validate each actual output again at the write boundary, including junctions.
                with lock:
                    if job["cancel"].is_set(): raise CancelledError()
                    root = corpus(dict(corpus_dir=str(path)))
                    local(str(root / ("tier_" + output_tier.lower()) / (bundle.meta.episode_id + ".json")))
                    saved = save(bundle, root, output_tier)
                    job["completed"] += 1
                    return saved
            worker._save = save_checked
            if job["cancel"].is_set(): raise CancelledError()
            if tier == "c":
                worker.collect_tier_c(path, fast=options["fast"])
            elif tier == "b":
                for dataset in options["datasets"]:
                    if job["cancel"].is_set(): raise CancelledError()
                    if options["source_dir"] is not None: source_files(options["source_dir"], [dataset])
                    worker.collect_tier_b(path, source_dir=options["source_dir"], download=options["download"],
                                          datasets=[dataset], timeout_sec=options["timeout_sec"])
            elif options["ingest_specs"]:
                for spec in options["ingest_specs"]:
                    if job["cancel"].is_set(): raise CancelledError()
                    spec = dict(spec, log_path=local(str(spec["log_path"])))
                    worker.ingest_tier_a_logs(path, [spec])
            else:
                collected = worker.collect_tier_a_commands(path, fast=options["fast"])
                result = dict(skipped=collected["skipped"])
            if job["cancel"].is_set(): raise CancelledError()
        except CancelledError:
            status = "cancelled"
        except Exception as exc:
            status, error = "failed", type(exc).__name__
            logging.getLogger(__name__).error("Signal lab collection failed: %s", error)
        finally:
            with lock:
                result = dict(result or {}, collected=job["completed"])
                job.update(status=status, result=result, error=error, elapsed_ms=round((time.monotonic() - job["started"]) * 1000))
                engine.audit_ledger.append("signal_lab_collected", dict(job_id=job["job_id"], tier=tier, status=status, **result, error=error))

    def submit(request, kind, episode_id, path, worker, *args):
        if sum(j["status"] in ("running", "cancelling") for j in jobs.values()) >= 2:
            raise HttpJsonError(429, "record_limit")
        for job in jobs.values():
            if job["status"] in ("running", "cancelling") and (kind.startswith("collect-") or job.get("kind", "record").startswith("collect-")):
                if path.is_relative_to(job["corpus"]) or job["corpus"].is_relative_to(path):
                    raise HttpJsonError(409, "corpus_busy")
        while len(jobs) >= 32:
            del jobs[next(jid for jid, job in jobs.items() if job["status"] not in ("running", "cancelling"))]
        jid = secrets.token_hex(12)
        job = dict(job_id=jid, kind=kind, status="running", episode_id=episode_id, started=time.monotonic(), cancel=threading.Event(),
                   corpus=path, completed=0, result=None, error=None)
        jobs[jid] = job
        engine.audit_ledger.append("signal_lab_job_started", dict(job_id=jid, kind=kind))
        pool.submit(worker, job, *args)
        send_json(request, 202, dict(job_id=jid, status="running"))

    def run_job(job, argv, meta, options):
        result, status, error = None, "completed", None
        try:
            if job["cancel"].is_set(): raise CancelledError()
            bundle = recorder_factory(job["cancel"]).record_command(argv, **meta, **options)
            with lock:
                if job["cancel"].is_set(): raise CancelledError()
                collector._save(bundle, output(meta), meta["tier"])
                job["completed"] = 1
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
            kind=job["kind"], completed=job["completed"],
            elapsed_ms=job.get("elapsed_ms", round((time.monotonic() - job["started"]) * 1000)))

    def dispatch(request, action, body, query):
        if action == "extract":
            return asdict(extract_template_slots(text(body.get("text"), 8192, empty=True), text(body.get("template"), 4096)))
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
            if action == "collect":
                tier = body.get("tier")
                if not isinstance(tier, str) or tier not in ("a", "b", "c"): raise HttpJsonError(400, "invalid_tier")
                if body.get("confirm") != "collect-" + tier: raise HttpJsonError(400, "confirmation_required")
                fast, download, confirmed = (body.get(key, False) for key in ("fast", "download", "confirm_download"))
                if any(type(flag) is not bool for flag in (fast, download, confirmed)): raise HttpJsonError(400, "invalid_boolean")
                if download and (tier != "b" or not confirmed): raise HttpJsonError(400, "download_confirmation_required")
                datasets = body.get("datasets", list(LOGHUB_2K_DATASETS))
                if not isinstance(datasets, list) or not datasets or any(not isinstance(d, str) or d not in LOGHUB_2K_DATASETS for d in datasets) or len(set(datasets)) != len(datasets):
                    raise HttpJsonError(400, "invalid_datasets")
                path = corpus(body)
                source = local(body["source_dir"]) if body.get("source_dir") is not None else None
                if source is not None:
                    if source.exists() and not source.is_dir(): raise HttpJsonError(400, "invalid_source")
                    source_files(source, datasets)
                raw_specs, specs = body.get("ingest_specs", []), []
                if not isinstance(raw_specs, list) or len(raw_specs) > 20 or (raw_specs and tier != "a"):
                    raise HttpJsonError(400, "invalid_ingest_specs")
                for raw in raw_specs:
                    if not isinstance(raw, dict) or raw.keys() - (allowed["ingest"] - {"tier"}):
                        raise HttpJsonError(400, "invalid_ingest_spec")
                    meta = metadata(dict(raw, tier="A")); meta.pop("tier")
                    log = local(raw.get("log_path"))
                    if not log.is_file() or log.suffix.lower() not in (".log", ".txt", ".jsonl", ".json", ".out", ".err", ".csv") or log.stat().st_size > LOGHUB_MAX_FILE_BYTES:
                        raise HttpJsonError(400, "invalid_log")
                    specs.append(dict(meta, log_path=log, **import_options(raw)))
                options = dict(fast=fast, download=download, source_dir=source, datasets=datasets, ingest_specs=specs,
                               timeout_sec=number(body.get("timeout_sec", 20), 1, 20, integer=False))
                return submit(request, "collect-" + tier, "collect-" + tier, path, run_collect, tier, path, options)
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
                bundle = collector.recorder.ingest_log_file(path, **meta, **import_options(body))
                collector._save(bundle, out, meta["tier"])
                result = summary(bundle); engine.audit_ledger.append("signal_lab_ingested", result)
                return dict(episode=result)
            if body.get("confirm") != "record": raise HttpJsonError(400, "confirmation_required")
            argv = body.get("argv")
            if not isinstance(argv, list) or not 1 <= len(argv) <= 16: raise HttpJsonError(400, "invalid_argv")
            for index, arg in enumerate(argv): text(arg, 2048, empty=index > 0)
            options = dict(timeout_sec=number(body.get("timeout_sec", 10), 1, 30, integer=False),
                           sample_interval_ms=number(body.get("sample_interval_ms", 100), 50, 1000))
            result = submit(request, "record", meta["episode_id"], out, run_job, argv, meta, options)
            reserved.add(key)
            return result

    common = {"episode_id", "tier", "track", "software", "log_format", "expected_phase"}
    allowed = {"audit": {"corpus_dir"}, "bench": {"corpus_dir", "settle_tolerance_ms", "budget_ms"},
               "extract": {"text", "template"},
               "collect": {"tier", "corpus_dir", "source_dir", "fast", "download", "confirm_download", "datasets", "ingest_specs", "timeout_sec", "confirm"},
               "ingest": common | {"log_path", "max_lines", "long_lived", "exit_code"},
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
                                     handle, plugin_name="signal_lab", read_only=action in ("audit", "bench", "jobs", "extract"))
    workbench.register_stop_hook(stop, plugin_name="signal_lab")
