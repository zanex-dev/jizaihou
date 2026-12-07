"""Zero-token read-only JRP state probe bridge for Rasen / Fuzetsu sandboxes.

Zero external dependencies: never imports host packages at top level.
"""

from __future__ import annotations

import json
import threading
from typing import Any, Callable, Mapping, Sequence

from jizaihou import __version__
from jizaihou.channels.tier3_visual import RgbaFrame
from jizaihou.protocol.jrp import JrpLoopbackClient, parse_loopback_endpoint
from jizaihou.vision.roi_reader import RoiTextReader

_SUPPORTED_OPS = frozenset({"eq", "ne", "lt", "le", "gt", "ge", "changed"})
_VISUAL_TEXT_OPS = frozenset({"eq", "ne", "lt", "le", "gt", "ge", "changed", "contains", "not_contains"})
_VISUAL_ANCHOR_OPS = frozenset({"appear", "appeared", "present", "disappear", "disappeared", "absent", "changed"})


def _extract_predicate(intent: Any) -> dict[str, Any]:
    """Extract `intent.pin.predicate` from either attribute-based or dict-based intents."""
    if isinstance(intent, Mapping):
        pin = intent.get("pin")
        if isinstance(pin, Mapping):
            pred = pin.get("predicate")
            if isinstance(pred, Mapping):
                return dict(pred)
        pred = intent.get("predicate")
        if isinstance(pred, Mapping):
            return dict(pred)
        return {}

    pin = getattr(intent, "pin", None)
    if pin is not None:
        pred = pin.get("predicate") if isinstance(pin, Mapping) else getattr(pin, "predicate", None)
        if isinstance(pred, Mapping):
            return dict(pred)

    pred = getattr(intent, "predicate", None)
    if isinstance(pred, Mapping):
        return dict(pred)
    return {}


def _extract_intent_key(intent: Any, endpoint: str, paths: tuple[str, ...], op: str) -> str:
    if isinstance(intent, Mapping):
        for field in ("intent_id", "id", "uid"):
            val = intent.get(field)
            if val:
                return str(val)
    else:
        for field in ("intent_id", "id", "uid"):
            val = getattr(intent, field, None)
            if val:
                return str(val)
    return f"{endpoint}|{','.join(paths)}|{op}"


def _compare_scalar(op: str, current: Any, threshold: Any) -> bool:
    if op == "eq":
        return bool(current == threshold)
    if op == "ne":
        return bool(current != threshold)
    if op in ("lt", "le", "gt", "ge"):
        if current is None or threshold is None:
            return False
        if isinstance(current, bool) or isinstance(threshold, bool):
            return False
        try:
            lhs = float(current)
            rhs = float(threshold)
        except (TypeError, ValueError):
            return False
        if op == "lt":
            return lhs < rhs
        if op == "le":
            return lhs <= rhs
        if op == "gt":
            return lhs > rhs
        return lhs >= rhs
    return False


def _canonical_signature(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)


def make_jrp_state_probe(
    *,
    client: JrpLoopbackClient | None = None,
    timeout: float = 2.0,
) -> Callable[[Any], dict[str, Any]]:
    """Build a 0-token, loopback-only, read-only `jrp_state` probe function.

    The returned callable inspects `intent.pin.predicate` with keys:
      - `endpoint` or `target`: loopback JRP endpoint (e.g. `127.0.0.1:42000`)
      - `path` or `paths`: state path(s) to inspect read-only
      - `op`: one of `eq|ne|lt|le|gt|ge|changed` (default `changed`)
      - `threshold`: comparison threshold for relational/equality ops
      - `auth_token`: optional JRP auth token

    Maintains per-intent deduplication cache so identical states do not re-trigger.
    """
    jrp_client = client if client is not None else JrpLoopbackClient(timeout=timeout)
    lock = threading.Lock()
    last_observed: dict[str, Any] = {}
    last_emitted_sig: dict[str, str | None] = {}

    def probe_fn(intent: Any) -> dict[str, Any]:
        predicate = _extract_predicate(intent)
        endpoint = str(predicate.get("endpoint") or predicate.get("target") or "").strip()
        if not endpoint:
            return {
                "has_delta": False,
                "summary": "jrp_state probe skipped: missing endpoint/target",
                "facts": {"error": "missing_endpoint"},
                "voi": 0.0,
            }

        # Hard-lock loopback-only before any network I/O.
        try:
            parse_loopback_endpoint(endpoint)
        except Exception as exc:
            return {
                "has_delta": False,
                "summary": f"jrp_state probe blocked non-loopback endpoint: {exc}",
                "facts": {"endpoint": endpoint, "error": str(exc)},
                "voi": 0.0,
            }

        raw_paths = predicate.get("paths")
        if isinstance(raw_paths, Sequence) and not isinstance(raw_paths, (str, bytes)):
            paths = tuple(str(p).strip() for p in raw_paths if str(p).strip())
        else:
            single_path = str(predicate.get("path", ".")).strip() or "."
            paths = (single_path,)
        if not paths:
            paths = (".",)

        op = str(predicate.get("op", "changed")).strip().lower()
        if op not in _SUPPORTED_OPS:
            return {
                "has_delta": False,
                "summary": f"jrp_state probe unsupported op: {op}",
                "facts": {"endpoint": endpoint, "op": op, "error": "unsupported_op"},
                "voi": 0.0,
            }

        threshold = predicate.get("threshold", predicate.get("value"))
        auth_token = predicate.get("auth_token")
        token_str = str(auth_token) if auth_token is not None else None

        try:
            if len(paths) == 1:
                res = jrp_client.inspect(endpoint, paths[0], auth_token=token_str)
                observed: Any = res.get("value")
                values_map: dict[str, Any] = {paths[0]: observed}
            else:
                res = jrp_client.inspect_batch(endpoint, paths, auth_token=token_str)
                raw_results = res.get("items") or res.get("results") or res.get("values")
                values_map = {}
                if isinstance(raw_results, Mapping):
                    for p in paths:
                        entry = raw_results.get(p)
                        values_map[p] = entry.get("value") if isinstance(entry, Mapping) else entry
                elif isinstance(raw_results, Sequence):
                    for idx, entry in enumerate(raw_results):
                        if isinstance(entry, Mapping) and "path" in entry:
                            values_map[str(entry["path"])] = entry.get("value")
                        elif idx < len(paths):
                            values_map[paths[idx]] = (
                                entry.get("value") if isinstance(entry, Mapping) else entry
                            )
                observed = values_map
        except Exception as exc:
            return {
                "has_delta": False,
                "summary": f"jrp_state probe read error: {exc}",
                "facts": {"endpoint": endpoint, "paths": list(paths), "error": str(exc)},
                "voi": 0.0,
            }

        intent_key = _extract_intent_key(intent, endpoint, paths, op)
        sig = _canonical_signature(values_map)

        with lock:
            had_prev = intent_key in last_observed
            prev_val = last_observed.get(intent_key)
            prev_sig = last_emitted_sig.get(intent_key)

            if op == "changed":
                if not had_prev:
                    last_observed[intent_key] = values_map
                    emit_initial = bool(predicate.get("emit_initial", False))
                    if emit_initial:
                        last_emitted_sig[intent_key] = sig
                        matched = True
                    else:
                        matched = False
                else:
                    matched = values_map != prev_val
                    last_observed[intent_key] = values_map
                    if matched:
                        if sig == prev_sig:
                            matched = False
                        else:
                            last_emitted_sig[intent_key] = sig
            else:
                last_observed[intent_key] = values_map
                if len(paths) == 1:
                    cond_met = _compare_scalar(op, observed, threshold)
                elif isinstance(threshold, Mapping):
                    cond_met = any(
                        _compare_scalar(op, values_map.get(k), v) for k, v in threshold.items()
                    )
                else:
                    cond_met = any(_compare_scalar(op, v, threshold) for v in values_map.values())

                if cond_met:
                    if sig == prev_sig:
                        matched = False
                    else:
                        matched = True
                        last_emitted_sig[intent_key] = sig
                else:
                    matched = False
                    last_emitted_sig[intent_key] = None

        facts: dict[str, Any] = {
            "endpoint": endpoint,
            "paths": list(paths),
            "op": op,
            "values": values_map,
            "read_only": True,
        }
        if threshold is not None:
            facts["threshold"] = threshold
        if len(paths) == 1:
            facts["value"] = observed

        if matched:
            if len(paths) == 1:
                summary = f"jrp_state[{paths[0]}] {op} triggered (value={observed!r})"
            else:
                summary = f"jrp_state[{len(paths)} paths] {op} triggered ({values_map!r})"
            return {
                "has_delta": True,
                "summary": summary,
                "facts": facts,
                "voi": 0.85,
            }

        return {
            "has_delta": False,
            "summary": f"jrp_state[{','.join(paths)}] no delta (op={op})",
            "facts": facts,
            "voi": 0.0,
        }

    return probe_fn


def _parse_roi(raw_roi: Any) -> tuple[int, int, int, int] | None:
    if raw_roi is None:
        return None
    if isinstance(raw_roi, Sequence) and not isinstance(raw_roi, (str, bytes)) and len(raw_roi) == 4:
        return (int(raw_roi[0]), int(raw_roi[1]), int(raw_roi[2]), int(raw_roi[3]))
    if isinstance(raw_roi, Mapping):
        if all(k in raw_roi for k in ("x", "y", "w", "h")):
            return (int(raw_roi["x"]), int(raw_roi["y"]), int(raw_roi["w"]), int(raw_roi["h"]))
        if all(k in raw_roi for k in ("x", "y", "width", "height")):
            return (
                int(raw_roi["x"]),
                int(raw_roi["y"]),
                int(raw_roi["width"]),
                int(raw_roi["height"]),
            )
    raise ValueError(f"invalid roi specification: {raw_roi!r}")


def _compare_visual_value(op: str, current: Any, threshold: Any) -> bool:
    if op == "contains":
        if current is None or threshold is None:
            return False
        return str(threshold) in str(current)
    if op == "not_contains":
        if current is None or threshold is None:
            return False
        return str(threshold) not in str(current)
    return _compare_scalar(op, current, threshold)


def make_visual_roi_probe(
    *,
    roi_reader: Any = None,
    grounder: Any = None,
    capture_backend: Any = None,
) -> Callable[[Any], dict[str, Any]]:
    """Build a 0-token, read-only `visual_roi` probe for Rasen / Fuzetsu sandboxes.

    Supports two read-only modes via `intent.pin.predicate`:
      1. Anchor mode (`anchor_id` + `hwnd`):
         - `op`: `appear|appeared|present|disappear|disappeared|absent|changed` (default `appear`)
      2. ROI OCR mode (`hwnd` + optional `roi`):
         - `field`: `first_number` or `text` (auto-inferred when omitted)
         - `op`: `eq|ne|lt|le|gt|ge|changed|contains|not_contains` (default `changed`)
         - `threshold` / `value`: comparison target
         - `lang`: optional OCR language tag
    """
    lock = threading.Lock()
    last_observed: dict[str, Any] = {}
    last_emitted_sig: dict[str, str | None] = {}

    def _resolve_capture_backend() -> Any:
        if capture_backend is not None:
            return capture_backend
        if roi_reader is not None:
            return getattr(roi_reader, "capture_backend", None)
        return None

    def _resolve_roi_reader() -> Any:
        if roi_reader is not None:
            return roi_reader
        if capture_backend is not None:
            return RoiTextReader(capture_backend)
        return None

    def probe_fn(intent: Any) -> dict[str, Any]:
        predicate = _extract_predicate(intent)
        raw_hwnd = predicate.get("hwnd")
        if raw_hwnd is None or isinstance(raw_hwnd, bool):
            return {
                "has_delta": False,
                "summary": "visual_roi probe skipped: missing hwnd",
                "facts": {"error": "missing_hwnd", "read_only": True},
                "voi": 0.0,
            }
        try:
            hwnd = int(raw_hwnd)
        except (TypeError, ValueError):
            return {
                "has_delta": False,
                "summary": f"visual_roi probe invalid hwnd: {raw_hwnd!r}",
                "facts": {"hwnd": raw_hwnd, "error": "invalid_hwnd", "read_only": True},
                "voi": 0.0,
            }

        anchor_id = str(predicate.get("anchor_id") or "").strip()

        # Mode 1: Anchor appearance/disappearance probe
        if anchor_id:
            op = str(predicate.get("op", "appear")).strip().lower()
            if op not in _VISUAL_ANCHOR_OPS:
                return {
                    "has_delta": False,
                    "summary": f"visual_roi anchor probe unsupported op: {op}",
                    "facts": {
                        "hwnd": hwnd,
                        "anchor_id": anchor_id,
                        "op": op,
                        "error": "unsupported_op",
                        "read_only": True,
                    },
                    "voi": 0.0,
                }
            cap = _resolve_capture_backend()
            if grounder is None or cap is None:
                return {
                    "has_delta": False,
                    "summary": "visual_roi anchor probe skipped: missing grounder or capture_backend",
                    "facts": {
                        "hwnd": hwnd,
                        "anchor_id": anchor_id,
                        "error": "missing_grounder_or_capture_backend",
                        "read_only": True,
                    },
                    "voi": 0.0,
                }
            try:
                frame = cap.capture_window(hwnd)
                locate = getattr(grounder, "locate_detail", None) or getattr(grounder, "locate", None)
                if callable(locate):
                    try:
                        match = locate(
                            png_bytes=frame.to_png() if isinstance(frame, RgbaFrame) else frame,
                            query=anchor_id, hwnd=hwnd, roi=_parse_roi(predicate.get("roi")))
                    except KeyError:
                        raise
                    except LookupError:
                        match = None
                elif hasattr(grounder, "ground"):
                    match = grounder.ground(frame, anchor_id)
                elif hasattr(grounder, "match_anchor"):
                    match = grounder.match_anchor(frame, anchor_id)
                else:
                    raise RuntimeError("grounder requires locate_detail(), locate(), ground() or match_anchor()")
            except Exception as exc:
                return {
                    "has_delta": False,
                    "summary": f"visual_roi anchor probe error: {exc}",
                    "facts": {
                        "hwnd": hwnd,
                        "anchor_id": anchor_id,
                        "error": str(exc),
                        "read_only": True,
                    },
                    "voi": 0.0,
                }

            if match is None:
                present = False
                score = 0.0
            elif isinstance(match, Mapping):
                present = bool(match.get("found", match.get("matched", True)))
                score = float(match.get("score", 1.0 if present else 0.0))
            else:
                present = bool(getattr(match, "found", getattr(match, "matched", True)))
                score = float(getattr(match, "score", 1.0 if present else 0.0))

            intent_key = _extract_intent_key(intent, f"hwnd:{hwnd}", (f"anchor:{anchor_id}",), op)
            sig = _canonical_signature({"anchor_id": anchor_id, "present": present})

            with lock:
                had_prev = intent_key in last_observed
                prev_val = last_observed.get(intent_key)
                prev_sig = last_emitted_sig.get(intent_key)

                if op == "changed":
                    last_observed[intent_key] = present
                    if not had_prev:
                        emit_initial = bool(predicate.get("emit_initial", False))
                        if emit_initial:
                            last_emitted_sig[intent_key] = sig
                            matched = True
                        else:
                            matched = False
                    else:
                        if present != prev_val and sig != prev_sig:
                            matched = True
                            last_emitted_sig[intent_key] = sig
                        else:
                            matched = False
                else:
                    last_observed[intent_key] = present
                    cond_met = present if op in ("appear", "appeared", "present") else (not present)
                    if cond_met:
                        if sig == prev_sig:
                            matched = False
                        else:
                            matched = True
                            last_emitted_sig[intent_key] = sig
                    else:
                        matched = False
                        last_emitted_sig[intent_key] = None

            facts: dict[str, Any] = {
                "hwnd": hwnd,
                "anchor_id": anchor_id,
                "op": op,
                "present": present,
                "score": score,
                "read_only": True,
            }
            if matched:
                return {
                    "has_delta": True,
                    "summary": f"visual_roi[anchor={anchor_id}] {op} triggered (present={present})",
                    "facts": facts,
                    "voi": 0.85,
                }
            return {
                "has_delta": False,
                "summary": f"visual_roi[anchor={anchor_id}] no delta (present={present}, op={op})",
                "facts": facts,
                "voi": 0.0,
            }

        # Mode 2: ROI OCR text / first_number probe
        op = str(predicate.get("op", "changed")).strip().lower()
        if op not in _VISUAL_TEXT_OPS:
            return {
                "has_delta": False,
                "summary": f"visual_roi probe unsupported op: {op}",
                "facts": {"hwnd": hwnd, "op": op, "error": "unsupported_op", "read_only": True},
                "voi": 0.0,
            }

        try:
            roi_tuple = _parse_roi(predicate.get("roi"))
        except Exception as exc:
            return {
                "has_delta": False,
                "summary": f"visual_roi probe invalid roi: {exc}",
                "facts": {"hwnd": hwnd, "error": str(exc), "read_only": True},
                "voi": 0.0,
            }

        reader = _resolve_roi_reader()
        if reader is None:
            return {
                "has_delta": False,
                "summary": "visual_roi probe skipped: missing roi_reader or capture_backend",
                "facts": {
                    "hwnd": hwnd,
                    "roi": list(roi_tuple) if roi_tuple is not None else None,
                    "error": "missing_roi_reader",
                    "read_only": True,
                },
                "voi": 0.0,
            }

        lang = str(predicate.get("lang") or "")
        threshold = predicate.get("threshold", predicate.get("value"))
        try:
            result = reader.read_roi(hwnd, roi=roi_tuple, lang=lang)
        except Exception as exc:
            return {
                "has_delta": False,
                "summary": f"visual_roi read error: {exc}",
                "facts": {
                    "hwnd": hwnd,
                    "roi": list(roi_tuple) if roi_tuple is not None else None,
                    "error": str(exc),
                    "read_only": True,
                },
                "voi": 0.0,
            }

        explicit_field = str(predicate.get("field") or "").strip().lower()
        if explicit_field in ("first_number", "number"):
            field_name = "first_number"
            observed: Any = result.first_number
        elif explicit_field == "text":
            field_name = "text"
            observed = result.text
        elif op in ("lt", "le", "gt", "ge"):
            field_name = "first_number"
            observed = result.first_number
        elif op in ("contains", "not_contains"):
            field_name = "text"
            observed = result.text
        elif isinstance(threshold, (int, float)) and not isinstance(threshold, bool):
            field_name = "first_number"
            observed = result.first_number
        else:
            field_name = "text"
            observed = result.text

        roi_key = ",".join(str(v) for v in roi_tuple) if roi_tuple is not None else "full"
        intent_key = _extract_intent_key(intent, f"hwnd:{hwnd}", (f"roi:{roi_key}:{field_name}",), op)
        sig = _canonical_signature({"field": field_name, "value": observed})

        with lock:
            had_prev = intent_key in last_observed
            prev_val = last_observed.get(intent_key)
            prev_sig = last_emitted_sig.get(intent_key)

            if op == "changed":
                last_observed[intent_key] = observed
                if not had_prev:
                    emit_initial = bool(predicate.get("emit_initial", False))
                    if emit_initial:
                        last_emitted_sig[intent_key] = sig
                        matched = True
                    else:
                        matched = False
                else:
                    if observed != prev_val and sig != prev_sig:
                        matched = True
                        last_emitted_sig[intent_key] = sig
                    else:
                        matched = False
            else:
                last_observed[intent_key] = observed
                cond_met = _compare_visual_value(op, observed, threshold)
                if cond_met:
                    if sig == prev_sig:
                        matched = False
                    else:
                        matched = True
                        last_emitted_sig[intent_key] = sig
                else:
                    matched = False
                    last_emitted_sig[intent_key] = None

        facts = {
            "hwnd": hwnd,
            "roi": list(roi_tuple) if roi_tuple is not None else None,
            "field": field_name,
            "op": op,
            "text": result.text,
            "numbers": list(result.numbers),
            "first_number": result.first_number,
            "value": observed,
            "read_only": True,
        }
        if threshold is not None:
            facts["threshold"] = threshold

        if matched:
            return {
                "has_delta": True,
                "summary": f"visual_roi[{field_name}] {op} triggered (value={observed!r})",
                "facts": facts,
                "voi": 0.85,
            }
        return {
            "has_delta": False,
            "summary": f"visual_roi[{field_name}] no delta (op={op})",
            "facts": facts,
            "voi": 0.0,
        }

    return probe_fn


def make_signal_probe(*, engine: Any = None, roi_reader: Any = None,
                      session_factory: Any = None) -> Callable[[Any], dict[str, Any]]:
    """只读信号条件探针；工厂注入的临时会话在每次轮询后关闭。"""
    lock = threading.RLock()
    observed: dict[str, Any] = {}
    emitted: dict[str, str | None] = {}

    def probe(intent: Any) -> dict[str, Any]:
        result = dict(has_delta=False, summary='', facts={'read_only': True}, voi=0.0)
        try:
            predicate = _extract_predicate(intent)
            sid = predicate.get('session_id')
            if not (sid or predicate.get('pid') or predicate.get('log_paths') or predicate.get('roi_hwnd')):
                return result
            # Serialize acquisition and cache updates: concurrent identical probes emit once.
            with lock:
                if sid:
                    if engine is None:
                        return result
                    raw = engine.poll_signal_session(sid)
                else:
                    kwargs = {k: predicate[k] for k in
                              ('pid', 'log_paths', 'enable_recommended') if k in predicate}
                    if engine is not None and session_factory is None:
                        kwargs.update({k: predicate[k] for k in
                                       ('roi_hwnd', 'roi_lang', 'duration_sec') if k in predicate})
                        if 'roi' in predicate:
                            kwargs['roi'] = _parse_roi(predicate['roi'])
                        raw = engine.signal_snapshot(**kwargs)
                    else:
                        from jizaihou.signal import capture_signal_snapshot

                        if predicate.get('roi_hwnd') is not None:
                            from jizaihou.vision.signal_source import VisionRoiSignalSource

                            kwargs['extra_sources'] = (VisionRoiSignalSource(
                                predicate['roi_hwnd'], _parse_roi(predicate.get('roi')),
                                lang=predicate.get('roi_lang', ''), roi_reader=roi_reader),)
                        if session_factory is not None:
                            session = session_factory(**kwargs)
                            try:
                                raw = session.poll()
                            finally:
                                session.close()
                        else:
                            raw = capture_signal_snapshot(**kwargs, duration_sec=predicate.get('duration_sec', 0.0))
                data = raw if isinstance(raw, Mapping) else raw.to_dict()
                from jizaihou.signal import SignalSanitizer

                sanitizer = SignalSanitizer(strip_ansi=True)
                def clean(value):
                    if isinstance(value, str):
                        return sanitizer.sanitize_text(value)
                    if isinstance(value, Mapping):
                        return {clean(k): clean(v) for k, v in value.items()}
                    if isinstance(value, (tuple, list)):
                        return [clean(v) for v in value]
                    return value

                facts = clean({k: data.get(k) for k in
                              ('phase', 'quiet_ms', 'prompt_detected', 'net_waiting', 'sketch', 'top_templates')})
                facts['sketch'] = (facts.get('sketch') or '').encode('utf-8')[:512].decode('utf-8', errors='ignore')
                facts['read_only'] = True
                slots = {}
                for template in reversed(facts.get('top_templates') or ()):
                    sample = template.get('sample_slots', {})
                    if sample.get('matched', True):
                        slots.update(sample.get('named', {}))
                op = str(predicate.get('op', 'eq')).strip().lower()
                if op not in _VISUAL_TEXT_OPS:
                    return result
                field = predicate.get('watch_field')
                key = _extract_intent_key(intent, _canonical_signature(predicate), (), op)
                current = facts.get(field) if field else slots.get(predicate.get('slot_key'))
                discrete = {k: v for k, v in facts.items() if k not in ('quiet_ms', 'top_templates')}
                discrete['top_templates'] = [
                    {k: v for k, v in item.items() if k != 'last_ts_ms'}
                    for item in facts.get('top_templates') or ()]
                signature = _canonical_signature(current if field or predicate.get('slot_key') else discrete)
                had_prev = key in observed
                watched = current if field or predicate.get('slot_key') else signature
                changed = (watched != observed.get(key)) if had_prev else bool(predicate.get('emit_initial', False))
                observed[key] = watched
                aliases = {'settled': 'settled_done', 'prompt': 'blocked_yield', 'active': 'streaming'}
                def phase(value):
                    value = str(value).lower()
                    return aliases.get(value, value)
                phases = predicate.get('phases', ())
                if isinstance(phases, str):
                    phases = (phases,)
                if predicate.get('phase'):
                    phases = (*phases, predicate['phase'])
                matched = (not phases or phase(facts['phase']) in {phase(p) for p in phases})
                for name in ('prompt_detected', 'net_waiting'):
                    if predicate.get(name) is not None:
                        matched = matched and type(predicate[name]) is bool and facts[name] == predicate[name]
                matched = matched and (facts.get('quiet_ms') or 0) >= predicate.get('min_quiet_ms', 0)
                if field or predicate.get('slot_key'):
                    present = field in facts if field else predicate['slot_key'] in slots
                    matched = matched and present and (changed if op == 'changed' else
                        _compare_visual_value(op, current, predicate.get('value')))
                elif op == 'changed':
                    # Whole compact facts are the watched value when no field is specified.
                    matched = matched and changed
                if matched and signature != emitted.get(key):
                    emitted[key] = signature
                    result.update(has_delta=True, voi=0.85, summary=f"signal_phase: {facts['phase']}")
                elif not matched:
                    emitted[key] = None
                result['facts'] = facts
        except Exception:
            # Probe failures are deliberately silent; no external exception text escapes.
            pass
        return result

    return probe


class JizaiRasenPlugin:
    """Zero-dependency plugin mounting read-only `jrp_state` and `visual_roi` probes into Rasen sandboxes."""

    name = "jizaihou"
    plugin_id = "jizaihou"
    version = __version__

    def __init__(
        self,
        *,
        timeout: float = 2.0,
        client: JrpLoopbackClient | None = None,
        roi_reader: Any = None,
        grounder: Any = None,
        capture_backend: Any = None,
        engine: Any = None,
        signal_probe: Any = None,
    ) -> None:
        self._client = client if client is not None else JrpLoopbackClient(timeout=timeout)
        self._probe_fn = make_jrp_state_probe(client=self._client, timeout=timeout)
        self._visual_probe_fn = make_visual_roi_probe(
            roi_reader=roi_reader,
            grounder=grounder,
            capture_backend=capture_backend,
        )
        self._signal_probe_fn = signal_probe if signal_probe is not None else make_signal_probe(
            engine=engine, roi_reader=roi_reader)

    @property
    def probe_fn(self) -> Callable[[Any], dict[str, Any]]:
        return self._probe_fn

    @property
    def visual_probe_fn(self) -> Callable[[Any], dict[str, Any]]:
        return self._visual_probe_fn

    def attach(self, sandbox: Any) -> bool:
        """Attach read-only `jrp_state` and `visual_roi` probes to a Fuzetsu-compatible sandbox."""
        if sandbox is None or not hasattr(sandbox, "register_probe"):
            return False
        for probe_name, fn in (
            ("jrp_state", self._probe_fn),
            ("visual_roi", self._visual_probe_fn),
            ("signal_phase", self._signal_probe_fn),
        ):
            try:
                sandbox.register_probe(probe_name, fn, read_only=True)
            except TypeError:
                sandbox.register_probe(probe_name, fn)
        return True

    def register_cli(self, kernel: Any) -> None:
        """Register CLI entry point if the host exposes subparsers."""
        subparsers = getattr(kernel, "subparsers", kernel)
        if hasattr(subparsers, "add_parser"):
            subparsers.add_parser("jizai-probe", help="Jizaihou read-only JRP state probe")

    def register_hooks(self, kernel: Any) -> None:
        """Listen for `rasen.sandbox.attach` and bind the read-only `jrp_state` probe."""
        def _on_sandbox_attach(payload: Any = None) -> bool:
            sandbox = payload
            if isinstance(payload, Mapping):
                sandbox = payload.get("sandbox")
            elif payload is not None and not hasattr(payload, "register_probe"):
                sandbox = getattr(payload, "sandbox", None)
            return self.attach(sandbox)

        hook_bus = getattr(kernel, "hooks", kernel)
        if hasattr(hook_bus, "register"):
            hook_bus.register("rasen.sandbox.attach", _on_sandbox_attach)
        elif hasattr(hook_bus, "on"):
            hook_bus.on("rasen.sandbox.attach", _on_sandbox_attach)
        elif hasattr(hook_bus, "subscribe"):
            hook_bus.subscribe("rasen.sandbox.attach", _on_sandbox_attach)

    def setup(self, kernel: Any) -> None:
        self.register_hooks(kernel)
        sandbox = getattr(kernel, "sandbox", None)
        if sandbox is not None:
            self.attach(sandbox)


def create_plugin(*_args: Any, **kwargs: Any) -> JizaiRasenPlugin:
    timeout = float(kwargs.get("timeout", 2.0))
    client = kwargs.get("client")
    return JizaiRasenPlugin(
        timeout=timeout,
        client=client,
        roi_reader=kwargs.get("roi_reader"),
        grounder=kwargs.get("grounder"),
        capture_backend=kwargs.get("capture_backend"),
        engine=kwargs.get('engine'),
        signal_probe=kwargs.get('signal_probe'),
    )
