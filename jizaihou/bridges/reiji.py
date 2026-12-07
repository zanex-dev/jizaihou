"""Zero-coupled memory-kernel bridge for jizaihou cross-session playbooks."""

from __future__ import annotations

import inspect
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from jizaihou import __version__
from jizaihou.engine import JizaiEngine

_PLAYBOOK_DOMAIN = "proj"


def _sanitize_observation(value: Any) -> Any:
    """Clean bridge observations before they enter memory or copilot context."""
    from jizaihou.signal.sanitizer import SignalSanitizer

    credential = r"(?:api[_-]?key|(?:access[_-]?|auth[_-]?|refresh[_-]?)?token|password|secret)"
    secrets: list[str] = []
    def collect(item):
        if isinstance(item, Mapping):
            for key, val in item.items():
                if re.search(credential + r"$", str(key), re.I) and isinstance(val, str):
                    secrets.append(val)
                collect(val)
        elif isinstance(item, (tuple, list)):
            for val in item:
                collect(val)
    collect(value)
    sanitizer = SignalSanitizer(extra_secrets=secrets, strip_ansi=True)

    def clean(item):
        if isinstance(item, Mapping):
            return {clean(str(k)): "[REDACTED]" if re.search(credential + r"$", str(k), re.I)
                    else clean(v) for k, v in item.items()}
        if isinstance(item, (tuple, list)):
            return [clean(v) for v in item]
        if item is None or isinstance(item, (bool, int, float)):
            return item
        text = sanitizer.sanitize_text(str(item))
        text = re.sub(r"(?i)(\b" + credential + r'''\b["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}]+)''',
                      r"\1[REDACTED]", text)
        return re.sub(r'''(?<![\w:/])(?:[A-Za-z]:[\\/]|\\\\|/)[^\s"'<>;,}]*''', "[PATH]", text)
    return clean(value)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _invoke_duck(fn: Any, candidate_kwargs: dict[str, Any], positional_fallback: tuple[Any, ...]) -> Any:
    """Call a duck-typed method, filtering kwargs to its accepted parameters."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(*positional_fallback)

    params = sig.parameters
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if has_var_kw:
        return fn(**candidate_kwargs)

    accepted = {k: v for k, v in candidate_kwargs.items() if k in params}
    if accepted:
        return fn(**accepted)
    return fn(*positional_fallback)


def _normalize_recalled_item(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        return dict(item)
    if hasattr(item, "to_dict") and callable(item.to_dict):
        return dict(item.to_dict())
    return {"content": str(item)}


class JizaiReijiPlugin:
    """Duck-typed memory bridge for persisting app playbooks and skill circuit-breaks."""

    name = "jizaihou"
    plugin_id = "jizaihou"
    version = __version__

    def __init__(
        self,
        *,
        home: str | Path | None = None,
        memory_engine: Any = None,
    ) -> None:
        self._engine = JizaiEngine(home=home)
        self._memory_engine = memory_engine
        self._fallback_records: list[dict[str, Any]] = []

    @property
    def engine(self) -> JizaiEngine:
        return self._engine

    @property
    def fallback_records(self) -> list[dict[str, Any]]:
        return list(self._fallback_records)

    def register_cli(self, kernel: Any) -> bool:
        if kernel is not None and hasattr(kernel, "register_cli"):
            kernel.register_cli(
                "jizai",
                self._handle_cli,
                help_text="Jizaihou cross-session playbook and status commands",
            )
            return True
        return False

    def register_hooks(self, kernel: Any) -> list[str]:
        registered: list[str] = []
        if kernel is None:
            return registered

        handlers = (
            ("jizai.playbook.updated", self._on_playbook_updated),
            ("jizai.skill.suspended", self._on_skill_suspended),
        )
        for event_name, handler in handlers:
            try:
                if hasattr(kernel, "register_hook"):
                    kernel.register_hook(event_name, handler)
                    registered.append(event_name)
                elif hasattr(kernel, "register"):
                    kernel.register(event_name, handler)
                    registered.append(event_name)
                elif hasattr(kernel, "on"):
                    kernel.on(event_name, handler)
                    registered.append(event_name)
            except Exception:
                continue
        return registered

    def register_tools(self, kernel: Any = None) -> list[Any]:
        return []

    def _handle_cli(self, args: Any = None) -> dict[str, Any]:
        tokens: list[str] = []
        if isinstance(args, str):
            tokens = args.split()
        elif isinstance(args, Sequence):
            tokens = [str(x) for x in args]

        if tokens and tokens[0] == "recall" and len(tokens) >= 2:
            app_name = tokens[1]
            return {
                "ok": True,
                "command": "recall",
                "app_name": app_name,
                "records": self.recall_app_playbook(None, app_name=app_name),
            }
        return {
            "ok": True,
            "command": "status",
            "plugin": self.name,
            "version": self.version,
            "status": self._engine.status(),
        }

    def _on_playbook_updated(self, payload: Any = None) -> dict[str, Any]:
        try:
            data = dict(payload) if isinstance(payload, dict) else {}
            app_name = str(data.get("app_name") or "unknown")
            return self.record_app_playbook(
                data.get("target"),
                app_name=app_name,
                addresses=tuple(data.get("addresses") or ()),
                commands=tuple(data.get("commands") or ()),
                jct_sha256=str(data.get("jct_sha256") or ""),
                supersede_card_id=str(data.get("supersede_card_id") or ""),
            )
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _on_skill_suspended(self, payload: Any = None) -> dict[str, Any]:
        try:
            data = dict(payload) if isinstance(payload, dict) else {}
            return self.record_skill_circuit_break(
                data.get("target"),
                skill_id=str(data.get("skill_id") or "unknown"),
                skill_name=str(data.get("skill_name") or ""),
                error=str(data.get("error") or ""),
            )
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _resolve_target(self, target: Any) -> Any:
        return target if target is not None else self._memory_engine

    def _persist_record(self, target: Any, record: dict[str, Any]) -> str:
        record.update(_sanitize_observation(record))
        record["source"] = "untrusted_external"
        record["summary"] = "[untrusted external observation] " + record["summary"]
        mem = self._resolve_target(target)
        if mem is not None and hasattr(mem, "append_turn"):
            _invoke_duck(
                mem.append_turn,
                {
                    "role": "user",
                    "text": record["summary"],
                    "content": record["summary"],
                    "domain": record["domain"],
                    "tags": tuple(record["tags"]),
                    "metadata": record,
                    "supersede_card_id": record.get("supersede_card_id", ""),
                },
                (record["summary"],),
            )
            return "append_turn"
        if isinstance(mem, list):
            mem.append(record)
            return "list"
        self._fallback_records.append(record)
        return "fallback"

    def record_app_playbook(
        self,
        target: Any,
        *,
        app_name: str,
        addresses: Sequence[Any] = (),
        commands: Sequence[Any] = (),
        jct_sha256: str = "",
        supersede_card_id: str = "",
    ) -> dict[str, Any]:
        addr_list = list(addresses)
        cmd_list = list(commands)
        tags = ("jizaihou", f"app:{app_name}")
        summary = (
            f"[jizaihou:playbook] app={app_name} "
            f"addresses={len(addr_list)} commands={len(cmd_list)}"
            + (f" jct={jct_sha256}" if jct_sha256 else "")
            + (f" supersedes={supersede_card_id}" if supersede_card_id else "")
        )
        record: dict[str, Any] = {
            "kind": "app_playbook",
            "app_name": app_name,
            "domain": _PLAYBOOK_DOMAIN,
            "tags": list(tags),
            "addresses": addr_list,
            "commands": cmd_list,
            "jct_sha256": str(jct_sha256),
            "supersede_card_id": str(supersede_card_id),
            "summary": summary,
            "recorded_at": _utc_now_iso(),
        }
        backend = self._persist_record(target, record)
        return {"ok": True, "backend": backend, **record}

    def record_skill_circuit_break(
        self,
        target: Any,
        *,
        skill_id: str,
        skill_name: str,
        error: str,
    ) -> dict[str, Any]:
        tags = ("jizaihou", f"skill:{skill_id}", "circuit_break")
        summary = (
            f"[jizaihou:circuit_break] skill={skill_id} ({skill_name}) error={error}"
        )
        record: dict[str, Any] = {
            "kind": "skill_circuit_break",
            "skill_id": skill_id,
            "skill_name": skill_name,
            "error": str(error),
            "domain": _PLAYBOOK_DOMAIN,
            "tags": list(tags),
            "summary": summary,
            "recorded_at": _utc_now_iso(),
        }
        backend = self._persist_record(target, record)
        return {"ok": True, "backend": backend, **record}

    def recall_app_playbook(
        self,
        target: Any,
        *,
        app_name: str,
        top_k: int = 3,
    ) -> list[dict[str, Any]]:
        limit = max(1, int(top_k))
        tags = ("jizaihou", f"app:{app_name}")
        query = f"jizaihou app:{app_name} playbook"
        mem = self._resolve_target(target)

        if mem is not None and hasattr(mem, "hybrid_recall"):
            raw = _invoke_duck(
                mem.hybrid_recall,
                {
                    "query": query,
                    "domain": _PLAYBOOK_DOMAIN,
                    "tags": tags,
                    "top_k": limit,
                    "limit": limit,
                },
                (query,),
            )
            return [_normalize_recalled_item(item) for item in list(raw or [])[:limit]]

        if mem is not None and hasattr(mem, "recall_cards"):
            raw = _invoke_duck(
                mem.recall_cards,
                {
                    "query": query,
                    "domain": _PLAYBOOK_DOMAIN,
                    "tags": tags,
                    "top_k": limit,
                    "limit": limit,
                },
                (query,),
            )
            return [_normalize_recalled_item(item) for item in list(raw or [])[:limit]]

        pool = mem if isinstance(mem, list) else self._fallback_records
        app_tag = f"app:{app_name}"
        matched = [
            dict(item)
            for item in reversed(pool)
            if isinstance(item, dict)
            and (
                item.get("app_name") == app_name
                or app_tag in (item.get("tags") or ())
            )
        ]
        return matched[:limit]

    def close(self) -> None:
        self._engine.close()


def create_plugin(*_args: Any, **kwargs: Any) -> JizaiReijiPlugin:
    return JizaiReijiPlugin(**kwargs)
