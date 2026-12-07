"""Jizaishiki (自在式) skill compiler: distills repeated traces into signed deterministic macros."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from collections import OrderedDict
import threading
from typing import Any, Mapping, Sequence
import uuid

from jizaihou.core.contracts import (
    ActionIntent,
    ActionReceipt,
    ChannelTier,
    CompiledJizaishiki,
)
from jizaihou.core.storage import JizaiSQLiteHub

_DEFAULT_HMAC_KEY = b"jizaihou-local-jizaishiki-hmac-v1"


def _canonical_json(data: Any) -> bytes:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


_EXACT_PLACEHOLDER_RE = re.compile(r"^\$\{([A-Za-z0-9_.-]+)\}$")
_INLINE_PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z0-9_.-]+)\}")


def find_unresolved_placeholders(value: Any) -> list[str]:
    if isinstance(value, str):
        return re.findall(r"\$\{[^}]*\}?", value)
    if isinstance(value, Mapping):
        return [p for k, v in value.items() for item in (k, v) for p in find_unresolved_placeholders(item)]
    if isinstance(value, (list, tuple)):
        return [p for item in value for p in find_unresolved_placeholders(item)]
    return []


_MISSING_REPLAY_MARKERS = ("[REDACTED]", "[REDACTED_TOKEN]", "***REDACTED***", "__binary_summary__")


def _has_missing_replay_value(value: Any) -> bool:
    if isinstance(value, str):
        return any(marker in value for marker in _MISSING_REPLAY_MARKERS)
    if isinstance(value, Mapping):
        if value.get("__bytes__") is True:
            return True
        return any(_has_missing_replay_value(k) or _has_missing_replay_value(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(_has_missing_replay_value(item) for item in value)
    return False


def validate_trigger_pattern(pattern: str) -> None:
    from re import _parser

    if not isinstance(pattern, str) or not pattern.strip() or len(pattern) > 256:
        raise ValueError("trigger_pattern must contain 1..256 characters")
    try:
        re.compile(pattern)
    except (re.error, OverflowError) as exc:
        raise ValueError("invalid trigger_pattern") from exc

    def check(nodes, repeated=False):
        for op, arg in nodes:
            if op in (_parser.MAX_REPEAT, _parser.MIN_REPEAT, _parser.POSSESSIVE_REPEAT):
                if repeated:
                    raise ValueError("nested trigger quantifiers are forbidden")
                check(arg[2], True)
            elif op in (_parser.SUBPATTERN, _parser.ASSERT, _parser.ASSERT_NOT):
                check(arg[-1], repeated)
            elif op == _parser.ATOMIC_GROUP:
                check(arg, repeated)
            elif op == _parser.BRANCH:
                for branch in arg[1]:
                    check(branch, repeated)
            elif op == _parser.GROUPREF_EXISTS:
                for branch in arg[1:]:
                    check(branch or (), repeated)
    check(_parser.parse(pattern, 0))


def render_step_params(template: Any, context: Mapping[str, Any], *, strict: bool = False) -> Any:
    """Safely render `${param}` placeholders without eval.

    - Exact string `"${k}"` preserves the native type of `context[k]`.
    - Embedded `${k}` inside a larger string performs string substitution.
    - Dicts, lists, and tuples are rendered recursively.
    """
    if isinstance(template, str):
        exact = _EXACT_PLACEHOLDER_RE.match(template)
        if exact is not None:
            key = exact.group(1)
            if key in context:
                value = context[key]
                if strict and find_unresolved_placeholders(value):
                    raise ValueError("unresolved_template_placeholder")
                return value
            if strict:
                raise ValueError("unresolved_template_placeholder")
            return template

        def _replace(match: re.Match[str]) -> str:
            key = match.group(1)
            if key in context:
                return str(context[key])
            return match.group(0)

        value = _INLINE_PLACEHOLDER_RE.sub(_replace, template)
        if strict and find_unresolved_placeholders(value):
            raise ValueError("unresolved_template_placeholder")
        return value

    if isinstance(template, Mapping):
        if strict and find_unresolved_placeholders(tuple(template)):
            raise ValueError("unresolved_template_placeholder")
        return {k: render_step_params(v, context, strict=strict) for k, v in template.items()}
    if isinstance(template, list):
        return [render_step_params(v, context, strict=strict) for v in template]
    if isinstance(template, tuple):
        return tuple(render_step_params(v, context, strict=strict) for v in template)
    return template


class JizaishikiCompiler:
    """Compile reusable macros with HMAC integrity seals.

    The public default is integrity_only, with no author authentication. Supply
    hmac_secret (or legacy secret_key), or JIZAIHOU_MACRO_HMAC_SECRET, to authenticate
    with a shared secret. Explicit keys override the environment; strict mode
    rejects the public default. Keep custom keys private and persistent for replay.
    """

    def __init__(
        self,
        hub: JizaiSQLiteHub,
        secret_key: bytes | str | None = None,
        *,
        max_consecutive_failures: int = 3,
        hmac_secret: bytes | str | None = None,
        require_custom_secret: bool = False,
    ) -> None:
        self._hub = hub
        if secret_key is not None and hmac_secret is not None:
            raise ValueError("Specify either secret_key or hmac_secret")
        key = hmac_secret if hmac_secret is not None else secret_key
        if key is None:
            key = os.environ.get("JIZAIHOU_MACRO_HMAC_SECRET")
        if key is not None and not isinstance(key, (bytes, str)):
            raise TypeError("HMAC secret must be bytes or str")
        if key is None:
            self._key = _DEFAULT_HMAC_KEY
        else:
            self._key = key.encode("utf-8") if isinstance(key, str) else key
            if not self._key:
                raise ValueError("HMAC secret must not be empty")
        if require_custom_secret and self.signature_mode == "integrity_only":
            raise ValueError("A custom HMAC secret is required")
        self._max_consecutive_failures = max(1, int(max_consecutive_failures))
        self._regex_cache: OrderedDict[str, re.Pattern[str]] = OrderedDict()
        self._regex_lock = threading.RLock()

    @property
    def signature_mode(self) -> str:
        return "integrity_only" if self._key == _DEFAULT_HMAC_KEY else "authenticated"

    def sign_steps(
        self,
        *,
        name: str,
        domain: str,
        trigger_pattern: str,
        steps: Sequence[Mapping[str, Any]],
        input_schema: Mapping[str, Any],
    ) -> str:
        payload = {
            "name": name,
            "domain": domain,
            "trigger_pattern": trigger_pattern,
            "steps": list(steps),
            "input_schema": dict(input_schema),
        }
        return hmac.new(self._key, _canonical_json(payload), hashlib.sha256).hexdigest()

    def verify_signature(self, skill: CompiledJizaishiki, *, require_custom_secret: bool = False) -> bool:
        """Verify the seal; strict verification also rejects the public default key."""
        if require_custom_secret and self.signature_mode == "integrity_only":
            return False
        expected = self.sign_steps(
            name=skill.name,
            domain=skill.domain,
            trigger_pattern=skill.trigger_pattern,
            steps=skill.steps,
            input_schema=skill.input_schema,
        )
        return hmac.compare_digest(skill.seal_hmac, expected)

    def is_suspended(self, skill_id: str) -> bool:
        return bool(self._hub.get_skill_runtime_state(skill_id)["suspended"])

    def compile_action_macro(
        self,
        name: str,
        domain: str,
        trigger_pattern: str,
        intents: Sequence[ActionIntent | Mapping[str, Any]],
        input_schema: Mapping[str, Any] | None = None,
        *, stage_candidate: bool = False,
    ) -> CompiledJizaishiki:
        if not intents:
            raise ValueError("Cannot compile an action macro from empty intents")

        compiled_steps: list[dict[str, Any]] = []
        for item in intents:
            if isinstance(item, ActionIntent):
                compiled_steps.append(
                    {
                        "domain": item.domain,
                        "operation": item.operation,
                        "target": item.target,
                        "params": dict(item.params),
                    }
                )
            elif isinstance(item, Mapping):
                operation = str(item.get("operation", "")).strip()
                if not operation:
                    raise ValueError("Action macro step requires a non-empty 'operation'")
                raw_params = item.get("params", {})
                if not isinstance(raw_params, Mapping):
                    raise ValueError("Action macro step 'params' must be a mapping")
                compiled_steps.append(
                    {
                        "domain": str(item.get("domain") or domain),
                        "operation": operation,
                        "target": str(item.get("target", "")),
                        "params": dict(raw_params),
                    }
                )
            else:
                raise TypeError("Action macro intents must be ActionIntent or Mapping")

        return self.compile_from_trace(
            name=name,
            domain=domain,
            trigger_pattern=trigger_pattern,
            receipts=(),
            input_schema=input_schema,
            steps_override=compiled_steps,
            stage_candidate=stage_candidate,
        )

    def compile_from_trace(
        self,
        name: str,
        domain: str,
        trigger_pattern: str,
        receipts: Sequence[ActionReceipt],
        input_schema: Mapping[str, Any] | None = None,
        *,
        steps_override: Sequence[Mapping[str, Any]] | None = None,
        stage_candidate: bool | None = None,
    ) -> CompiledJizaishiki:
        if not receipts and not steps_override:
            raise ValueError("Cannot compile a skill from an empty trace")

        if steps_override is not None:
            compiled_steps = tuple(dict(s) for s in steps_override)
        else:
            ok_receipts = [r for r in receipts if r.ok]
            if not ok_receipts:
                raise ValueError("Cannot compile a skill with zero successful receipts")
            compiled_steps = []
            for receipt in ok_receipts:
                rows = self._hub.list_receipts(intent_id=receipt.intent_id, limit=10)
                if len(rows) != 1 or rows[0]["receipt"].ok is not True:
                    raise ValueError("trace receipt is missing or ambiguous")
                intent = rows[0]["intent"]
                replay = {"domain": intent.domain, "operation": intent.operation,
                          "target": intent.target, "params": dict(intent.params)}
                if _has_missing_replay_value((intent.target, intent.params)):
                    raise ValueError(f"missing_replay_parameter: {receipt.intent_id}")
                compiled_steps.append(replay)
            compiled_steps = tuple(compiled_steps)

        schema = dict(input_schema or {})
        sig = self.sign_steps(
            name=name,
            domain=domain,
            trigger_pattern=trigger_pattern,
            steps=compiled_steps,
            input_schema=schema,
        )
        skill = CompiledJizaishiki(
            skill_id=f"jizai-{uuid.uuid4().hex[:12]}",
            name=name,
            domain=domain,
            trigger_pattern=trigger_pattern,
            tier=ChannelTier.TIER_0_PROGRAMMATIC,
            steps=compiled_steps,
            input_schema=schema,
            seal_hmac=sig,
        )
        if stage_candidate is True or (steps_override is None and stage_candidate is None):
            from .staging import CandidateStagingGate

            CandidateStagingGate(self._hub, policy_gate=None, compiler=self).stage_skill(
                skill, source_kind="trace_compiler" if steps_override is None else "macro_compiler")
        else:
            self._hub.save_skill(skill)
        return skill

    def list_skills(self, *, include_suspended: bool = True) -> list[CompiledJizaishiki]:
        all_skills = list(self._hub.list_skills())
        if include_suspended:
            return all_skills
        return [s for s in all_skills if not self.is_suspended(s.skill_id)]

    def disable_skill(self, skill_id: str) -> CompiledJizaishiki | None:
        skill = self._hub.get_skill(skill_id)
        if skill is None:
            return None
        self._hub.set_skill_enabled(skill_id, enabled=False)
        return skill

    def enable_skill(self, skill_id: str) -> CompiledJizaishiki | None:
        skill = self._hub.get_skill(skill_id)
        if skill is None:
            return None
        self._hub.set_skill_enabled(skill_id, enabled=True)
        return skill

    def match_skill(self, intent: ActionIntent) -> CompiledJizaishiki | None:
        candidates = self._hub.list_skills(domain=intent.domain)
        probe_text = f"{intent.domain}:{intent.operation}:{intent.target}"
        for skill in candidates:
            if self.is_suspended(skill.skill_id):
                continue
            if not self.verify_signature(skill):
                continue
            try:
                with self._regex_lock:
                    pattern = self._regex_cache.get(skill.trigger_pattern)
                    if pattern is None:
                        validate_trigger_pattern(skill.trigger_pattern)
                        pattern = re.compile(skill.trigger_pattern, re.IGNORECASE)
                        self._regex_cache[skill.trigger_pattern] = pattern
                        if len(self._regex_cache) > 256:
                            self._regex_cache.popitem(last=False)
                    self._regex_cache.move_to_end(skill.trigger_pattern)
                if pattern.search(probe_text):
                    return skill
            except (re.error, ValueError):
                continue
        return None

    def record_outcome(
        self,
        skill_id: str,
        ok: bool,
        *,
        error: str = "",
    ) -> dict[str, Any] | None:
        skill = self._hub.get_skill(skill_id)
        if skill is None:
            return None

        updated = self._hub.record_skill_outcome(
            skill_id, ok, max_consecutive_failures=self._max_consecutive_failures, error=error,
        )
        return {
            "skill_id": skill_id,
            "ok": ok,
            "consecutive_failures": updated["consecutive_failures"],
            "total_runs": updated["total_runs"],
            "last_error": updated["last_error"],
            "status": "suspended" if updated["suspended"] else "active",
        }
