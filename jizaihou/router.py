"""Four-tier cost-gated waterfall router and post-condition verifier."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
import time
from typing import Any

from jizaihou.channels.base import ChannelDriver, UnsupportedChannelError
from jizaihou.compiler.weaver import JizaishikiCompiler, render_step_params, find_unresolved_placeholders
from jizaihou.core.contracts import (
    ActionIntent,
    ActionReceipt,
    ChannelTier,
    tier_rank,
    execution_outcome_meta,
)
from jizaihou.security.taint_gate import (
    AuditChainLedger,
    CapabilityScope,
    TaintPolicyGate,
)

_SAFETY_REASONS = (
    "readonly_reject", "auth_failed", "permission_denied",
    "unsafe_password_control", "readonly_control",
    "disabled_control", "invalid_window",
)


def _resolve_field_path(root: Any, field_path: str) -> tuple[bool, Any]:
    """Resolve a dotted attribute/mapping path on an ActionReceipt or nested mapping."""
    current = root
    for part in field_path.split("."):
        if not part:
            return False, None
        if isinstance(current, Mapping):
            if part not in current:
                return False, None
            current = current[part]
        elif hasattr(current, part):
            current = getattr(current, part)
        else:
            return False, None
    return True, current


class PostConditionVerifier:
    """Computes post-execution verification diff metadata and evaluates expect assertions."""

    def __init__(
        self,
        probes: Mapping[str, Callable[..., tuple[bool, dict[str, Any]]]] | None = None,
    ) -> None:
        self._probes: dict[str, Callable[..., tuple[bool, dict[str, Any]]]] = {}
        if probes is not None:
            for kind, fn in probes.items():
                self.register_probe(kind, fn)

    def register_probe(
        self,
        kind: str,
        fn: Callable[..., tuple[bool, dict[str, Any]]],
    ) -> None:
        """Register a custom post-condition probe handler by kind."""
        if not isinstance(kind, str) or not kind.strip():
            raise ValueError("probe kind must be a non-empty string")
        if not callable(fn):
            raise TypeError("probe handler must be callable")
        self._probes[kind.strip()] = fn

    def _evaluate_expect(
        self,
        expect: Mapping[str, Any],
        intent: ActionIntent,
        receipt: ActionReceipt,
    ) -> tuple[bool, dict[str, Any]]:
        kind = str(expect.get("kind", "")).strip()
        if not kind:
            return False, {"error": "expect.kind must be a non-empty string"}

        if kind == "output_equals":
            expected = expect["value"] if "value" in expect else expect.get("expected")
            passed = receipt.output == expected
            return passed, {"expected": expected, "actual": receipt.output}

        if kind == "receipt_field":
            field_name = str(expect.get("field", "")).strip()
            if not field_name:
                return False, {"error": "receipt_field expect requires a non-empty 'field'"}
            found, actual = _resolve_field_path(receipt, field_name)
            if not found:
                return False, {"field": field_name, "error": f"Field {field_name!r} not found"}
            if "contains" in expect:
                needle = expect["contains"]
                try:
                    passed = needle in actual
                except TypeError:
                    passed = False
                return passed, {"field": field_name, "contains": needle, "actual": actual}
            expected = expect["value"] if "value" in expect else expect.get("expected")
            passed = actual == expected
            return passed, {"field": field_name, "expected": expected, "actual": actual}

        probe_fn = self._probes.get(kind)
        if probe_fn is None:
            return False, {"error": f"Unknown expect probe kind: {kind!r}"}

        try:
            result = probe_fn(intent, receipt, expect)
        except Exception as exc:  # noqa: BLE001
            return False, {"error": str(exc)}

        if not isinstance(result, tuple) or len(result) != 2:
            return False, {"error": f"Probe {kind!r} must return (bool, dict)"}
        passed_raw, detail_raw = result
        detail = dict(detail_raw) if isinstance(detail_raw, Mapping) else {"detail": detail_raw}
        return bool(passed_raw), detail

    def verify(self, intent: ActionIntent, receipt: ActionReceipt) -> dict[str, Any]:
        diff = dict(receipt.post_diff) if receipt.post_diff else {}
        diff.setdefault("operation", intent.operation)
        diff.setdefault("domain", intent.domain)
        if receipt.channel_used is not None:
            diff.setdefault("channel", receipt.channel_used.value)

        expect = intent.params.get("expect")
        if not isinstance(expect, Mapping) or not expect:
            diff.setdefault("verified", receipt.ok)
            return diff

        kind = str(expect.get("kind", "")).strip()
        diff["expect_kind"] = kind
        if not receipt.ok:
            diff["verified"] = False
            diff["expect_reason"] = receipt.error or "Execution failed before post-condition check"
            return diff

        passed, detail = self._evaluate_expect(expect, intent, receipt)
        diff["verified"] = bool(passed)
        diff["expect_detail"] = detail
        if not passed:
            diff["expect_reason"] = str(
                detail.get("error")
                or detail.get("reason")
                or f"Post-condition {kind!r} failed"
            )
        return diff


class ChannelWaterfallRouter:
    """Routes ActionIntent from Tier 0 -> Tier 1 -> Tier 2 -> Tier 3 with policy gating."""

    def __init__(
        self,
        drivers: Sequence[ChannelDriver],
        *,
        policy_gate: TaintPolicyGate | None = None,
        audit_ledger: AuditChainLedger | None = None,
        compiler: JizaishikiCompiler | None = None,
        verifier: PostConditionVerifier | None = None,
    ) -> None:
        self.set_drivers(drivers)
        self._policy_gate = policy_gate or TaintPolicyGate()
        self._audit_ledger = audit_ledger
        self._compiler = compiler
        self._verifier = verifier or PostConditionVerifier()

    @property
    def drivers(self) -> tuple[ChannelDriver, ...]:
        return tuple(self._drivers)

    def set_drivers(self, drivers: Sequence[ChannelDriver]) -> None:
        self._drivers = tuple(sorted(drivers, key=lambda d: tier_rank(d.tier)))

    @property
    def policy_gate(self) -> TaintPolicyGate:
        return self._policy_gate

    @policy_gate.setter
    def policy_gate(self, value: TaintPolicyGate) -> None:
        self._policy_gate = value

    @property
    def compiler(self) -> JizaishikiCompiler | None:
        return self._compiler

    @compiler.setter
    def compiler(self, value: JizaishikiCompiler | None) -> None:
        self._compiler = value

    def _audit(self, action: str, payload: Mapping[str, Any]) -> None:
        if self._audit_ledger is not None:
            self._audit_ledger.append(action, dict(payload))

    def route(
        self,
        intent: ActionIntent,
        *,
        scope: CapabilityScope | None = None,
        _bypass_compiler: bool = False,
    ) -> ActionReceipt:
        t0 = time.perf_counter()
        active_scope = scope or CapabilityScope()
        verdict = self._policy_gate.evaluate(intent, active_scope)
        if not verdict.allowed:
            receipt = ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=None,
                approval_tier=verdict.tier,
                pre_guard_passed=False,
                error=verdict.reason,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )
            self._audit(
                "policy_blocked",
                {
                    "intent_id": intent.intent_id,
                    "operation": intent.operation,
                    "approval_tier": verdict.tier.value,
                    "reason": verdict.reason,
                },
            )
            return receipt

        # Check compiled Jizaishiki skill fast-path
        if self._compiler is not None and not _bypass_compiler:
            matched = self._compiler.match_skill(intent)
            if matched is not None:
                is_action_macro = bool(matched.steps) and all(
                    isinstance(step, Mapping)
                    and isinstance(step.get("operation"), str)
                    and bool(step["operation"].strip())
                    for step in matched.steps
                )
                if is_action_macro:
                    rendered_steps, reason_code = [], "invalid_macro_params"
                    try:
                        schema = matched.input_schema
                        required = schema.get("required", ())
                        if not isinstance(required, (list, tuple)) or any(not isinstance(k, str) or k not in intent.params for k in required):
                            raise ValueError("missing or invalid required macro parameters")
                        types = {"string": str, "object": Mapping, "array": (list, tuple),
                                 "integer": int, "number": (int, float), "boolean": bool, "null": type(None)}
                        for key, spec in schema.get("properties", {}).items():
                            if key in intent.params:
                                value, kind = intent.params[key], spec.get("type")
                                if kind is not None and (kind not in types or not isinstance(value, types[kind])
                                        or (kind in ("integer", "number") and isinstance(value, bool))):
                                    raise ValueError(f"invalid macro parameter: {key}")
                                if "enum" in spec and value not in spec["enum"]:
                                    raise ValueError(f"invalid macro parameter: {key}")
                        for step in matched.steps:
                            rendered = render_step_params({"domain": step.get("domain", intent.domain),
                                "operation": step["operation"], "target": step.get("target", intent.target),
                                "params": step.get("params", {})}, intent.params)
                            if find_unresolved_placeholders(rendered):
                                reason_code = "unresolved_template_placeholder"
                                raise ValueError(reason_code)
                            if (not all(isinstance(rendered[k], str) and rendered[k].strip() for k in ("domain", "operation"))
                                    or not isinstance(rendered["target"], str) or not isinstance(rendered["params"], Mapping)):
                                raise ValueError("invalid macro step parameters")
                            rendered_steps.append(rendered)
                    except (ValueError, TypeError, AttributeError) as exc:
                        self._compiler.record_outcome(matched.skill_id, False, error=str(exc))
                        return ActionReceipt(intent.intent_id, False, approval_tier=verdict.tier,
                            post_diff={"reason_code": reason_code, "verified": False}, error=str(exc))
                    replayed_steps: list[dict[str, Any]] = []
                    for idx, step in enumerate(rendered_steps):
                        rendered_domain, rendered_operation = step["domain"], step["operation"]
                        rendered_target, rendered_params = step["target"], step["params"]

                        sub_intent = ActionIntent(
                            intent_id=f"{intent.intent_id}:step-{idx}",
                            domain=rendered_domain,
                            operation=rendered_operation,
                            target=rendered_target,
                            params=rendered_params,
                            preferred_tier=intent.preferred_tier,
                            max_tier=intent.max_tier,
                            origin_trust=intent.origin_trust,
                            taint_tags=intent.taint_tags,
                        )
                        sub_receipt = self.route(
                            sub_intent,
                            scope=active_scope,
                            _bypass_compiler=True,
                        )
                        replayed_steps.append(
                            {
                                "step_index": idx,
                                "intent_id": sub_intent.intent_id,
                                "domain": rendered_domain,
                                "operation": rendered_operation,
                                "target": rendered_target,
                                "ok": sub_receipt.ok,
                                "channel_used": (
                                    sub_receipt.channel_used.value
                                    if sub_receipt.channel_used
                                    else None
                                ),
                                "output": sub_receipt.output,
                                "error": sub_receipt.error,
                            }
                        )
                        if not sub_receipt.ok:
                            self._compiler.record_outcome(
                                matched.skill_id,
                                False,
                                error=sub_receipt.error or f"Macro step {idx} failed",
                            )
                            sub_post_diff = (
                                sub_receipt.post_diff
                                if isinstance(sub_receipt.post_diff, Mapping)
                                else {}
                            )
                            sub_output = (
                                sub_receipt.output
                                if isinstance(sub_receipt.output, Mapping)
                                else {}
                            )
                            failed_post_diff = {
                                "verified": False,
                                "compiled_fast_path": True,
                                "replayed_macro": True,
                                "skill_id": matched.skill_id,
                                "failed_step_index": idx,
                            }
                            for meta_key in (
                                "execution_state",
                                "retryable",
                                "fallback_allowed",
                                "reason_code",
                            ):
                                if meta_key in sub_post_diff:
                                    failed_post_diff[meta_key] = sub_post_diff[meta_key]
                                elif meta_key in sub_output:
                                    failed_post_diff[meta_key] = sub_output[meta_key]
                            failed_receipt = ActionReceipt(
                                intent_id=intent.intent_id,
                                ok=False,
                                channel_used=(
                                    sub_receipt.channel_used
                                    or ChannelTier.TIER_0_PROGRAMMATIC
                                ),
                                approval_tier=sub_receipt.approval_tier,
                                pre_guard_passed=sub_receipt.pre_guard_passed,
                                output={
                                    "compiled_skill_id": matched.skill_id,
                                    "skill_name": matched.name,
                                    "replayed_steps": replayed_steps,
                                },
                                post_diff=failed_post_diff,
                                error=sub_receipt.error or f"Macro step {idx} failed",
                                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                            )
                            self._audit(
                                "skill_executed",
                                {
                                    "intent_id": intent.intent_id,
                                    "skill_id": matched.skill_id,
                                    "ok": False,
                                    "replayed_macro": True,
                                    "failed_step_index": idx,
                                    "error": failed_receipt.error,
                                },
                            )
                            return failed_receipt

                    receipt = ActionReceipt(
                        intent_id=intent.intent_id,
                        ok=True,
                        channel_used=ChannelTier.TIER_0_PROGRAMMATIC,
                        approval_tier=verdict.tier,
                        pre_guard_passed=True,
                        output={
                            "compiled_skill_id": matched.skill_id,
                            "skill_name": matched.name,
                            "steps": list(matched.steps),
                            "replayed_steps": replayed_steps,
                        },
                        post_diff={
                            "verified": True,
                            "compiled_fast_path": True,
                            "replayed_macro": True,
                            "skill_id": matched.skill_id,
                            "replayed_count": len(replayed_steps),
                        },
                        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                    expect = intent.params.get('expect')
                    if isinstance(expect, Mapping) and expect:
                        post_diff = self._verifier.verify(intent, receipt)
                        verified = bool(post_diff.get('verified', True))
                        receipt = replace(receipt, post_diff=post_diff, ok=verified,
                                          error=None if verified else post_diff.get('expect_reason') or 'Post-condition verification failed')
                    self._compiler.record_outcome(matched.skill_id, receipt.ok, error=receipt.error or '')
                    self._audit(
                        "skill_executed",
                        {
                            "intent_id": intent.intent_id,
                            "skill_id": matched.skill_id,
                            "ok": receipt.ok,
                            "replayed_macro": True,
                            "replayed_count": len(replayed_steps),
                        },
                    )
                    return receipt

        min_rank = tier_rank(intent.preferred_tier)
        max_rank = min(tier_rank(intent.max_tier), tier_rank(active_scope.max_tier))

        raw_expect = intent.params.get("expect")
        has_expect = isinstance(raw_expect, Mapping) and bool(raw_expect)
        retries = max(0, int(raw_expect.get("retries", 0))) if has_expect else 0
        fallback_on_fail = (
            bool(raw_expect.get("fallback_on_fail", True)) if has_expect else False
        )

        last_error = f"No driver available for {intent.operation!r} within allowed tiers"
        last_failed_receipt: ActionReceipt | None = None
        visual_operation: str | None = None
        for driver in self._drivers:
            d_rank = tier_rank(driver.tier)
            if d_rank < min_rank or d_rank > max_rank:
                continue
            driver_intent = replace(intent, operation=visual_operation) if (
                visual_operation is not None and driver.tier == ChannelTier.TIER_3_VISUAL_GUI
            ) else intent
            if not driver.supports(driver_intent):
                continue

            max_attempts = 1 + retries if has_expect else 1
            for attempt in range(max_attempts):
                try:
                    raw_receipt = driver.execute(driver_intent)
                except UnsupportedChannelError as exc:
                    last_error = str(exc)
                    if (exc.fallback_allowed is False or exc.execution_state == "outcome_unknown"
                        or exc.reason_code in _SAFETY_REASONS
                        or (ChannelTier.TIER_2_SEMANTIC_AX in (driver.tier, exc.tier) and intent.operation == "set_value")):
                        failed = ActionReceipt(
                            intent_id=intent.intent_id, ok=False, channel_used=driver.tier,
                            approval_tier=verdict.tier, error=last_error,
                            post_diff=execution_outcome_meta(exc.execution_state, retryable=False,
                                fallback_allowed=False, reason_code=exc.reason_code or "unsupported_channel"),
                            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                        )
                        self._audit("action_executed", {"intent_id": intent.intent_id, "operation": intent.operation,
                                    "channel": driver.tier.value, "ok": False, **failed.post_diff})
                        return failed
                    if (exc.tier == ChannelTier.TIER_2_SEMANTIC_AX and exc.fallback_allowed
                        and exc.reason_code == "hollow_tree" and intent.operation in ("snapshot", "invoke")):
                        visual_operation = {"snapshot": "capture", "invoke": "click"}[intent.operation]
                    break

                post_diff = self._verifier.verify(intent, raw_receipt)
                if has_expect:
                    verified = bool(post_diff.get("verified", raw_receipt.ok))
                    effective_ok = bool(raw_receipt.ok and verified)
                    effective_error = raw_receipt.error
                    if not effective_ok and not effective_error:
                        effective_error = str(
                            post_diff.get("expect_reason")
                            or "Post-condition verification failed"
                        )
                    post_diff["attempts"] = attempt + 1
                else:
                    effective_ok = raw_receipt.ok
                    effective_error = raw_receipt.error

                # A failed expectation does not roll back a completed write. Respect
                # driver metadata even then, without interpreting successful payloads.
                failed_output = raw_receipt.output if not raw_receipt.ok else None
                outcomes = (post_diff, failed_output)
                if isinstance(failed_output, Mapping) and failed_output.get("execution_state") == "outcome_unknown":
                    # Signal triggers and macro parents use post_diff across rounds.
                    post_diff.update(execution_outcome_meta(
                        "outcome_unknown", retryable=False, fallback_allowed=False,
                        reason_code=str(failed_output.get("reason_code") or post_diff.get("reason_code") or "outcome_unknown"),
                    ))
                stop_retry = any(
                    isinstance(meta, Mapping) and (
                        meta.get("execution_state") == "outcome_unknown"
                        or meta.get("retryable") is False
                        or meta.get("reason_code") in (*_SAFETY_REASONS, "rev_conflict")
                    ) for meta in outcomes
                )
                stop_fallback = intent.operation == "set_value" or any(
                    isinstance(meta, Mapping) and (
                        meta.get("fallback_allowed") is False
                        or meta.get("execution_state") == "outcome_unknown"
                        or meta.get("reason_code") in _SAFETY_REASONS
                    ) for meta in outcomes
                )

                final_receipt = ActionReceipt(
                    intent_id=raw_receipt.intent_id,
                    ok=effective_ok,
                    channel_used=raw_receipt.channel_used or driver.tier,
                    approval_tier=verdict.tier,
                    pre_guard_passed=raw_receipt.pre_guard_passed,
                    output=raw_receipt.output,
                    post_diff=post_diff,
                    error=effective_error,
                    elapsed_ms=raw_receipt.elapsed_ms or (time.perf_counter() - t0) * 1000.0,
                )

                if effective_ok or not has_expect:
                    self._audit(
                        "action_executed",
                        {
                            "intent_id": final_receipt.intent_id,
                            "operation": intent.operation,
                            "channel": (
                                final_receipt.channel_used.value
                                if final_receipt.channel_used
                                else None
                            ),
                            "ok": final_receipt.ok,
                            **({"ignore_human_yield": True} if (final_receipt.post_diff or {}).get("ignore_human_yield") is True else {}),
                        },
                    )
                    return final_receipt

                last_failed_receipt = final_receipt
                if effective_error:
                    last_error = effective_error

                if attempt + 1 < max_attempts and not stop_retry:
                    continue

                if fallback_on_fail and not stop_fallback:
                    self._audit(
                        "action_post_condition_fallback",
                        {
                            "intent_id": final_receipt.intent_id,
                            "operation": intent.operation,
                            "channel": (
                                final_receipt.channel_used.value
                                if final_receipt.channel_used
                                else None
                            ),
                            "attempts": attempt + 1,
                            "error": effective_error,
                        },
                    )
                    break

                self._audit(
                    "action_executed",
                    {
                        "intent_id": final_receipt.intent_id,
                        "operation": intent.operation,
                        "channel": (
                            final_receipt.channel_used.value
                            if final_receipt.channel_used
                            else None
                        ),
                        "ok": False,
                        **({"ignore_human_yield": True} if (final_receipt.post_diff or {}).get("ignore_human_yield") is True else {}),
                    },
                )
                return final_receipt

        if last_failed_receipt is not None:
            self._audit(
                "action_executed",
                {
                    "intent_id": last_failed_receipt.intent_id,
                    "operation": intent.operation,
                    "channel": (
                        last_failed_receipt.channel_used.value
                        if last_failed_receipt.channel_used
                        else None
                    ),
                    "ok": False,
                    **({"ignore_human_yield": True} if (last_failed_receipt.post_diff or {}).get("ignore_human_yield") is True else {}),
                },
            )
            return last_failed_receipt

        failed = ActionReceipt(
            intent_id=intent.intent_id,
            ok=False,
            channel_used=None,
            approval_tier=verdict.tier,
            pre_guard_passed=True,
            error=last_error,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )
        self._audit(
            "route_exhausted",
            {
                "intent_id": intent.intent_id,
                "operation": intent.operation,
                "error": last_error,
            },
        )
        return failed
