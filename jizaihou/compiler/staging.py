"""Quarantine, side-effect-free validation, and atomic activation of automation."""

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
import uuid

from jizaihou.core.contracts import ActionIntent, CompiledJizaishiki, OriginTrust, PolicyPatch
from jizaihou.security.taint_gate import CapabilityScope
from .signal_trigger import SignalTriggerRule
from .weaver import validate_trigger_pattern


def _digest(value):
    if value is None:
        return ""
    if hasattr(value, "to_dict"):
        value = value.to_dict()
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


class CandidateStagingGate:
    def __init__(self, hub, *, policy_gate, compiler, get_target=None):
        self._hub, self._policy_gate, self._compiler = hub, policy_gate, compiler

    @property
    def policy_gate(self):
        return self._policy_gate

    @policy_gate.setter
    def policy_gate(self, value):
        self._policy_gate = value

    @property
    def compiler(self):
        return self._compiler

    @compiler.setter
    def compiler(self, value):
        self._compiler = value

    def _audit(self, event, candidate, **payload):
        audit = self._hub.append_audit_event(event, {
            "candidate_id": candidate["candidate_id"], "revision": candidate["revision"],
            "payload_sha256": candidate["payload_sha256"], **payload}, actor="staging", seal_meta=True)
        self._hub._conn.execute("UPDATE automation_candidates SET audit_seq = ? WHERE candidate_id = ?",
                                (audit["seq"], candidate["candidate_id"]))
        return self._hub.get_candidate(candidate["candidate_id"])

    def stage_policy_patch(self, patch, *, target_id="", source_kind="ooda_advisor",
                           source_id="", force_untrusted=False):
        patch = PolicyPatch.from_dict(patch) if isinstance(patch, Mapping) else patch
        if not isinstance(patch, PolicyPatch):
            raise TypeError("patch must be PolicyPatch or a mapping")
        payload = patch.to_dict()
        if force_untrusted or patch.origin_trust == OriginTrust.UNTRUSTED_EXTERNAL:
            payload["origin_trust"] = "untrusted_external"
            if patch.action == "upsert":
                payload["rule_payload"]["source_trust"] = "untrusted_external"
        with self._hub.transaction(mode="IMMEDIATE"):
            candidate = self._hub.create_candidate(kind="policy_patch", source_kind=source_kind,
                source_id=source_id, target_id=target_id, payload=payload,
                base_digest=_digest(self._hub.get_signal_rule(patch.rule_id)))
            return self._audit("candidate_staged", candidate)

    def stage_skill(self, skill, *, target_id="", source_kind="trace_compiler", source_id=""):
        skill = CompiledJizaishiki.from_dict(skill) if isinstance(skill, Mapping) else skill
        if not isinstance(skill, CompiledJizaishiki):
            raise TypeError("skill must be CompiledJizaishiki or a mapping")
        with self._hub.transaction(mode="IMMEDIATE"):
            candidate = self._hub.create_candidate(kind="skill", source_kind=source_kind,
                source_id=source_id, target_id=target_id, payload=skill.to_dict(),
                base_digest=_digest(self._hub.get_skill(skill.skill_id)))
            return self._audit("candidate_staged", candidate)

    def _check_base(self, candidate):
        payload = candidate["payload"]
        live = (self._hub.get_signal_rule(payload["rule_id"]) if candidate["kind"] == "policy_patch"
                else self._hub.get_skill(payload["skill_id"]))
        if _digest(live) != candidate["base_digest"]:
            raise ValueError("candidate base_digest conflict")
        if _digest(payload) != candidate["payload_sha256"]:
            raise ValueError("candidate payload digest mismatch")

    def validate_candidate(self, candidate_id, *, scope=None, constraints=None, rehearsal_receipt_ids=()):
        with self._hub.transaction(mode="IMMEDIATE"):
            candidate = self._hub.get_candidate(candidate_id)
            if candidate is None or candidate["status"] not in ("pending_review", "validated"):
                raise ValueError("candidate is not reviewable")
            try:
                if constraints is not None and not isinstance(constraints, Mapping):
                    raise TypeError("constraints must be a mapping")
                limits, probes = dict(constraints or {}), []
                payload, rule_id = candidate["payload"], ""
                targets = {candidate["target_id"]} if candidate["target_id"] else set()
                if candidate["kind"] == "policy_patch":
                    patch = PolicyPatch.from_dict(payload)
                    rule_id = patch.rule_id
                    if patch.action == "upsert":
                        unknown = set(patch.rule_payload) - (set(SignalTriggerRule.__dataclass_fields__) | {"created_at", "updated_at"})
                        if unknown:
                            raise ValueError(f"unknown rule fields: {sorted(unknown)}")
                        rule = SignalTriggerRule.from_dict(patch.rule_payload)
                        if rule.rule_id != rule_id:
                            raise ValueError("patch rule_id mismatch")
                    else:
                        live = self._hub.get_signal_rule(rule_id)
                        if live is None:
                            raise ValueError("patch rule does not exist")
                        rule = SignalTriggerRule.from_dict(live)
                    if rule.target_id:
                        if candidate["target_id"] and rule.target_id != candidate["target_id"]:
                            raise ValueError("patch target_id mismatch")
                        targets.add(rule.target_id)
                    untrusted = (patch.origin_trust == OriginTrust.UNTRUSTED_EXTERNAL
                                 or rule.source_trust == "untrusted_external")
                    probes.append(ActionIntent(uuid.uuid4().hex, rule.domain, rule.operation, rule.target,
                        params=rule.param_template,
                        origin_trust=OriginTrust.UNTRUSTED_EXTERNAL if untrusted or scope is None else OriginTrust.ASSISTANT,
                        taint_tags=("untrusted_rule_patch",) if untrusted else ()))
                else:
                    skill = CompiledJizaishiki.from_dict(payload)
                    if not self._compiler.verify_signature(skill):
                        raise ValueError("invalid skill signature")
                    validate_trigger_pattern(skill.trigger_pattern)
                    if not skill.steps:
                        raise ValueError("skill requires action steps")
                    for step in skill.steps:
                        if not isinstance(step.get("operation"), str) or not step["operation"].strip() or not isinstance(step.get("params", {}), Mapping):
                            raise ValueError("invalid skill step")
                        probes.append(ActionIntent(uuid.uuid4().hex, step.get("domain", skill.domain),
                            step["operation"], step.get("target", ""), params=step.get("params", {}),
                            origin_trust=OriginTrust.UNTRUSTED_EXTERNAL if scope is None else OriginTrust.ASSISTANT))
                targets.update(p.target for p in probes)
                checks = {"allowed_targets": targets, "allowed_domains": {p.domain for p in probes},
                          "allowed_operations": {p.operation for p in probes}, "allowed_rule_ids": {rule_id}}
                for key, values in checks.items():
                    if key in limits:
                        allowed = limits[key]
                        if not isinstance(allowed, (list, tuple, set, frozenset)) or not allowed or not values.issubset(allowed):
                            raise ValueError(f"candidate violates {key}")
                for probe in probes:
                    verdict = self._policy_gate.evaluate(probe, scope if scope is not None else CapabilityScope())
                    if not verdict.allowed:
                        raise ValueError(f"policy preflight denied: {verdict.reason}")
                evidence = []
                for rid in rehearsal_receipt_ids:
                    row = self._hub.get_receipt_by_id(rid)
                    if row is None or row["receipt"].ok is not True or not any(
                        (row["intent"].domain, row["intent"].operation, row["intent"].target) ==
                        (p.domain, p.operation, p.target) for p in probes):
                        raise ValueError("invalid rehearsal receipt")
                    evidence.append(rid)
                if limits.get("require_rehearsal") and not evidence:
                    raise ValueError("missing rehearsal receipt")
                self._check_base(candidate)
            except Exception as exc:
                updated = self._hub.update_candidate_cas(candidate_id, expected_revision=candidate["revision"],
                    status="quarantined", diagnostics={"error": str(exc)})
                if updated is None:
                    raise ValueError("candidate CAS conflict")
                return self._audit("candidate_quarantined", updated, diagnostics=updated["diagnostics"])
            updated = self._hub.update_candidate_cas(candidate_id, expected_revision=candidate["revision"],
                status="validated", validation_id=f"val-{uuid.uuid4().hex[:12]}",
                validation={"payload_sha256": candidate["payload_sha256"], "rehearsal_receipt_ids": evidence},
                diagnostics={}, validated_at=datetime.now(UTC).isoformat())
            if updated is None:
                raise ValueError("candidate CAS conflict")
            return self._audit("candidate_validated", updated)

    def promote_candidate(self, candidate_id, *, expected_revision=None, validation_id=None, reason=""):
        with self._hub.transaction(mode="IMMEDIATE") as conn:
            candidate = self._hub.get_candidate(candidate_id)
            if candidate is None or candidate["status"] != "validated":
                raise ValueError("candidate is not validated")
            if not candidate["validation_id"] or candidate["validation"].get("payload_sha256") != candidate["payload_sha256"]:
                raise ValueError("candidate has no matching validation")
            if expected_revision is not None and (type(expected_revision) is not int or expected_revision != candidate["revision"]):
                raise ValueError("candidate CAS conflict")
            if validation_id is not None and validation_id != candidate["validation_id"]:
                raise ValueError("candidate validation_id mismatch")
            self._check_base(candidate)
            payload = candidate["payload"]
            if candidate["kind"] == "skill":
                skill = CompiledJizaishiki.from_dict(payload)
                if not self._compiler.verify_signature(skill):
                    raise ValueError("invalid skill signature")
                object_id = skill.skill_id
            else:
                patch = PolicyPatch.from_dict(payload)
                object_id = patch.rule_id
            cursor = conn.execute("""UPDATE automation_candidates SET status='promoted', revision=revision+1,
                updated_at=? WHERE candidate_id=? AND revision=? AND status='validated'""",
                (datetime.now(UTC).isoformat(), candidate_id, candidate["revision"]))
            if cursor.rowcount != 1:
                raise ValueError("candidate CAS conflict")
            if candidate["kind"] == "skill":
                self._hub.save_skill(skill)
            elif patch.action == "delete":
                self._hub.delete_signal_rule(object_id)
            else:
                rule = dict(patch.rule_payload) if patch.action == "upsert" else self._hub.get_signal_rule(object_id)
                if patch.action == "disable":
                    rule["enabled"] = False
                if patch.action == "upsert" and patch.origin_trust == OriginTrust.UNTRUSTED_EXTERNAL:
                    rule["source_trust"] = "untrusted_external"
                self._hub.save_signal_rule(rule)
            conn.execute("UPDATE automation_candidates SET activated_object_id=? WHERE candidate_id=?",
                         (object_id, candidate_id))
            return self._audit("candidate_promoted", self._hub.get_candidate(candidate_id),
                               activated_object_id=object_id, reason=reason)

    def reject_candidate(self, candidate_id, *, reason="", expected_revision=None):
        with self._hub.transaction(mode="IMMEDIATE"):
            candidate = self._hub.get_candidate(candidate_id)
            if candidate is None or candidate["status"] not in ("pending_review", "validated", "quarantined"):
                raise ValueError("candidate is not rejectable")
            revision = candidate["revision"] if expected_revision is None else expected_revision
            updated = self._hub.update_candidate_cas(candidate_id, expected_revision=revision,
                status="rejected", diagnostics={"reason": reason})
            if updated is None:
                raise ValueError("candidate CAS conflict")
            return self._audit("candidate_rejected", updated, reason=reason)
