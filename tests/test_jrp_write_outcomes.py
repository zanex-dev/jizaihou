"""A postcondition can fail after the host already performed a write."""
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from jizaihou.compiler.signal_trigger import SignalRuleTrigger, SignalTriggerRule
from jizaihou.core.contracts import ActionIntent, ActionReceipt, ChannelTier
from jizaihou.protocol import Tier0RealityProtocolDriver, mount_reality_slot
from jizaihou.router import ChannelWaterfallRouter
from jizaihou.security.taint_gate import CapabilityScope
from jizaihou.state.live_slot import LiveStateSlot


EXPECT = {"kind": "receipt_field", "field": "output.result.saved", "value": False,
          "retries": 2, "fallback_on_fail": True}


class WriteOutcomeTests(unittest.TestCase):
    def test_commit_cannot_repeat_or_fall_through_after_dispatch_or_conflict(self):
        for remote in (False, True):
            for rev, error, calls, state in (
                (1, None, 1, "completed"),
                (1, TimeoutError("host timeout"), 1, "outcome_unknown"),
                (0, None, 0, "not_started"),
            ):
                with self.subTest(remote=remote, state=state):
                    save = Mock(return_value={"saved": True}, side_effect=error)
                    slot = LiveStateSlot("doc", {"body": "test"}, commit_hook=save)
                    params = {"expected_rev": rev, "expect": EXPECT}
                    driver = Tier0RealityProtocolDriver(slots={} if remote else {"doc": slot})
                    fallback = Mock(tier=ChannelTier.TIER_1_PROTOCOL)
                    fallback.execute.return_value = ActionReceipt("commit", ok=True)
                    with mount_reality_slot(slot, auth_token="fixture", auto_announce=False) as server:
                        if remote:
                            params.update(endpoint=server.endpoint, auth_token="fixture")
                        receipt = ChannelWaterfallRouter([driver, fallback]).route(
                            ActionIntent("commit", "state", "state_commit", "doc", params=params))
                    self.assertEqual(save.call_count, calls)
                    fallback.execute.assert_not_called()
                    self.assertFalse(receipt.ok)
                    self.assertEqual(receipt.post_diff["attempts"], 1)
                    self.assertEqual(receipt.post_diff["execution_state"], state)
                    self.assertIs(receipt.post_diff["retryable"], False)
                    self.assertIs(receipt.post_diff["fallback_allowed"], False)
                    if rev == 0:
                        self.assertEqual(receipt.post_diff["reason_code"], "rev_conflict")

    def test_failed_expectation_cannot_pop_another_history_record(self):
        slot = LiveStateSlot("doc", {"body": "a"})
        slot.mutate(path="body", value="b")
        slot.mutate(path="body", value="c")
        router = ChannelWaterfallRouter([Tier0RealityProtocolDriver(slots={"doc": slot})])
        receipt = router.route(ActionIntent("undo", "state", "state_undo", "doc", params={"expect": EXPECT}))
        self.assertFalse(receipt.ok)
        self.assertEqual(slot.root["body"], "b")
        self.assertEqual(receipt.post_diff["attempts"], 1)
        self.assertTrue(slot.can_undo)

    def test_read_and_preview_remain_retryable(self):
        slot = LiveStateSlot("doc", {"body": "a"})
        router = ChannelWaterfallRouter([Tier0RealityProtocolDriver(slots={"doc": slot})])
        for operation, params in (("state_inspect", {}), ("state_mutate", {"value": "b", "dry_run": True})):
            result = router.route(ActionIntent("check", "state", operation, "doc",
                                                params={"path": "body", "expect": EXPECT, **params}))
            self.assertEqual(result.post_diff["attempts"], 3)
            self.assertEqual((slot.root["body"], slot.rev), ("a", 1))

    def test_unknown_in_failed_driver_output_reaches_next_trigger_round(self):
        driver = Mock(tier=ChannelTier.TIER_1_PROTOCOL)
        driver.execute.return_value = ActionReceipt("page", ok=False, error="timeout",
            output={"execution_state": "outcome_unknown", "retryable": False, "fallback_allowed": False})
        engine = SimpleNamespace(execute=ChannelWaterfallRouter([driver]).route)
        rule = SignalTriggerRule("r", "demo", "read", "page", phases=("blocked_yield",),
                                 cooldown_ms=0, edge_triggered=False)
        trigger = SignalRuleTrigger([rule], engine=engine)
        sample = {"phase": "blocked_yield", "target_id": "demo"}
        first = trigger.evaluate(sample, scope=CapabilityScope(), now_ms=0)[0]
        second = trigger.evaluate(sample, scope=CapabilityScope(), now_ms=60000)[0]
        self.assertTrue(first.fired)
        self.assertEqual(driver.execute.call_count, 1)
        self.assertEqual(second.skipped_reason, "outcome_unknown_blocked")
        self.assertEqual(first.execution_result.post_diff["execution_state"], "outcome_unknown")
