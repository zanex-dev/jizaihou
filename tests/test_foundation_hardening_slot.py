"""Foundation hardening regression tests for LiveStateSlot read-only ancestors and slot atomicity."""

from __future__ import annotations

import queue
import threading
import time
import unittest
from typing import Any

from jizaihou.state import (
    LiveStateSlot,
    ReadOnlyAddressError,
    RevisionConflictError,
)


class _SlowTrackingDict(dict):
    """Dict subclass that amplifies write windows and records peak concurrent writers."""

    def __init__(self, *args: Any, delay_sec: float = 0.015, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._delay_sec = delay_sec
        self._probe_lock = threading.Lock()
        self.active_writers = 0
        self.max_concurrent_writers = 0

    def __setitem__(self, key: Any, value: Any) -> None:
        with self._probe_lock:
            self.active_writers += 1
            if self.active_writers > self.max_concurrent_writers:
                self.max_concurrent_writers = self.active_writers
        try:
            time.sleep(self._delay_sec)
            super().__setitem__(key, value)
        finally:
            with self._probe_lock:
                self.active_writers -= 1


class _ReentrantRoot:
    """Host object whose command and refresh hook re-enter the slot on the same thread."""

    def __init__(self) -> None:
        self.value = 1
        self.observed_in_hook: list[int] = []
        self.slot_ref: LiveStateSlot | None = None

    def refresh(self) -> int:
        assert self.slot_ref is not None
        snap = self.slot_ref.inspect("value")
        self.observed_in_hook.append(int(snap["value"]))
        return int(snap["value"])

    def bump_and_inspect(self, delta: int = 1) -> int:
        assert self.slot_ref is not None
        self.value += delta
        return int(self.slot_ref.inspect("value")["value"])


class TestLiveSlotReadOnlyAncestors(unittest.TestCase):
    def _build_slot(self) -> tuple[LiveStateSlot, dict[str, Any]]:
        root: dict[str, Any] = {
            "cfg": {"locked": "secret", "other": "ok", "locked_extra": "open"},
            "cfg2": {"locked": "writable_in_cfg2"},
            "meta": {"version": "1.0", "note": "editable"},
            "items": [
                {"secret": "s0", "public": "p0"},
                {"secret": "s1", "public": "p1"},
            ],
        }
        table = {
            "app_name": "hardening-app",
            "addresses": [
                {"name": "cfg_alias", "address": "cfg", "writable": True},
                {"name": "cfg_locked", "address": "cfg.locked", "readonly": True},
                {"name": "meta_ver", "path": "meta.version", "writable": False},
                {"name": "item0_secret", "address": "items[0].secret", "readonly": True},
            ],
        }
        return LiveStateSlot("slot-ro-hardening", root, table=table), root

    def test_blocks_parent_root_and_syntax_variants(self) -> None:
        slot, root = self._build_slot()
        initial_rev = slot.rev

        blocked_targets = [
            "cfg",
            ".cfg",
            "['cfg']",
            "@cfg_alias",
            "cfg.locked",
            ".cfg.locked",
            "cfg['locked']",
            'cfg["locked"]',
            "cfg.locked.sub",
            "meta",
            "meta.version",
            "items",
            "items[0]",
            "items[0].secret",
            ".",
            "",
        ]
        for target in blocked_targets:
            with self.subTest(target=target):
                with self.assertRaises(ReadOnlyAddressError):
                    slot.mutate(path=target, value={"tampered": True})
                with self.assertRaises(ReadOnlyAddressError):
                    slot.mutate(path=target, value={"tampered": True}, dry_run=True)

        self.assertEqual(slot.rev, initial_rev)
        self.assertEqual(root["cfg"]["locked"], "secret")
        self.assertEqual(root["meta"]["version"], "1.0")
        self.assertEqual(root["items"][0]["secret"], "s0")

    def test_allows_sibling_and_prefix_similar_writable_paths(self) -> None:
        slot, root = self._build_slot()

        slot.mutate(path="cfg.other", value="updated")
        slot.mutate(path="cfg.locked_extra", value="still-open")
        slot.mutate(path="cfg2", value={"locked": "changed"})
        slot.mutate(path="meta.note", value="edited")
        slot.mutate(path="items[0].public", value="p0-new")
        slot.mutate(path="items[1]", value={"secret": "s1-new", "public": "p1-new"})

        self.assertEqual(root["cfg"]["other"], "updated")
        self.assertEqual(root["cfg"]["locked_extra"], "still-open")
        self.assertEqual(root["cfg2"]["locked"], "changed")
        self.assertEqual(root["meta"]["note"], "edited")
        self.assertEqual(root["items"][0]["public"], "p0-new")
        self.assertEqual(root["items"][1]["secret"], "s1-new")
        self.assertEqual(root["cfg"]["locked"], "secret")
        self.assertEqual(root["items"][0]["secret"], "s0")

        # Negative index aliasing items[0] (len == 2 -> items[-2]) must NOT bypass read-only lock,
        # while items[-1] (items[1]) remains writable.
        for neg_blocked in ("items[-2].secret", "items[-2]"):
            with self.subTest(neg_blocked=neg_blocked):
                with self.assertRaises(ReadOnlyAddressError):
                    slot.mutate(path=neg_blocked, value="bypassed")
        self.assertEqual(root["items"][0]["secret"], "s0")
        slot.mutate(path="items[-1].secret", value="s1-neg-ok")
        self.assertEqual(root["items"][1]["secret"], "s1-neg-ok")

    def test_boundary_prefix_cfg_allowed_when_only_cfg2_is_readonly(self) -> None:
        root = {"cfg": {"a": 1}, "cfg2": {"locked": 99}}
        table = {"addresses": [{"name": "r", "address": "cfg2.locked", "readonly": True}]}
        slot = LiveStateSlot("slot-prefix-boundary", root, table=table)

        slot.mutate(path="cfg", value={"a": 2})
        self.assertEqual(root["cfg"], {"a": 2})

        with self.assertRaises(ReadOnlyAddressError):
            slot.mutate(path="cfg2", value={"locked": 0})
        with self.assertRaises(ReadOnlyAddressError):
            slot.mutate(path=".", value={})

    def test_dict_style_table_and_freeze_watch_enforce_ancestor_readonly(self) -> None:
        root = {"cfg": {"locked": 1, "ok": 2}}
        slot = LiveStateSlot(
            "slot-dict-table",
            root,
            table={"cfg.locked": {"readonly": True}},
        )
        try:
            with self.assertRaises(ReadOnlyAddressError):
                slot.mutate(path="cfg", value={})
            with self.assertRaises(ReadOnlyAddressError):
                slot.mutate(path=".", value={})
            with self.assertRaises(ReadOnlyAddressError):
                slot.freeze("cfg", value={})
            with self.assertRaises(ReadOnlyAddressError):
                slot.freeze(".", value={})
            with self.assertRaises(ReadOnlyAddressError):
                slot.watch("cfg.ok", "==", 2, action_path="cfg", action_value={})
        finally:
            slot.close()


class TestLiveSlotAtomicityAndConcurrency(unittest.TestCase):
    def test_concurrent_expected_rev_barrier_probe_allows_exactly_one_writer(self) -> None:
        root = _SlowTrackingDict({"counter": 0}, delay_sec=0.015)
        slot = LiveStateSlot("slot-atomic-probe", root)
        worker_count = 8
        barrier = threading.Barrier(worker_count, timeout=5.0)
        successes: list[tuple[int, dict[str, Any]]] = []
        conflicts: list[RevisionConflictError] = []
        unexpected: list[BaseException] = []
        rec_lock = threading.Lock()

        def _worker(worker_id: int) -> None:
            try:
                barrier.wait()
                res = slot.mutate(path="counter", value=worker_id + 100, expected_rev=1)
                with rec_lock:
                    successes.append((worker_id, res))
            except RevisionConflictError as exc:
                with rec_lock:
                    conflicts.append(exc)
            except BaseException as exc:  # pragma: no cover - diagnostic capture
                with rec_lock:
                    unexpected.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(worker_count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)
            self.assertFalse(t.is_alive(), "Worker thread timed out")

        self.assertEqual(unexpected, [])
        self.assertEqual(root.max_concurrent_writers, 1)
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(conflicts), worker_count - 1)
        self.assertTrue(all(c.expected_rev == 1 and c.actual_rev == 2 for c in conflicts))
        self.assertEqual(slot.rev, 2)
        self.assertEqual(slot.history_depth, 1)

        winner_id, winner_res = successes[0]
        self.assertEqual(winner_res["rev"], 2)
        self.assertEqual(slot.inspect("counter")["value"], winner_id + 100)

    def test_concurrent_cas_increments_never_lose_updates(self) -> None:
        slot = LiveStateSlot("slot-cas-stress", {"count": 0}, max_history=100)
        worker_count = 6
        increments_per_worker = 15
        barrier = threading.Barrier(worker_count, timeout=5.0)
        errors: list[BaseException] = []

        def _cas_worker() -> None:
            try:
                barrier.wait()
                for _ in range(increments_per_worker):
                    while True:
                        snap = slot.inspect("count")
                        try:
                            slot.mutate(
                                path="count",
                                value=int(snap["value"]) + 1,
                                expected_rev=int(snap["rev"]),
                            )
                            break
                        except RevisionConflictError:
                            continue
            except BaseException as exc:  # pragma: no cover - diagnostic capture
                errors.append(exc)

        threads = [threading.Thread(target=_cas_worker) for _ in range(worker_count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
            self.assertFalse(t.is_alive(), "CAS worker timed out")

        expected_total = worker_count * increments_per_worker
        self.assertEqual(errors, [])
        self.assertEqual(slot.inspect("count")["value"], expected_total)
        self.assertEqual(slot.rev, expected_total + 1)
        self.assertEqual(slot.history_depth, expected_total)

    def test_concurrent_mixed_mutate_undo_redo_inspect_commit_consistency(self) -> None:
        commit_calls = 0
        commit_lock = threading.Lock()

        def _commit_hook(current_root: dict[str, Any]) -> int:
            nonlocal commit_calls
            with commit_lock:
                commit_calls += 1
            return int(current_root["v"])

        slot = LiveStateSlot(
            "slot-mixed",
            {"v": 0, "tag": "init"},
            max_history=200,
            commit_hook=_commit_hook,
        )
        barrier = threading.Barrier(4, timeout=5.0)
        errors: list[BaseException] = []

        def _writer() -> None:
            try:
                barrier.wait()
                for i in range(1, 26):
                    slot.mutate(path="v", value=i)
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        def _reader() -> None:
            try:
                barrier.wait()
                for _ in range(40):
                    s1 = slot.inspect("v")
                    s2 = slot.inspect_many(["v", "tag"])
                    self.assertIsInstance(s1["value"], int)
                    self.assertEqual(s2["values"]["tag"], "init")
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        def _undo_redo() -> None:
            try:
                barrier.wait()
                for _ in range(15):
                    slot.undo()
                    slot.redo()
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        def _committer() -> None:
            try:
                barrier.wait()
                for _ in range(15):
                    res = slot.commit()
                    self.assertTrue(res["committed"])
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [
            threading.Thread(target=_writer),
            threading.Thread(target=_reader),
            threading.Thread(target=_undo_redo),
            threading.Thread(target=_committer),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
            self.assertFalse(t.is_alive(), "Mixed stress worker timed out")

        self.assertEqual(errors, [])
        self.assertEqual(commit_calls, 15)

        while slot.can_undo:
            res = slot.undo()
            self.assertTrue(res["ok"])
        self.assertEqual(slot.inspect("v")["value"], 0)

    def test_dispatch_hook_main_thread_semantics_and_rlock_reentrancy(self) -> None:
        task_q: queue.Queue[tuple[Any, list[Any], threading.Event] | None] = queue.Queue()
        dispatch_tid_holder: list[int] = []
        observed_tids: list[int] = []

        def _dispatch_loop() -> None:
            dispatch_tid_holder.append(threading.get_ident())
            while True:
                item = task_q.get()
                if item is None:
                    break
                fn, box, done = item
                try:
                    box.append(("ok", fn()))
                except BaseException as exc:
                    box.append(("err", exc))
                finally:
                    done.set()

        dispatcher = threading.Thread(target=_dispatch_loop, daemon=True)
        dispatcher.start()

        def _dispatch_hook(fn: Any) -> Any:
            # If already on the dispatch thread (reentrant call), execute inline.
            if dispatch_tid_holder and threading.get_ident() == dispatch_tid_holder[0]:
                observed_tids.append(threading.get_ident())
                return fn()
            box: list[Any] = []
            done = threading.Event()
            task_q.put((fn, box, done))
            self.assertTrue(done.wait(timeout=5.0), "Dispatch hook deadlocked")
            observed_tids.append(dispatch_tid_holder[0])
            kind, payload = box[0]
            if kind == "err":
                raise payload
            return payload

        root = _ReentrantRoot()
        slot = LiveStateSlot(
            "slot-dispatch-reentrant",
            root,
            table={
                "addresses": [
                    {
                        "name": "val",
                        "address": "value",
                        "writable": True,
                        "on_mutated": "refresh",
                    }
                ]
            },
            commit_hook=lambda r: slot.inspect("value")["value"],
            dispatch_hook=_dispatch_hook,
        )
        root.slot_ref = slot

        try:
            barrier = threading.Barrier(4, timeout=5.0)
            wins: list[int] = []
            conflicts: list[RevisionConflictError] = []
            errors: list[BaseException] = []
            rec_lock = threading.Lock()

            def _contender(idx: int) -> None:
                try:
                    barrier.wait()
                    res = slot.mutate(path="value", value=10 + idx, expected_rev=1)
                    with rec_lock:
                        wins.append(int(res["rev"]))
                except RevisionConflictError as exc:
                    with rec_lock:
                        conflicts.append(exc)
                except BaseException as exc:  # pragma: no cover
                    with rec_lock:
                        errors.append(exc)

            threads = [threading.Thread(target=_contender, args=(i,)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
                self.assertFalse(t.is_alive(), "Dispatched contender timed out")

            self.assertEqual(errors, [])
            self.assertEqual(wins, [2])
            self.assertEqual(len(conflicts), 3)
            self.assertEqual(len(root.observed_in_hook), 1)

            cmd_res = slot.mutate(command="bump_and_inspect", args={"delta": 5}, expected_rev=2)
            self.assertEqual(cmd_res["rev"], 3)
            self.assertEqual(cmd_res["result"], root.observed_in_hook[0] + 5)

            commit_res = slot.commit()
            self.assertEqual(commit_res["result"], root.value)
            self.assertTrue(all(tid == dispatch_tid_holder[0] for tid in observed_tids))
        finally:
            task_q.put(None)
            dispatcher.join(timeout=5.0)


if __name__ == "__main__":
    unittest.main()
