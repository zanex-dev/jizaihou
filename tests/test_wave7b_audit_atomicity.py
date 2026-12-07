"""Wave 7B T01 tests: L01 audit chain single-write-transaction atomicity (P51 / P29)."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest

from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.security.taint_gate import AuditChainLedger


_SUBPROCESS_WORKER = r"""
import sys
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.security.taint_gate import AuditChainLedger

db_path = sys.argv[1]
worker_id = int(sys.argv[2])
count = int(sys.argv[3])

with JizaiSQLiteHub(db_path) as hub:
    ledger = AuditChainLedger(hub)
    for idx in range(count):
        ledger.append(
            "proc.audit",
            {"worker": worker_id, "idx": idx},
            actor=f"proc-{worker_id}",
            intent_id=f"proc-{worker_id}-{idx}",
        )
"""


class TestWave7BAuditAtomicity(unittest.TestCase):
    """Verify SQLite BEGIN IMMEDIATE atomicity and single-snapshot verification."""

    def test_p51_dual_connection_concurrent_writes_and_consistent_reads(self) -> None:
        """Two independent hub connections writing concurrently never break the chain or seal."""
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "p51_dual_conn.db"
            per_conn = 40
            barrier = threading.Barrier(2)
            stop_reader = threading.Event()
            errors: list[BaseException] = []
            read_reports: list[dict[str, object]] = []

            with (
                JizaiSQLiteHub(db_path) as hub1,
                JizaiSQLiteHub(db_path) as hub2,
                JizaiSQLiteHub(db_path) as reader_hub,
            ):
                ledger1 = AuditChainLedger(hub1)
                ledger2 = AuditChainLedger(hub2)
                reader_ledger = AuditChainLedger(reader_hub)

                def writer(worker_id: int, ledger: AuditChainLedger) -> None:
                    try:
                        barrier.wait(timeout=5)
                        for idx in range(per_conn):
                            ledger.append(
                                "p51.write",
                                {"worker": worker_id, "idx": idx},
                                actor=f"conn-{worker_id}",
                                intent_id=f"p51-{worker_id}-{idx}",
                            )
                    except BaseException as exc:  # pragma: no cover - surfaced via assert
                        errors.append(exc)

                def reader() -> None:
                    try:
                        while not stop_reader.is_set():
                            report = reader_ledger.verify()
                            read_reports.append(report)
                            if not report["ok"]:
                                raise AssertionError(f"Inconsistent mid-write verify: {report}")
                    except BaseException as exc:  # pragma: no cover - surfaced via assert
                        errors.append(exc)

                t_read = threading.Thread(target=reader)
                t1 = threading.Thread(target=writer, args=(1, ledger1))
                t2 = threading.Thread(target=writer, args=(2, ledger2))
                t_read.start()
                t1.start()
                t2.start()
                t1.join(timeout=15)
                t2.join(timeout=15)
                stop_reader.set()
                t_read.join(timeout=5)

                self.assertFalse(t1.is_alive() or t2.is_alive() or t_read.is_alive())
                self.assertEqual(errors, [])
                self.assertGreaterEqual(len(read_reports), 1)

                expected_total = per_conn * 2
                for ledger in (ledger1, ledger2, reader_ledger):
                    report = ledger.verify()
                    self.assertTrue(report["ok"], report)
                    self.assertEqual(report["count"], expected_total)
                    self.assertEqual(report["expected_count"], expected_total)
                    self.assertEqual(report["tail_hash"], report["expected_tail_hash"])

                ok_chain, _ = hub1.verify_audit_chain()
                self.assertTrue(ok_chain)
                events = hub1.list_audit_events(limit=expected_total + 10)
                self.assertEqual(len(events), expected_total)
                seen_pairs = {(e["payload"]["worker"], e["payload"]["idx"]) for e in events}
                self.assertEqual(len(seen_pairs), expected_total)

    def test_p51_raw_append_audit_event_default_preserves_unsealed_meta(self) -> None:
        """Default append_audit_event(seal_meta=False) stays chain-atomic without altering audit_meta."""
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "p51_raw.db"
            per_conn = 30
            barrier = threading.Barrier(2)
            errors: list[BaseException] = []

            with JizaiSQLiteHub(db_path) as hub1, JizaiSQLiteHub(db_path) as hub2:
                def writer(worker_id: int, hub: JizaiSQLiteHub) -> None:
                    try:
                        barrier.wait(timeout=5)
                        for idx in range(per_conn):
                            hub.append_audit_event(
                                "kernel.event",
                                {"worker": worker_id, "idx": idx},
                                actor=f"hub-{worker_id}",
                            )
                    except BaseException as exc:  # pragma: no cover
                        errors.append(exc)

                t1 = threading.Thread(target=writer, args=(1, hub1))
                t2 = threading.Thread(target=writer, args=(2, hub2))
                t1.start()
                t2.start()
                t1.join(timeout=15)
                t2.join(timeout=15)

                self.assertFalse(t1.is_alive() or t2.is_alive())
                self.assertEqual(errors, [])

                ok, msg = hub1.verify_audit_chain()
                self.assertTrue(ok, msg)
                self.assertEqual(len(hub1.list_audit_events(limit=100)), per_conn * 2)

                with hub1.transaction(mode="DEFERRED") as conn:
                    row = conn.execute(
                        "SELECT value FROM audit_meta WHERE key = 'expected_count'"
                    ).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row["value"], "0")

    def test_p29_same_hub_multiple_ledgers_interleaved_writes(self) -> None:
        """Multiple AuditChainLedger instances sharing one hub remain strictly atomic."""
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "p29_same_hub.db"
            per_thread = 30
            num_threads = 4
            barrier = threading.Barrier(num_threads)
            errors: list[BaseException] = []

            with JizaiSQLiteHub(db_path) as hub:
                ledgers = [AuditChainLedger(hub) for _ in range(num_threads)]

                def writer(idx_worker: int) -> None:
                    ledger = ledgers[idx_worker]
                    try:
                        barrier.wait(timeout=5)
                        for step in range(per_thread):
                            ledger.append(
                                "p29.interleave",
                                {"ledger": idx_worker, "step": step},
                                actor=f"ledger-{idx_worker}",
                            )
                            if step % 10 == 0:
                                rep = ledger.verify()
                                if not rep["ok"]:
                                    raise AssertionError(f"Mid-flight verify failed: {rep}")
                    except BaseException as exc:  # pragma: no cover
                        errors.append(exc)

                threads = [threading.Thread(target=writer, args=(i,)) for i in range(num_threads)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=15)

                self.assertTrue(all(not t.is_alive() for t in threads))
                self.assertEqual(errors, [])

                total = per_thread * num_threads
                for ledger in ledgers:
                    report = ledger.verify()
                    self.assertTrue(report["ok"], report)
                    self.assertEqual(report["count"], total)
                    self.assertEqual(report["expected_count"], total)
                    self.assertEqual(report["tail_hash"], report["expected_tail_hash"])

    def test_multiprocess_concurrent_writes_same_db(self) -> None:
        """Independent OS processes writing concurrently to one file DB preserve chain and seal."""
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "mp_shared.db"
            # Pre-initialize DB schema once so WAL mode is established before parallel storm.
            with JizaiSQLiteHub(db_path) as init_hub:
                AuditChainLedger(init_hub)

            proc_count = 4
            per_proc = 25
            procs = [
                subprocess.Popen(
                    [sys.executable, "-B", "-c", _SUBPROCESS_WORKER, str(db_path), str(pid), str(per_proc)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                for pid in range(proc_count)
            ]
            for proc in procs:
                stdout, stderr = proc.communicate(timeout=30)
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"Worker failed with rc={proc.returncode}\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}",
                )

            with JizaiSQLiteHub(db_path) as verify_hub:
                ledger = AuditChainLedger(verify_hub)
                report = ledger.verify()
                expected_total = proc_count * per_proc
                self.assertTrue(report["ok"], report)
                self.assertEqual(report["count"], expected_total)
                self.assertEqual(report["expected_count"], expected_total)
                self.assertEqual(report["tail_hash"], report["expected_tail_hash"])

                events = verify_hub.list_audit_events(limit=expected_total + 10)
                self.assertEqual(len(events), expected_total)
                seen = {(e["payload"]["worker"], e["payload"]["idx"]) for e in events}
                self.assertEqual(len(seen), expected_total)

    def test_verify_reads_single_consistent_snapshot_during_concurrent_commit(self) -> None:
        """A concurrent commit mid-verify must not cause a count/meta mismatch inside verify()."""
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "snapshot_read.db"
            with JizaiSQLiteHub(db_path) as reader_hub, JizaiSQLiteHub(db_path) as writer_hub:
                reader_ledger = AuditChainLedger(reader_hub)
                writer_ledger = AuditChainLedger(writer_hub)

                for i in range(3):
                    writer_ledger.append("seed", {"i": i})

                original_verify_chain = reader_hub.verify_audit_chain
                injected_once = {"done": False}

                def verify_then_concurrent_write(*, conn: sqlite3.Connection | None = None):
                    res = original_verify_chain(conn=conn)
                    if not injected_once["done"]:
                        injected_once["done"] = True
                        # Commit a 4th event on a second connection while reader holds its
                        # BEGIN DEFERRED snapshot after reading audit_events.
                        writer_ledger.append("concurrent.during.verify", {"i": 3})
                    return res

                reader_hub.verify_audit_chain = verify_then_concurrent_write  # type: ignore[method-assign]
                try:
                    snap_report = reader_ledger.verify()
                finally:
                    reader_hub.verify_audit_chain = original_verify_chain  # type: ignore[method-assign]

                self.assertTrue(injected_once["done"])
                self.assertTrue(snap_report["ok"], snap_report)
                self.assertEqual(snap_report["count"], 3)
                self.assertEqual(snap_report["expected_count"], 3)
                self.assertEqual(snap_report["tail_hash"], snap_report["expected_tail_hash"])

                after_report = reader_ledger.verify()
                self.assertTrue(after_report["ok"], after_report)
                self.assertEqual(after_report["count"], 4)
                self.assertEqual(after_report["expected_count"], 4)

    def test_failed_meta_update_rolls_back_event_and_releases_write_lock(self) -> None:
        """If audit_meta update fails mid-transaction, audit_events rolls back and lock is released."""
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "rollback_atomicity.db"
            with JizaiSQLiteHub(db_path) as hub1, JizaiSQLiteHub(db_path) as hub2:
                ledger1 = AuditChainLedger(hub1)
                ledger2 = AuditChainLedger(hub2)
                h1 = ledger1.append("initial.ok", {"n": 1})

                with hub1.transaction(mode="IMMEDIATE") as conn:
                    conn.execute(
                        """
                        CREATE TRIGGER fail_audit_meta_update
                        BEFORE UPDATE ON audit_meta
                        BEGIN
                            SELECT RAISE(ABORT, 'simulated_meta_failure');
                        END;
                        """
                    )

                with self.assertRaises(sqlite3.DatabaseError):
                    ledger1.append("should.rollback", {"n": 2})

                self.assertFalse(hub1._conn.in_transaction)
                report_after_fail = ledger1.verify()
                self.assertTrue(report_after_fail["ok"], report_after_fail)
                self.assertEqual(report_after_fail["count"], 1)
                self.assertEqual(report_after_fail["expected_count"], 1)
                self.assertEqual(report_after_fail["tail_hash"], h1)

                # Remove the fault trigger from hub2 to also prove hub1 released its write lock.
                with hub2.transaction(mode="IMMEDIATE") as conn:
                    conn.execute("DROP TRIGGER fail_audit_meta_update")

                h2 = ledger2.append("recovered.ok", {"n": 2})
                final_report = ledger1.verify()
                self.assertTrue(final_report["ok"], final_report)
                self.assertEqual(final_report["count"], 2)
                self.assertEqual(final_report["expected_count"], 2)
                self.assertEqual(final_report["tail_hash"], h2)

    def test_truncation_tampering_and_legacy_db_compatibility(self) -> None:
        """Tail/head/full truncation, post-truncation append, tampering, and legacy DBs all behave."""
        with tempfile.TemporaryDirectory() as td:
            # 1) Legacy DB lacking audit_meta table is migrated cleanly on open.
            legacy_db = Path(td) / "legacy.db"
            raw_conn = sqlite3.connect(legacy_db)
            raw_conn.execute(
                """
                CREATE TABLE audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    intent_id TEXT,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            raw_conn.commit()
            raw_conn.close()

            with JizaiSQLiteHub(legacy_db) as hub:
                ledger = AuditChainLedger(hub)
                h1 = ledger.append("evt.1", {"v": 1})
                h2 = ledger.append("evt.2", {"v": 2})
                h3 = ledger.append("evt.3", {"v": 3})
                self.assertTrue(ledger.verify()["ok"])

                # 2) Tail truncation detected even if a new event is subsequently appended.
                with hub.transaction(mode="IMMEDIATE") as conn:
                    conn.execute("DELETE FROM audit_events WHERE seq = 3")
                trunc = ledger.verify()
                self.assertFalse(trunc["ok"])
                self.assertEqual(trunc["count"], 2)
                self.assertEqual(trunc["expected_count"], 3)
                self.assertEqual(trunc["tail_hash"], h2)
                self.assertEqual(trunc["expected_tail_hash"], h3)

                ledger.append("evt.after_trunc", {"v": 4})
                after_append = ledger.verify()
                self.assertFalse(after_append["ok"])
                self.assertEqual(after_append["count"], 3)
                self.assertEqual(after_append["expected_count"], 4)

            # 3) Payload tampering detected.
            tamper_db = Path(td) / "tamper.db"
            with JizaiSQLiteHub(tamper_db) as hub:
                ledger = AuditChainLedger(hub)
                ledger.append("evt.a", {"v": "clean"})
                ledger.append("evt.b", {"v": "ok"})
                with hub.transaction(mode="IMMEDIATE") as conn:
                    conn.execute(
                        "UPDATE audit_events SET payload_json = ? WHERE seq = 1",
                        ('{"v":"tampered"}',),
                    )
                rep = ledger.verify()
                self.assertFalse(rep["ok"])
                self.assertIn("tampered", rep["reason"].lower())

            # 4) Head deletion / broken prev_hash link detected.
            head_db = Path(td) / "head_delete.db"
            with JizaiSQLiteHub(head_db) as hub:
                ledger = AuditChainLedger(hub)
                ledger.append("evt.1", {"v": 1})
                ledger.append("evt.2", {"v": 2})
                with hub.transaction(mode="IMMEDIATE") as conn:
                    conn.execute("DELETE FROM audit_events WHERE seq = 1")
                rep = ledger.verify()
                self.assertFalse(rep["ok"])
                self.assertIn("broken prev_hash", rep["reason"].lower())

            # 5) Full table wipe detected.
            wipe_db = Path(td) / "wipe.db"
            with JizaiSQLiteHub(wipe_db) as hub:
                ledger = AuditChainLedger(hub)
                ledger.append("evt.1", {"v": 1})
                with hub.transaction(mode="IMMEDIATE") as conn:
                    conn.execute("DELETE FROM audit_events")
                rep = ledger.verify()
                self.assertFalse(rep["ok"])
                self.assertEqual(rep["count"], 0)
                self.assertEqual(rep["expected_count"], 1)

            # 6) Invalid transaction mode rejected.
            with JizaiSQLiteHub(":memory:") as mem_hub:
                with self.assertRaises(ValueError):
                    with mem_hub.transaction(mode="INVALID"):
                        pass


if __name__ == "__main__":
    unittest.main()
