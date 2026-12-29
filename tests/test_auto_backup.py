"""Unit tests for SQLite hot snapshots and optional event-throttled auto-backup."""

from __future__ import annotations

import ast
from dataclasses import FrozenInstanceError
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from jizaihou.core.contracts import ActionIntent, ActionReceipt, ChannelTier
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.engine import JizaiEngine
from jizaihou.security.backup import BackupError, BackupPolicy, JizaiBackupManager
from jizaihou.security.taint_gate import AuditChainLedger


def _sha256_file(path: Path) -> tuple[int, str]:
    data = path.read_bytes()
    return len(data), hashlib.sha256(data).hexdigest()


def _try_symlink(link_path: Path, target_path: Path, *, target_is_directory: bool = False) -> bool:
    try:
        os.symlink(target_path, link_path, target_is_directory=target_is_directory)
        return True
    except (OSError, NotImplementedError):
        return False


class TestSQLiteHubSnapshotAndFingerprint(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_backup_fingerprint_tracks_local_and_external_changes(self) -> None:
        db_path = self.root / "jizaihou.db"
        with JizaiSQLiteHub(db_path) as hub:
            fp0 = hub.backup_fingerprint()
            self.assertEqual(
                set(fp0.keys()),
                {"data_version", "audit_count", "audit_tail_hash", "receipt_count", "wal_count"},
            )
            self.assertEqual(fp0, hub.backup_fingerprint())

            # Local non-audit write (meta) must change data_version
            hub.set_meta("backup_probe", "1")
            fp1 = hub.backup_fingerprint()
            self.assertNotEqual(fp1["data_version"], fp0["data_version"])
            self.assertEqual(fp1["audit_count"], 0)

            # Audit + receipt + WAL writes update all counters
            ledger = AuditChainLedger(hub)
            tail_hash = ledger.append("probe.audit", {"k": "v"})
            intent = ActionIntent("i1", "fs", "read", target="doc")
            receipt = ActionReceipt("i1", True, channel_used=ChannelTier.TIER_0_PROGRAMMATIC)
            hub.record_receipt(intent, receipt)
            hub.insert_write_wal(
                {
                    "wal_id": "w1",
                    "slot_id": "s1",
                    "pid": 123,
                    "resolved_path": "hp",
                    "address": "0x1000",
                    "module_name": "app.exe",
                    "module_base": "0x0",
                    "value_type": "i32",
                    "before_bytes": "01000000",
                    "after_bytes": "02000000",
                    "source": "mutate",
                }
            )
            fp2 = hub.backup_fingerprint()
            self.assertEqual(fp2["audit_count"], 1)
            self.assertEqual(fp2["audit_tail_hash"], tail_hash)
            self.assertEqual(fp2["receipt_count"], 1)
            self.assertEqual(fp2["wal_count"], 1)

            # External connection write must also change data_version
            with JizaiSQLiteHub(db_path) as ext_hub:
                ext_hub.set_meta("external_key", "2")
            fp3 = hub.backup_fingerprint()
            self.assertNotEqual(fp3["data_version"], fp2["data_version"])

    def test_snapshot_to_file_db_and_memory_db_atomic_and_verified(self) -> None:
        # 1. File-backed WAL DB
        db_path = self.root / "live.db"
        snap_path = self.root / "snaps" / "hot.db"
        with JizaiSQLiteHub(db_path) as hub:
            ledger = AuditChainLedger(hub)
            ledger.append("evt.one", {"n": 1})
            ledger.append("evt.two", {"n": 2})
            hub.insert_write_wal(
                {
                    "wal_id": "wal-1",
                    "slot_id": "slot-1",
                    "pid": 99,
                    "resolved_path": "gold",
                    "address": "0x2000",
                    "module_name": "game.exe",
                    "module_base": "0x1000",
                    "value_type": "u32",
                    "before_bytes": "0a000000",
                    "after_bytes": "64000000",
                    "source": "mutate",
                }
            )
            info = hub.snapshot_to(snap_path, verify_audit=True)
            self.assertEqual(
                set(info.keys()),
                {
                    "path",
                    "size_bytes",
                    "sha256",
                    "audit_verified",
                    "audit_detail",
                    "audit_count",
                    "wal_count",
                },
            )
            self.assertTrue(info["audit_verified"])
            self.assertEqual(info["audit_count"], 2)
            self.assertEqual(info["wal_count"], 1)

            actual_size, actual_sha = _sha256_file(snap_path)
            self.assertEqual(info["size_bytes"], actual_size)
            self.assertEqual(info["sha256"], actual_sha)
            # Zero leftover temp or WAL sidecars
            leftovers = [p.name for p in snap_path.parent.iterdir()]
            self.assertEqual(leftovers, ["hot.db"])

            # Snapshot is readable in strict read-only URI mode
            ro_conn = sqlite3.connect(f"{snap_path.resolve().as_uri()}?mode=ro", uri=True)
            ro_conn.row_factory = sqlite3.Row
            try:
                ok, _msg = hub.verify_audit_chain(conn=ro_conn)
                self.assertTrue(ok)
                self.assertEqual(ro_conn.execute("SELECT COUNT(*) FROM write_wal").fetchone()[0], 1)
            finally:
                ro_conn.close()

        # 2. :memory: source DB hot backup to disk
        mem_snap = self.root / "mem_snap.db"
        with JizaiSQLiteHub(":memory:") as mem_hub:
            ledger = AuditChainLedger(mem_hub)
            ledger.append("mem.event", {"ok": True})
            mem_info = mem_hub.snapshot_to(mem_snap)
            self.assertTrue(mem_info["audit_verified"])
            self.assertEqual(mem_info["audit_count"], 1)
            self.assertTrue(mem_snap.is_file())

    def test_snapshot_to_rejects_unsafe_paths_and_tampered_chain(self) -> None:
        db_path = self.root / "src.db"
        with JizaiSQLiteHub(db_path) as hub:
            ledger = AuditChainLedger(hub)
            ledger.append("a1", {"v": 1})
            ledger.append("a2", {"v": 2})

            # Unsafe paths: UNC, Win32 device namespace, reserved device names, /dev, live DB, dir, URI
            unsafe_paths = [
                "",
                "   ",
                ":memory:",
                "file:test.db",
                "bad\x00path.db",
                r"\\server\share\snap.db",
                "//server/share/snap.db",
                r"\\.\NUL",
                r"\\?\C:\temp\snap.db",
                "/dev/null",
                str(self.root / "NUL"),
                str(self.root / "CON.db"),
                str(self.root / "COM1" / "snap.db"),
                str(self.root / "snap.db:ads"),
                str(db_path),
                f"{db_path}-wal",
                str(self.root),
            ]
            for bad in unsafe_paths:
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    hub.snapshot_to(bad)

            with self.assertRaises(TypeError):
                hub.snapshot_to(123)  # type: ignore[arg-type]
            with self.assertRaises(TypeError):
                hub.snapshot_to(self.root / "ok.db", verify_audit=1)  # type: ignore[arg-type]

            # Symlink refusal (both real OS symlink if permitted and mocked check)
            real_target = self.root / "real_target.db"
            real_target.write_bytes(b"placeholder")
            link_file = self.root / "link_dest.db"
            if _try_symlink(link_file, real_target):
                with self.assertRaises(ValueError):
                    hub.snapshot_to(link_file)
            with patch("jizaihou.core.storage._is_symlink_or_junction", return_value=True):
                with self.assertRaises(ValueError):
                    hub.snapshot_to(self.root / "mocked_link.db")

            # Tampered audit row must fail verification and leave zero tmp files or clobbered dest
            existing_dest = self.root / "preserved.db"
            existing_dest.write_bytes(b"ORIGINAL")
            with hub.transaction(mode="IMMEDIATE") as conn:
                conn.execute("UPDATE audit_events SET payload_json = '{\"v\":999}' WHERE seq = 1")
            with self.assertRaises(RuntimeError):
                hub.snapshot_to(existing_dest, verify_audit=True)
            self.assertEqual(existing_dest.read_bytes(), b"ORIGINAL")
            self.assertEqual(
                [p.name for p in self.root.glob("preserved.db.tmp.*")],
                [],
            )

            # verify_audit=False explicitly bypasses verification and marks skipped
            unverified = hub.snapshot_to(self.root / "unverified.db", verify_audit=False)
            self.assertFalse(unverified["audit_verified"])
            self.assertEqual(unverified["audit_detail"], "skipped")

        # Closed hub raises RuntimeError
        with self.assertRaises(RuntimeError):
            hub.snapshot_to(self.root / "after_close.db")

    def test_reopen_reloads_file_db_and_refuses_memory_or_active_tx(self) -> None:
        db_path = self.root / "reopen.db"
        with JizaiSQLiteHub(db_path) as hub:
            hub.set_meta("phase", "before")
            self.assertEqual(hub.get_meta("phase"), "before")
            # Active transaction refuses reopen
            with hub.transaction(mode="IMMEDIATE"):
                with self.assertRaises(RuntimeError):
                    hub.reopen()
            # Reopen on open hub and from closed state both succeed and keep WAL pragmas
            hub.reopen()
            self.assertFalse(hub.closed)
            self.assertEqual(hub.journal_mode, "wal")
            self.assertEqual(hub.get_meta("phase"), "before")
            hub.close()
            self.assertTrue(hub.closed)
            hub.reopen()
            self.assertFalse(hub.closed)
            self.assertEqual(hub.get_meta("phase"), "before")

        with JizaiSQLiteHub(":memory:") as mem_hub:
            with self.assertRaises(ValueError):
                mem_hub.reopen()


class TestBackupPolicy(unittest.TestCase):
    def test_defaults_roundtrip_and_strict_validation(self) -> None:
        policy = BackupPolicy()
        self.assertEqual(
            policy.to_dict(),
            {
                "enabled": False,
                "min_interval_sec": 1800.0,
                "audit_delta_threshold": 20,
                "backup_on_close": True,
                "include_signal_corpus": False,
                "max_snapshots": 10,
                "max_total_mb": 128,
            },
        )
        self.assertEqual(BackupPolicy.from_dict(policy.to_dict()), policy)
        self.assertEqual(BackupPolicy.from_dict({"enabled": True}).max_snapshots, 10)
        with self.assertRaises(FrozenInstanceError):
            policy.enabled = True  # type: ignore[misc]

        # Reject bool masquerading as int/float and int masquerading as bool
        bad_types = [
            {"enabled": 1},
            {"backup_on_close": 0},
            {"include_signal_corpus": "false"},
            {"min_interval_sec": True},
            {"min_interval_sec": "60"},
            {"audit_delta_threshold": True},
            {"audit_delta_threshold": 1.5},
            {"max_snapshots": False},
            {"max_total_mb": True},
        ]
        for payload in bad_types:
            with self.subTest(payload=payload), self.assertRaises(TypeError):
                BackupPolicy.from_dict(payload)

        bad_values = [
            {"min_interval_sec": -1.0},
            {"min_interval_sec": float("nan")},
            {"min_interval_sec": float("inf")},
            {"audit_delta_threshold": 0},
            {"max_snapshots": 0},
            {"max_total_mb": 0},
            {"unknown_key": True},
        ]
        for payload in bad_values:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                BackupPolicy.from_dict(payload)

        with self.assertRaises(TypeError):
            BackupPolicy.from_dict(["not-a-mapping"])  # type: ignore[arg-type]


class TestJizaiBackupManager(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "jizai_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.now = 1000.0

    def _clock(self) -> float:
        return self.now

    def test_default_disabled_zero_disk_writes_and_policy_persistence(self) -> None:
        with JizaiSQLiteHub(self.home / "jizaihou.db") as hub:
            mgr = JizaiBackupManager(hub, home=self.home, clock=self._clock)
            self.assertFalse(mgr.policy.enabled)
            self.assertIsNone(mgr.maybe_backup(reason="event"))
            self.assertIsNone(mgr.maybe_backup(reason="close"))
            self.assertEqual(mgr.list_snapshots(), [])
            st = mgr.status()
            self.assertFalse(st["enabled"])
            self.assertFalse(st["policy_persisted"])
            self.assertFalse(st["backup_dir_exists"])
            self.assertEqual(st["snapshot_count"], 0)
            self.assertEqual(mgr.prune()["removed_count"], 0)

            # Neither policy file nor backups directory should exist on disk
            self.assertFalse((self.home / "backup_policy.json").exists())
            self.assertFalse((self.home / "backups").exists())

            # Non-persistent update leaves disk untouched
            mgr.update_policy({"enabled": True, "max_snapshots": 4}, persist=False)
            self.assertTrue(mgr.policy.enabled)
            self.assertFalse((self.home / "backup_policy.json").exists())

            # Persistent update writes atomically and reloads cleanly
            mgr.update_policy({"enabled": True, "max_snapshots": 4, "min_interval_sec": 120}, persist=True)
            self.assertTrue((self.home / "backup_policy.json").is_file())
            self.assertEqual(list(self.home.glob(".backup_policy.json.tmp.*")), [])

            mgr2 = JizaiBackupManager(hub, home=self.home, clock=self._clock)
            self.assertEqual(mgr2.policy, mgr.policy)

            # Invalid update does not mutate state
            with self.assertRaises(TypeError):
                mgr2.update_policy({"max_snapshots": True})
            self.assertEqual(mgr2.policy.max_snapshots, 4)

            # Corrupt persisted policy raises BackupError
            (self.home / "backup_policy.json").write_text("{corrupt", encoding="utf-8")
            with self.assertRaises(BackupError):
                mgr2.load_policy()

    def test_throttling_dedup_close_trigger_and_cross_restart_dedup(self) -> None:
        db_path = self.home / "jizaihou.db"
        with JizaiSQLiteHub(db_path) as hub:
            ledger = AuditChainLedger(hub)
            policy = BackupPolicy(
                enabled=True,
                min_interval_sec=600.0,
                audit_delta_threshold=3,
                backup_on_close=True,
            )
            mgr = JizaiBackupManager(hub, home=self.home, policy=policy, clock=self._clock)

            # Below audit threshold & interval -> throttled
            ledger.append("e1", {"i": 1})
            self.assertIsNone(mgr.maybe_backup(reason="event"))
            ledger.append("e2", {"i": 2})
            self.assertIsNone(mgr.maybe_backup(reason="event"))

            # Reaches audit_delta_threshold=3 -> triggers snapshot #1
            ledger.append("e3", {"i": 3})
            snap1 = mgr.maybe_backup(reason="event")
            self.assertIsNotNone(snap1)
            assert snap1 is not None
            self.assertTrue(snap1["audit_verified"])
            self.assertEqual(snap1["audit_count"], 3)

            # Unchanged DB even after min_interval_sec elapses -> zero disk writes
            self.now += 1200.0
            self.assertIsNone(mgr.maybe_backup(reason="event"))
            self.assertIsNone(mgr.maybe_backup(reason="close"))

            # Single non-audit change after interval elapsed -> triggers snapshot #2
            hub.set_meta("changed_after_interval", "yes")
            snap2 = mgr.maybe_backup(reason="event")
            self.assertIsNotNone(snap2)
            assert snap2 is not None
            self.assertNotEqual(snap2["snapshot_id"], snap1["snapshot_id"])

            # Single change right after backup: event throttled, close triggers
            ledger.append("e4", {"i": 4})
            self.now += 5.0
            self.assertIsNone(mgr.maybe_backup(reason="event"))
            snap3 = mgr.maybe_backup(reason="close")
            self.assertIsNotNone(snap3)
            assert snap3 is not None
            self.assertEqual(snap3["reason"], "close")

            # backup_on_close=False suppresses close trigger
            mgr.update_policy({"backup_on_close": False}, persist=False)
            ledger.append("e5", {"i": 5})
            self.assertIsNone(mgr.maybe_backup(reason="close"))

            # Persist baseline for cross-restart test
            snap4 = mgr.backup_now(reason="manual")
            self.assertEqual(snap4["audit_count"], 5)

        # New process / manager on unchanged DB must skip redundant close backup
        with JizaiSQLiteHub(db_path) as hub2:
            mgr_restarted = JizaiBackupManager(
                hub2,
                home=self.home,
                policy=BackupPolicy(enabled=True, backup_on_close=True),
                clock=self._clock,
            )
            self.assertIsNone(mgr_restarted.maybe_backup(reason="close"))
            # After a write in the restarted session, close backup fires
            hub2.set_meta("after_restart", "1")
            snap5 = mgr_restarted.maybe_backup(reason="close")
            self.assertIsNotNone(snap5)

    def test_verify_snapshot_detects_db_audit_and_manifest_tampering(self) -> None:
        with JizaiSQLiteHub(self.home / "jizaihou.db") as hub:
            ledger = AuditChainLedger(hub)
            ledger.append("sec.one", {"step": 1})
            ledger.append("sec.two", {"step": 2})
            mgr = JizaiBackupManager(hub, home=self.home, clock=self._clock)

            # Manual backup works even while enabled=False
            snap = mgr.backup_now(reason="manual")
            snap_id = snap["snapshot_id"]
            snap_dir = Path(snap["path"])

            ok_report = mgr.verify_snapshot(snap_id)
            self.assertTrue(ok_report["ok"], ok_report)
            self.assertTrue(ok_report["manifest_ok"])
            self.assertTrue(ok_report["db_sha256_ok"])
            self.assertTrue(ok_report["audit_ok"])
            self.assertTrue(ok_report["corpus_ok"])
            self.assertEqual(ok_report["audit_count"], 2)

            # Path traversal snapshot_id rejected
            for bad_id in ("", ".", "..", "../escape", "a/b", r"a\b", "bad..id"):
                with self.subTest(bad_id=bad_id), self.assertRaises(BackupError):
                    mgr.verify_snapshot(bad_id)

            # Missing valid snapshot_id returns ok=False, exists=False
            missing = mgr.verify_snapshot("snap_missing_0001")
            self.assertFalse(missing["ok"])
            self.assertFalse(missing["exists"])

            # 1. Tamper audit_events AND recompute manifest SHA-256 -> audit_ok still catches it!
            db_copy = snap_dir / "jizaihou.db"
            conn = sqlite3.connect(str(db_copy))
            try:
                conn.execute("UPDATE audit_events SET payload_json = '{\"step\":999}' WHERE seq = 1")
                conn.commit()
            finally:
                conn.close()
            tampered_raw = mgr.verify_snapshot(snap_id)
            self.assertFalse(tampered_raw["ok"])
            self.assertFalse(tampered_raw["db_sha256_ok"])
            self.assertFalse(tampered_raw["audit_ok"])

            # Re-sign manifest with tampered DB hash -> chain check still rejects!
            manifest_path = snap_dir / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            new_size, new_sha = _sha256_file(db_copy)
            manifest["db"]["size_bytes"] = new_size
            manifest["db"]["sha256"] = new_sha
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            tampered_resigned = mgr.verify_snapshot(snap_id)
            self.assertFalse(tampered_resigned["ok"])
            self.assertTrue(tampered_resigned["db_sha256_ok"])
            self.assertFalse(tampered_resigned["audit_ok"])

            # 2. Tail truncation against audit_meta seal -> caught by verify_snapshot
            snap2 = mgr.backup_now(reason="manual")
            snap2_dir = Path(snap2["path"])
            db2 = snap2_dir / "jizaihou.db"
            conn2 = sqlite3.connect(str(db2))
            try:
                conn2.execute("DELETE FROM audit_events WHERE seq = 2")
                conn2.commit()
            finally:
                conn2.close()
            m2_path = snap2_dir / "manifest.json"
            m2 = json.loads(m2_path.read_text(encoding="utf-8"))
            s2, h2 = _sha256_file(db2)
            m2["db"]["size_bytes"] = s2
            m2["db"]["sha256"] = h2
            m2["db"]["audit_count"] = 1
            m2_path.write_text(json.dumps(m2), encoding="utf-8")
            trunc_report = mgr.verify_snapshot(snap2["snapshot_id"])
            self.assertFalse(trunc_report["ok"])
            self.assertFalse(trunc_report["audit_ok"])

    def test_signal_corpus_clean_room_archival_and_verification(self) -> None:
        corpus_dir = self.home / "signal_corpus"
        (corpus_dir / "tier_a").mkdir(parents=True)
        (corpus_dir / "tier_c").mkdir(parents=True)
        (corpus_dir / "tier_a" / "ep1.json").write_text('{"episode":"a1"}\n', encoding="utf-8")
        (corpus_dir / "tier_c" / "ep2.json").write_text('{"episode":"c2"}\n', encoding="utf-8")

        with JizaiSQLiteHub(self.home / "jizaihou.db") as hub:
            AuditChainLedger(hub).append("corpus.test", {"ok": True})
            mgr = JizaiBackupManager(
                hub,
                home=self.home,
                policy=BackupPolicy(enabled=True, include_signal_corpus=True),
                clock=self._clock,
            )

            snap = mgr.backup_now(reason="manual")
            self.assertTrue(snap["corpus"]["included"])
            self.assertEqual(snap["corpus"]["file_count"], 2)
            rep = mgr.verify_snapshot(snap["snapshot_id"])
            self.assertTrue(rep["ok"], rep)
            self.assertTrue(rep["corpus_included"])
            self.assertTrue(rep["corpus_ok"])
            self.assertEqual(rep["corpus_file_count"], 2)

            # Tamper tar.gz to inject non-.json member even with recomputed manifest SHA-256
            snap_dir = Path(snap["path"])
            arc_path = snap_dir / "signal_corpus.tar.gz"
            manifest_path = snap_dir / "manifest.json"
            for label, bad_name, bad_type in (
                ("non_json", "tier_a/frame.png", tarfile.REGTYPE),
                ("traversal", "../escape.json", tarfile.REGTYPE),
                ("symlink_member", "tier_a/link.json", tarfile.SYMTYPE),
            ):
                with self.subTest(case=label):
                    with tarfile.open(arc_path, mode="w:gz") as tf:
                        info = tarfile.TarInfo(name=bad_name)
                        info.type = bad_type
                        if bad_type == tarfile.SYMTYPE:
                            info.linkname = "/etc/passwd"
                            tf.addfile(info)
                        else:
                            payload = b"PNGDATA"
                            info.size = len(payload)
                            tf.addfile(info, io.BytesIO(payload))
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    arc_size, arc_sha = _sha256_file(arc_path)
                    manifest["corpus"]["size_bytes"] = arc_size
                    manifest["corpus"]["sha256"] = arc_sha
                    manifest["corpus"]["file_count"] = 1
                    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                    bad_member_rep = mgr.verify_snapshot(snap["snapshot_id"])
                    self.assertFalse(bad_member_rep["ok"])
                    self.assertFalse(bad_member_rep["corpus_ok"])

            # Stray signal_corpus.tar.gz when manifest declares corpus excluded must fail verify
            mgr.update_policy({"include_signal_corpus": False}, persist=False)
            snap_no_corpus = mgr.backup_now(reason="manual")
            self.assertFalse(snap_no_corpus["corpus"]["included"])
            stray_arc = Path(snap_no_corpus["path"]) / "signal_corpus.tar.gz"
            with tarfile.open(stray_arc, mode="w:gz") as tf:
                payload = b"{}"
                info = tarfile.TarInfo(name="tier_a/stray.json")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            stray_rep = mgr.verify_snapshot(snap_no_corpus["snapshot_id"])
            self.assertFalse(stray_rep["ok"])
            self.assertFalse(stray_rep["corpus_ok"])

            # Missing corpus_dir with include_signal_corpus=True succeeds cleanly with included=False
            missing_corpus_mgr = JizaiBackupManager(
                hub,
                home=self.home,
                backup_dir=self.home / "backups_missing_corpus",
                corpus_dir=self.home / "does_not_exist_corpus",
                policy=BackupPolicy(enabled=True, include_signal_corpus=True),
                clock=self._clock,
            )
            snap_missing_corpus = missing_corpus_mgr.backup_now(reason="manual")
            self.assertFalse(snap_missing_corpus["corpus"]["included"])
            self.assertEqual(snap_missing_corpus["corpus"]["reason"], "not_found")
            self.assertTrue(missing_corpus_mgr.verify_snapshot(snap_missing_corpus["snapshot_id"])["ok"])

            mgr.update_policy({"include_signal_corpus": True}, persist=False)

            # Non-.json file inside live signal_corpus must be strictly refused
            bad_png = corpus_dir / "tier_a" / "raw_frame.png"
            bad_png.write_bytes(b"\x89PNG\r\n\x1a\n")
            with self.assertRaises(BackupError):
                mgr.backup_now(reason="manual")
            bad_png.unlink()

            # Symlink inside signal_corpus must be strictly refused (real if OS allows + mocked)
            outside = self.home / "outside.json"
            outside.write_text('{"secret":1}', encoding="utf-8")
            link_json = corpus_dir / "tier_a" / "escape.json"
            if _try_symlink(link_json, outside):
                try:
                    with self.assertRaises(BackupError):
                        mgr.backup_now(reason="manual")
                finally:
                    link_json.unlink()

            orig_is_sym = __import__("jizaihou.security.backup", fromlist=["_is_symlink_or_junction"])._is_symlink_or_junction

            def fake_symlink(path: Path) -> bool:
                if path.name == "ep1.json":
                    return True
                return orig_is_sym(path)

            with patch("jizaihou.security.backup._is_symlink_or_junction", side_effect=fake_symlink):
                with self.assertRaises(BackupError):
                    mgr.backup_now(reason="manual")

            # No leftover staging directories after failed backups
            self.assertEqual(list((self.home / "backups").glob(".staging.*")), [])

    def test_rolling_quota_pruning_by_count_and_total_mb(self) -> None:
        with JizaiSQLiteHub(self.home / "jizaihou.db") as hub:
            ledger = AuditChainLedger(hub)
            mgr = JizaiBackupManager(
                hub,
                home=self.home,
                policy=BackupPolicy(enabled=True, max_snapshots=3, max_total_mb=64),
                clock=self._clock,
            )

            created_ids: list[str] = []
            for idx in range(5):
                ledger.append("quota.evt", {"idx": idx})
                snap = mgr.backup_now(reason="manual")
                created_ids.append(snap["snapshot_id"])

            listed = mgr.list_snapshots()
            self.assertEqual(len(listed), 3)
            # Newest 3 snapshots retained in exact reverse-chronological order
            self.assertEqual([item["snapshot_id"] for item in listed], list(reversed(created_ids[-3:])))

            # Test max_total_mb pruning using ~450 KB DB snapshots under a 1 MB cap
            blob = "X" * 450_000
            hub.set_meta("bulk_pad", blob)
            mgr.update_policy({"max_snapshots": 10, "max_total_mb": 1}, persist=False)
            for idx in range(4):
                ledger.append("mb.evt", {"idx": idx})
                mgr.backup_now(reason="manual")

            after_mb = mgr.list_snapshots()
            self.assertGreaterEqual(len(after_mb), 1)
            self.assertLess(len(after_mb), 4)
            total_bytes = sum(int(item["size_bytes"]) for item in after_mb)
            self.assertLessEqual(total_bytes, 1 * 1024 * 1024)

    def test_memory_hub_and_raw_unsealed_audit_chain_backup(self) -> None:
        mem_backup_dir = self.home / "mem_backups"
        with JizaiSQLiteHub(":memory:") as mem_hub:
            # Raw append_audit_event (seal_meta=False) must still snapshot and verify cleanly
            mem_hub.append_audit_event("raw.kernel", {"ok": True})
            mgr = JizaiBackupManager(
                mem_hub,
                backup_dir=mem_backup_dir,
                policy=BackupPolicy(enabled=True, backup_on_close=True),
                clock=self._clock,
            )
            snap = mgr.maybe_backup(reason="close")
            self.assertIsNotNone(snap)
            assert snap is not None
            rep = mgr.verify_snapshot(snap["snapshot_id"])
            self.assertTrue(rep["ok"], rep)
            self.assertEqual(rep["audit_count"], 1)
            # Duplicate close without changes is skipped
            self.assertIsNone(mgr.maybe_backup(reason="close"))

    def test_restore_snapshot_dry_run_apply_pre_restore_and_post_verify(self) -> None:
        db_path = self.home / "jizaihou.db"
        with JizaiSQLiteHub(db_path) as hub:
            ledger = AuditChainLedger(hub)
            ledger.append("state.v1", {"v": 1})
            hub.set_meta("version_marker", "v1")
            # Even with max_snapshots=1, pre_restore safety snapshot must never prune target snapshot
            mgr = JizaiBackupManager(
                hub,
                home=self.home,
                policy=BackupPolicy(enabled=False, max_snapshots=1, max_total_mb=64),
                clock=self._clock,
            )
            snap_v1 = mgr.backup_now(reason="manual")
            snap_v1_id = snap_v1["snapshot_id"]

            # Advance live DB to v2
            ledger.append("state.v2", {"v": 2})
            hub.set_meta("version_marker", "v2")
            self.assertEqual(len(hub.list_audit_events(limit=10)), 2)

            # 1. Dry-run returns full preflight plan with zero disk writes
            snaps_before = mgr.list_snapshots()
            plan = mgr.restore_snapshot(snap_v1_id, dry_run=True)
            self.assertTrue(plan["ok"])
            self.assertTrue(plan["dry_run"])
            self.assertFalse(plan["applied"])
            self.assertEqual(plan["snapshot_id"], snap_v1_id)
            self.assertEqual(Path(plan["target_db_path"]), db_path.resolve())
            self.assertTrue(plan["will_create_pre_restore_snapshot"])
            self.assertTrue(plan["verify"]["ok"])
            self.assertIsNone(plan["pre_restore_snapshot_id"])
            self.assertIsNone(plan["post_verify_ok"])
            self.assertEqual(mgr.list_snapshots(), snaps_before)
            self.assertEqual(hub.get_meta("version_marker"), "v2")

            # 2. Apply restore: creates pre_restore snapshot, atomically replaces DB, cleans sidecars, reopens & verifies
            applied = mgr.restore_snapshot(snap_v1_id, dry_run=False)
            self.assertTrue(applied["ok"])
            self.assertFalse(applied["dry_run"])
            self.assertTrue(applied["applied"])
            self.assertTrue(applied["post_verify_ok"])
            pre_id = applied["pre_restore_snapshot_id"]
            self.assertIsInstance(pre_id, str)
            assert isinstance(pre_id, str)
            self.assertIsNone(applied["pre_restore_warning"])
            # Live DB is restored to v1 and audit chain is intact
            self.assertEqual(hub.get_meta("version_marker"), "v1")
            self.assertEqual(len(hub.list_audit_events(limit=10)), 1)
            ok_chain, _ = hub.verify_audit_chain()
            self.assertTrue(ok_chain)
            self.assertEqual(list(self.home.glob("*.restore.tmp.*")), [])

            # pre_restore snapshot preserves v2 state and verifies cleanly
            pre_verify = mgr.verify_snapshot(pre_id)
            self.assertTrue(pre_verify["ok"], pre_verify)
            self.assertEqual(pre_verify["audit_count"], 2)

            # 3. Corrupted live audit chain does not block pre_restore + restore recovery
            with hub.transaction(mode="IMMEDIATE") as conn:
                conn.execute("UPDATE audit_events SET payload_json = '{\"tampered\":true}' WHERE seq = 1")
            self.assertFalse(hub.verify_audit_chain()[0])
            recovered = mgr.restore_snapshot(snap_v1_id, dry_run=False)
            self.assertTrue(recovered["ok"])
            self.assertTrue(recovered["post_verify_ok"])
            self.assertIsNotNone(recovered["pre_restore_snapshot_id"])
            self.assertTrue(hub.verify_audit_chain()[0])

            # 4. If pre_restore backup itself fails, restore still proceeds with warning
            with patch.object(mgr, "backup_now", side_effect=BackupError("disk busy")):
                warned = mgr.restore_snapshot(snap_v1_id, dry_run=False)
            self.assertTrue(warned["ok"])
            self.assertIsNone(warned["pre_restore_snapshot_id"])
            self.assertIn("disk busy", str(warned["pre_restore_warning"]))

            # 5. Post-restore verification failure raises BackupError
            real_verify = hub.verify_audit_chain

            def _fail_post_only(*, conn=None):
                if conn is None:
                    return False, "forced post failure"
                return real_verify(conn=conn)

            with patch.object(hub, "verify_audit_chain", side_effect=_fail_post_only):
                with self.assertRaises(BackupError) as ctx:
                    mgr.restore_snapshot(snap_v1_id, dry_run=False)
            self.assertEqual(ctx.exception.code, "post_restore_verify_failed")

    def test_restore_snapshot_rejects_tampered_traversal_memory_and_active_daemon_lock(self) -> None:
        from jizaihou.bridges.engine_daemon import JizaiEngineDaemon

        db_path = self.home / "jizaihou.db"
        with JizaiSQLiteHub(db_path) as hub:
            ledger = AuditChainLedger(hub)
            ledger.append("init.evt", {"n": 1})
            mgr = JizaiBackupManager(hub, home=self.home, clock=self._clock)
            snap = mgr.backup_now(reason="manual")
            snap_id = snap["snapshot_id"]

            # Traversal & non-bool arguments refused
            for bad_id in ("", ".", "..", "../escape", "a/b"):
                with self.assertRaises(BackupError) as ctx:
                    mgr.restore_snapshot(bad_id)
                self.assertEqual(ctx.exception.code, "invalid_snapshot_id")
            with self.assertRaises(TypeError):
                mgr.restore_snapshot(snap_id, dry_run=1)  # type: ignore[arg-type]
            with self.assertRaises(TypeError):
                mgr.restore_snapshot(snap_id, allow_active_daemon="yes")  # type: ignore[arg-type]

            # Missing snapshot refused
            with self.assertRaises(BackupError) as ctx:
                mgr.restore_snapshot("snap_missing_9999")
            self.assertEqual(ctx.exception.code, "snapshot_not_found")

            # Tampered snapshot refused before any live DB change
            snap_tampered = mgr.backup_now(reason="manual")
            tampered_db = Path(snap_tampered["path"]) / "jizaihou.db"
            conn = sqlite3.connect(str(tampered_db))
            try:
                conn.execute("UPDATE audit_events SET payload_json = '{\"bad\":1}' WHERE seq = 1")
                conn.commit()
            finally:
                conn.close()
            with self.assertRaises(BackupError) as ctx:
                mgr.restore_snapshot(snap_tampered["snapshot_id"], dry_run=False)
            self.assertEqual(ctx.exception.code, "snapshot_verification_failed")

        # :memory: hub refused
        with JizaiSQLiteHub(":memory:") as mem_hub:
            AuditChainLedger(mem_hub).append("mem.evt", {"n": 1})
            mem_mgr = JizaiBackupManager(mem_hub, backup_dir=self.home / "mem_bk", clock=self._clock)
            mem_snap = mem_mgr.backup_now(reason="manual")
            with self.assertRaises(BackupError) as ctx:
                mem_mgr.restore_snapshot(mem_snap["snapshot_id"], dry_run=True)
            self.assertEqual(ctx.exception.code, "in_memory_db_unsupported")

        # Active JizaiEngineDaemon holding daemon.lock blocks restore unless allow_active_daemon=True
        with JizaiEngine(home=self.home, load_plugins=False, drivers=()) as engine:
            with JizaiEngineDaemon(engine, port=0) as _daemon:
                with self.assertRaises(BackupError) as ctx_dry:
                    engine.backup_manager.restore_snapshot(snap_id, dry_run=True)
                self.assertEqual(ctx_dry.exception.code, "active_daemon_locked")

                with self.assertRaises(BackupError) as ctx_apply:
                    engine.backup_manager.restore_snapshot(snap_id, dry_run=False)
                self.assertEqual(ctx_apply.exception.code, "active_daemon_locked")

                allowed_plan = engine.backup_manager.restore_snapshot(
                    snap_id, dry_run=True, allow_active_daemon=True
                )
                self.assertTrue(allowed_plan["ok"])
                self.assertTrue(allowed_plan["daemon_lock_active"])
                self.assertTrue(allowed_plan["allow_active_daemon"])

            # After daemon stops, stale daemon.lock file on disk does NOT false-positive
            self.assertTrue((self.home / "daemon.lock").exists())
            plan_after_stop = engine.backup_manager.restore_snapshot(snap_id, dry_run=True)
            self.assertTrue(plan_after_stop["ok"])
            self.assertFalse(plan_after_stop["daemon_lock_active"])

    def test_core_ast_boundary_and_signal_kernel_isolation(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        stdlib = set(sys.stdlib_module_names)

        # 1. jizaihou/core/storage.py strictly imports only stdlib and jizaihou.core.*
        storage_path = repo_root / "jizaihou" / "core" / "storage.py"
        storage_tree = ast.parse(storage_path.read_text(encoding="utf-8"), filename=str(storage_path))
        for node in ast.walk(storage_tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            elif isinstance(node, ast.ImportFrom) and node.level > 0:
                self.fail(f"Unexpected relative import in core/storage.py: {node.module}")
            else:
                continue
            for name in names:
                top = name.split(".", 1)[0]
                self.assertTrue(top in stdlib or top == "jizaihou", f"Forbidden import: {name}")
                if name.startswith("jizaihou."):
                    self.assertTrue(name.startswith("jizaihou.core."), f"Core upward import: {name}")

        # 2. jizaihou/security/backup.py uses only stdlib + jizaihou and never imports frozen signal kernel/bench
        backup_path = repo_root / "jizaihou" / "security" / "backup.py"
        backup_tree = ast.parse(backup_path.read_text(encoding="utf-8"), filename=str(backup_path))
        forbidden_signal = {
            "jizaihou.signal.kernel",
            "jizaihou.signal.benchmark",
            "jizaihou.signal.collector",
            "jizaihou.signal.recorder",
        }
        for node in ast.walk(backup_tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            else:
                continue
            for name in names:
                top = name.split(".", 1)[0]
                self.assertTrue(top in stdlib or top == "jizaihou", f"Forbidden import: {name}")
                self.assertNotIn(name, forbidden_signal)


class _StubBackupDriver:
    name = "stub_backup_driver"
    tier = ChannelTier.TIER_0_PROGRAMMATIC

    def supports(self, intent: ActionIntent) -> bool:
        return intent.domain == "demo"

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=True,
            channel_used=self.tier,
            output={"ok": True, "op": intent.operation},
        )


class TestEngineAutoBackupLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "engine_home"
        self.home.mkdir(parents=True, exist_ok=True)

    def test_lazy_exports_and_default_disabled_zero_disk_writes(self) -> None:
        import jizaihou

        for symbol, target in (
            ("BackupError", BackupError),
            ("BackupPolicy", BackupPolicy),
            ("JizaiBackupManager", JizaiBackupManager),
        ):
            self.assertIn(symbol, jizaihou.__all__)
            self.assertIs(getattr(jizaihou, symbol), target)

        with JizaiEngine(home=self.home, load_plugins=False, drivers=(_StubBackupDriver(),)) as engine:
            self.assertIsNone(engine._backup_manager)
            st = engine.status()
            self.assertIn("auto_backup", st)
            self.assertFalse(st["auto_backup"]["enabled"])
            self.assertEqual(st["auto_backup"]["snapshot_count"], 0)
            # status() stays zero-overhead / lazy when disabled and no policy/backups exist
            self.assertIsNone(engine._backup_manager)

            receipt = engine.execute(ActionIntent("e0", "demo", "ping", target="slot"))
            self.assertTrue(receipt.ok)
            self.assertIsNone(engine._backup_manager)

        # Even after close(), default disabled state performs zero backup disk writes
        self.assertFalse((self.home / "backup_policy.json").exists())
        self.assertFalse((self.home / "backups").exists())

    def test_engine_execute_event_throttling_and_close_backup(self) -> None:
        engine = JizaiEngine(home=self.home, load_plugins=False, drivers=(_StubBackupDriver(),))
        try:
            engine.backup_manager.update_policy(
                {
                    "enabled": True,
                    "min_interval_sec": 3600.0,
                    "audit_delta_threshold": 2,
                    "backup_on_close": True,
                },
                persist=True,
            )
            # 1st execute -> delta 1 < 2 -> throttled
            r1 = engine.execute(ActionIntent("e1", "demo", "ping", target="slot"))
            self.assertTrue(r1.ok)
            self.assertEqual(len(engine.backup_manager.list_snapshots()), 0)

            # 2nd execute -> delta 2 >= 2 -> triggers event snapshot
            r2 = engine.execute(ActionIntent("e2", "demo", "ping", target="slot"))
            self.assertTrue(r2.ok)
            snaps_after_e2 = engine.backup_manager.list_snapshots()
            self.assertEqual(len(snaps_after_e2), 1)
            self.assertEqual(snaps_after_e2[0]["reason"], "event")
            self.assertTrue(snaps_after_e2[0]["audit_verified"])

            status_summary = engine.status()["auto_backup"]
            self.assertTrue(status_summary["enabled"])
            self.assertEqual(status_summary["snapshot_count"], 1)
            self.assertEqual(status_summary["last_reason"], "event")

            # 3rd execute -> delta 1 < 2 -> throttled on event, will be flushed on close()
            r3 = engine.execute(ActionIntent("e3", "demo", "ping", target="slot"))
            self.assertTrue(r3.ok)
            self.assertEqual(len(engine.backup_manager.list_snapshots()), 1)
        finally:
            engine.close()

        with JizaiSQLiteHub(home=self.home) as hub:
            mgr = JizaiBackupManager(hub, home=self.home)
            snaps = mgr.list_snapshots()
            self.assertEqual(len(snaps), 2)
            self.assertEqual(snaps[0]["reason"], "close")
            rep = mgr.verify_snapshot(snaps[0]["snapshot_id"])
            self.assertTrue(rep["ok"], rep)

    def test_engine_close_detects_persisted_policy_without_accessing_property(self) -> None:
        # Persist enabled policy first via standalone manager
        with JizaiSQLiteHub(home=self.home) as hub:
            JizaiBackupManager(hub, home=self.home).update_policy(
                {"enabled": True, "backup_on_close": True, "min_interval_sec": 3600.0},
                persist=True,
            )

        # Fresh engine: NEVER touch engine.backup_manager or engine.status() before close()
        engine = JizaiEngine(home=self.home, load_plugins=False, drivers=(_StubBackupDriver(),))
        self.assertIsNone(engine._backup_manager)
        receipt = engine.execute(ActionIntent("lazy-close-1", "demo", "ping", target="slot"))
        self.assertTrue(receipt.ok)
        self.assertIsNone(engine._backup_manager)
        engine.close()

        with JizaiSQLiteHub(home=self.home) as hub:
            mgr = JizaiBackupManager(hub, home=self.home)
            snaps = mgr.list_snapshots()
            self.assertEqual(len(snaps), 1)
            self.assertEqual(snaps[0]["reason"], "close")
            self.assertTrue(mgr.verify_snapshot(snaps[0]["snapshot_id"])["ok"])

        # Reopen engine with zero DB writes -> close() must skip redundant snapshot
        engine2 = JizaiEngine(home=self.home, load_plugins=False, drivers=(_StubBackupDriver(),))
        self.assertIsNone(engine2._backup_manager)
        engine2.close()

        with JizaiSQLiteHub(home=self.home) as hub:
            self.assertEqual(len(JizaiBackupManager(hub, home=self.home).list_snapshots()), 1)

    def test_engine_close_backup_exception_never_blocks_kernel_close(self) -> None:
        engine = JizaiEngine(home=self.home, load_plugins=False, drivers=(_StubBackupDriver(),))
        engine.backup_manager.update_policy({"enabled": True, "backup_on_close": True}, persist=False)
        with patch.object(engine.backup_manager, "maybe_backup", side_effect=BackupError("disk full")):
            with self.assertLogs("jizaihou.engine", level="WARNING"):
                engine.close()
        self.assertTrue(engine.kernel.storage.closed)

    def test_disable_plugins_isolation_never_imports_signal_corpus_modules(self) -> None:
        import subprocess

        script = """
import sys
from pathlib import Path
from jizaihou.engine import JizaiEngine

home = Path(sys.argv[1])
with JizaiEngine(home=home, load_plugins=False, drivers=[]) as engine:
    st = engine.status()
    assert st["auto_backup"]["enabled"] is False
    bst = engine.backup_manager.status()
    assert bst["enabled"] is False

for mod in (
    "jizaihou.signal.benchmark",
    "jizaihou.signal.collector",
    "jizaihou.signal.recorder",
    "jizaihou.bridges.web_ui_audit",
):
    assert mod not in sys.modules, f"Unexpected import under DISABLE_PLUGINS=1: {mod}"
"""
        env = dict(os.environ, JIZAIHOU_DISABLE_PLUGINS="1", PYTHONIOENCODING="utf-8")
        proc = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", "-c", script, str(self.home)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


class TestBackupCli(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "cli_home"
        self.home.mkdir(parents=True, exist_ok=True)

    def _run_cli(self, *args: str) -> tuple[int, dict[str, object]]:
        from contextlib import redirect_stdout
        from jizaihou.cli import main as cli_main

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--home", str(self.home), *args])
        return rc, json.loads(buf.getvalue())

    def test_cli_backup_status_config_run_list_verify(self) -> None:
        # 1. Default status: disabled, zero policy/backup disk artifacts
        rc, st = self._run_cli("backup", "status", "--json")
        self.assertEqual(rc, 0)
        self.assertFalse(st["enabled"])
        self.assertFalse(st["policy_persisted"])
        self.assertEqual(st["snapshot_count"], 0)
        self.assertFalse((self.home / "backup_policy.json").exists())
        self.assertFalse((self.home / "backups").exists())

        # 2. Verify with no snapshots returns exit code 1 cleanly
        rc, no_snap = self._run_cli("backup", "verify", "--json")
        self.assertEqual(rc, 1)
        self.assertFalse(no_snap["ok"])

        # 3. Config updates persist all fields without creating spurious snapshot
        rc, cfg = self._run_cli(
            "backup",
            "config",
            "--enable",
            "--include-signal-corpus",
            "--no-backup-on-close",
            "--max-snapshots",
            "5",
            "--max-total-mb",
            "32",
            "--min-interval-sec",
            "60",
            "--audit-delta-threshold",
            "5",
            "--json",
        )
        self.assertEqual(rc, 0)
        self.assertTrue(cfg["ok"])
        self.assertTrue(cfg["enabled"])
        self.assertTrue(cfg["policy_persisted"])
        self.assertEqual(cfg["snapshot_count"], 0)
        self.assertEqual(
            cfg["policy"],
            {
                "enabled": True,
                "min_interval_sec": 60.0,
                "audit_delta_threshold": 5,
                "backup_on_close": False,
                "include_signal_corpus": True,
                "max_snapshots": 5,
                "max_total_mb": 32,
            },
        )

        # Toggle flags back via disable / no-signal-corpus / backup-on-close
        rc, cfg2 = self._run_cli(
            "backup", "config", "--disable", "--no-signal-corpus", "--backup-on-close", "--json"
        )
        self.assertEqual(rc, 0)
        self.assertFalse(cfg2["enabled"])
        self.assertFalse(cfg2["policy"]["include_signal_corpus"])
        self.assertTrue(cfg2["policy"]["backup_on_close"])

        # 4. Run manual snapshot, list, verify explicit & default latest
        rc, run_out = self._run_cli("backup", "run", "--reason", "cli_manual", "--json")
        self.assertEqual(rc, 0)
        self.assertTrue(run_out["ok"])
        self.assertTrue(run_out["audit_verified"])
        snap_id = str(run_out["snapshot_id"])

        rc, list_out = self._run_cli("backup", "list", "--limit", "10", "--json")
        self.assertEqual(rc, 0)
        self.assertTrue(list_out["ok"])
        self.assertEqual(list_out["count"], 1)
        self.assertEqual(list_out["snapshots"][0]["snapshot_id"], snap_id)

        rc, ver_explicit = self._run_cli("backup", "verify", snap_id, "--json")
        self.assertEqual(rc, 0)
        self.assertTrue(ver_explicit["ok"])

        rc, ver_latest = self._run_cli("backup", "verify", "--json")
        self.assertEqual(rc, 0)
        self.assertTrue(ver_latest["ok"])
        self.assertEqual(ver_latest["snapshot_id"], snap_id)

        # 5. Invalid options fail cleanly with exit code 1
        for bad_args in (
            ("backup", "config", "--max-snapshots", "0", "--json"),
            ("backup", "config", "--min-interval-sec", "-1", "--json"),
            ("backup", "list", "--limit", "0", "--json"),
            ("backup", "verify", "../escape", "--json"),
            ("backup", "restore", "../escape", "--json"),
        ):
            with self.subTest(bad_args=bad_args):
                bad_rc, bad_out = self._run_cli(*bad_args)
                self.assertEqual(bad_rc, 1)
                self.assertFalse(bad_out["ok"])

    def test_cli_backup_restore_default_dry_run_apply_and_daemon_guard(self) -> None:
        from jizaihou.bridges.engine_daemon import JizaiEngineDaemon

        with JizaiSQLiteHub(home=self.home) as hub:
            AuditChainLedger(hub).append("cli.v1", {"v": 1})
            hub.set_meta("cli_state", "v1")

        rc, run_out = self._run_cli("backup", "run", "--reason", "cli_seed", "--json")
        self.assertEqual(rc, 0)
        snap_id = str(run_out["snapshot_id"])

        with JizaiSQLiteHub(home=self.home) as hub:
            AuditChainLedger(hub).append("cli.v2", {"v": 2})
            hub.set_meta("cli_state", "v2")

        # Default restore command (no --apply) MUST be dry-run and never modify live DB
        rc_default, out_default = self._run_cli("backup", "restore", snap_id, "--json")
        self.assertEqual(rc_default, 0)
        self.assertTrue(out_default["ok"])
        self.assertTrue(out_default["dry_run"])
        self.assertFalse(out_default["applied"])

        rc_dry, out_dry = self._run_cli("backup", "restore", snap_id, "--dry-run", "--json")
        self.assertEqual(rc_dry, 0)
        self.assertTrue(out_dry["dry_run"])

        with JizaiSQLiteHub(home=self.home) as hub:
            self.assertEqual(hub.get_meta("cli_state"), "v2")

        # Active daemon blocks CLI restore until --allow-active-daemon is provided
        with JizaiEngine(home=self.home, load_plugins=False, drivers=()) as engine:
            with JizaiEngineDaemon(engine, port=0):
                rc_locked, out_locked = self._run_cli("backup", "restore", snap_id, "--json")
                self.assertEqual(rc_locked, 1)
                self.assertFalse(out_locked["ok"])
                self.assertEqual(out_locked.get("error_code"), "active_daemon_locked")

                rc_allow, out_allow = self._run_cli(
                    "backup", "restore", snap_id, "--dry-run", "--allow-active-daemon", "--json"
                )
                self.assertEqual(rc_allow, 0)
                self.assertTrue(out_allow["ok"])
                self.assertTrue(out_allow["daemon_lock_active"])

        # Explicit --apply overwrites live DB, leaves pre_restore snapshot, and verifies chain
        rc_apply, out_apply = self._run_cli("backup", "restore", snap_id, "--apply", "--json")
        self.assertEqual(rc_apply, 0)
        self.assertTrue(out_apply["ok"])
        self.assertFalse(out_apply["dry_run"])
        self.assertTrue(out_apply["applied"])
        self.assertTrue(out_apply["post_verify_ok"])
        self.assertTrue(out_apply["pre_restore_snapshot_id"])

        with JizaiSQLiteHub(home=self.home) as hub:
            self.assertEqual(hub.get_meta("cli_state"), "v1")
            self.assertTrue(hub.verify_audit_chain()[0])

    def test_cli_backup_subprocess_isolates_signal_corpus_and_plugins(self) -> None:
        import subprocess

        script = """
import io, json, sys
from contextlib import redirect_stdout
from jizaihou.cli import main

buf = io.StringIO()
with redirect_stdout(buf):
    rc = main(["--home", sys.argv[1], "backup", "status", "--json"])
assert rc == 0
data = json.loads(buf.getvalue())
assert data["enabled"] is False
for mod in (
    "jizaihou.signal.benchmark",
    "jizaihou.signal.collector",
    "jizaihou.signal.recorder",
    "jizaihou.bridges.web_ui_audit",
):
    assert mod not in sys.modules, f"Unexpected import: {mod}"
"""
        env = dict(os.environ, JIZAIHOU_DISABLE_PLUGINS="1", PYTHONIOENCODING="utf-8")
        proc = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", "-c", script, str(self.home)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


class TestAuditWebBackupRoutesAndUi(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "web_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.env = patch.dict(
            os.environ,
            {"JIZAIHOU_DISABLE_PLUGINS": "0", "JIZAIHOU_DISABLED_PLUGINS": ""},
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.engine = JizaiEngine(home=self.home, load_plugins=False, drivers=(_StubBackupDriver(),))
        self.addCleanup(self.engine.close)
        from jizaihou.bridges.web_ui import JizaiWebWorkbench

        self.ui = JizaiWebWorkbench(
            self.engine, token="admin-backup-tok", read_only_token="reader-backup-tok"
        ).start()
        self.addCleanup(self.ui.stop)

    def _call(
        self,
        path: str,
        *,
        method: str = "GET",
        token: str | None = "admin-backup-tok",
        body: object | None = None,
    ) -> tuple[int, dict[str, object]]:
        import http.client
        from contextlib import closing

        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request(method, path, body=raw, headers=headers)
            with conn.getresponse() as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_web_backup_routes_auth_reader_403_audit_and_static_boundaries(self) -> None:
        from jizaihou.bridges.web_ui import _BUILTIN_UI_PLUGINS

        # Plugin / panel counts remain strictly frozen (18 plugins / 15 nav panels)
        self.assertEqual(len(_BUILTIN_UI_PLUGINS), 18)
        manifest = self.ui.manifest()
        nav_panels = {
            p["id"] for p in manifest["plugins"] if p.get("kind") == "panel"
        } - {"daemon", "evidence"}
        self.assertEqual(len(nav_panels), 15)

        # Unauthenticated requests -> 401
        for method, path in (
            ("GET", "/api/audit/health"),
            ("GET", "/api/audit/backup/status"),
            ("POST", "/api/audit/backup/config"),
            ("POST", "/api/audit/backup/run"),
            ("POST", "/api/audit/backup/verify"),
            ("POST", "/api/audit/backup/restore"),
        ):
            self.assertEqual(self._call(path, method=method, token=None)[0], 401, path)

        # Read-only GET status & GET health succeed for reader & admin with zero disk writes
        for tok in ("reader-backup-tok", "admin-backup-tok"):
            code, st = self._call("/api/audit/backup/status", token=tok)
            self.assertEqual(code, 200)
            self.assertFalse(st["enabled"])
            self.assertEqual(st["snapshots"], [])
            self.assertIn("self_health", st)
            self.assertEqual(st["self_health"]["pid"], os.getpid())
            hcode, hst = self._call("/api/audit/health", token=tok)
            self.assertEqual(hcode, 200)
            self.assertTrue(hst["ok"])
            self.assertIn("self_health", hst)
            self.assertNotIn("top_processes", hst)
        self.assertFalse((self.home / "backup_policy.json").exists())
        self.assertFalse((self.home / "backups").exists())

        for bad_q in ("?limit=0", "?limit=201", "?limit=abc", "?foo=1"):
            self.assertEqual(self._call("/api/audit/backup/status" + bad_q)[0], 400, bad_q)
        for bad_hq in ("?top_processes=2", "?foo=1"):
            self.assertEqual(self._call("/api/audit/health" + bad_hq)[0], 400, bad_hq)

        # Reader token strictly blocked with 403 on write routes (including restore)
        self.assertEqual(
            self._call("/api/audit/backup/config", method="POST", token="reader-backup-tok", body={"enabled": True}),
            (403, {"error": "readonly_token"}),
        )
        self.assertEqual(
            self._call("/api/audit/backup/run", method="POST", token="reader-backup-tok", body={}),
            (403, {"error": "readonly_token"}),
        )
        self.assertEqual(
            self._call(
                "/api/audit/backup/restore",
                method="POST",
                token="reader-backup-tok",
                body={"snapshot_id": "snap_any", "dry_run": True},
            ),
            (403, {"error": "readonly_token"}),
        )
        self.assertFalse((self.home / "backup_policy.json").exists())
        self.assertFalse((self.home / "backups").exists())

        # Admin config rejects invalid payloads with HTTP 400
        for bad_body in (
            {},
            {"unknown": 1},
            {"enabled": 1},
            {"max_snapshots": 0},
            {"max_snapshots": True},
            {"min_interval_sec": -1},
            {"audit_delta_threshold": 0},
        ):
            with self.subTest(bad_body=bad_body):
                self.assertEqual(
                    self._call("/api/audit/backup/config", method="POST", body=bad_body)[0],
                    400,
                )

        # Admin config persists policy and appends audit event
        code, cfg_res = self._call(
            "/api/audit/backup/config",
            method="POST",
            body={"enabled": True, "max_snapshots": 6, "include_signal_corpus": False},
        )
        self.assertEqual(code, 200)
        self.assertTrue(cfg_res["ok"])
        self.assertTrue(cfg_res["enabled"])
        self.assertEqual(cfg_res["policy"]["max_snapshots"], 6)
        self.assertTrue((self.home / "backup_policy.json").is_file())

        # Admin run rejects invalid payloads with HTTP 400
        for bad_run in ({"extra": 1}, {"reason": ""}, {"reason": 123}, {"verify_audit": "yes"}):
            with self.subTest(bad_run=bad_run):
                self.assertEqual(
                    self._call("/api/audit/backup/run", method="POST", body=bad_run)[0],
                    400,
                )

        # Admin run creates verified snapshot and appends audit event
        code, run_res = self._call("/api/audit/backup/run", method="POST", body={"reason": "ui_test"})
        self.assertEqual(code, 200)
        self.assertTrue(run_res["ok"])
        snap_id = str(run_res["snapshot"]["snapshot_id"])
        self.assertTrue(run_res["snapshot"]["audit_verified"])

        # Audit events recorded and chain intact
        event_types = [ev["event_type"] for ev in self.engine.kernel.storage.list_audit_events(limit=20)]
        self.assertIn("backup_config_updated", event_types)
        self.assertIn("backup_snapshot_created", event_types)
        self.assertTrue(self.engine.verify_audit()["ok"])

        # Verify route works for BOTH reader and admin tokens (read_only=True)
        for tok in ("reader-backup-tok", "admin-backup-tok"):
            code, ver_res = self._call(
                "/api/audit/backup/verify",
                method="POST",
                token=tok,
                body={"snapshot_id": snap_id},
            )
            self.assertEqual(code, 200)
            self.assertTrue(ver_res["ok"])
            self.assertTrue(ver_res["audit_ok"])

        # Verify route rejects invalid snapshot_id with 400 and handles missing ID cleanly
        for bad_ver in ({}, {"snapshot_id": ""}, {"snapshot_id": 123}, {"snapshot_id": "../escape"}, {"snapshot_id": snap_id, "extra": 1}):
            with self.subTest(bad_ver=bad_ver):
                self.assertEqual(
                    self._call("/api/audit/backup/verify", method="POST", body=bad_ver)[0],
                    400,
                )
        code, miss_res = self._call(
            "/api/audit/backup/verify",
            method="POST",
            token="reader-backup-tok",
            body={"snapshot_id": "snap_nonexistent_0001"},
        )
        self.assertEqual(code, 200)
        self.assertFalse(miss_res["ok"])
        self.assertFalse(miss_res["exists"])

        # Restore route validation (400 / 404 / 409) & dry_run default + apply audit trail
        for bad_rst in (
            {},
            {"snapshot_id": ""},
            {"snapshot_id": 123},
            {"snapshot_id": "../escape"},
            {"snapshot_id": snap_id, "dry_run": "yes"},
            {"snapshot_id": snap_id, "allow_active_daemon": 1},
            {"snapshot_id": snap_id, "extra": True},
        ):
            with self.subTest(bad_rst=bad_rst):
                self.assertEqual(
                    self._call("/api/audit/backup/restore", method="POST", body=bad_rst)[0],
                    400,
                )
        self.assertEqual(
            self._call(
                "/api/audit/backup/restore",
                method="POST",
                body={"snapshot_id": "snap_nonexistent_0001"},
            ),
            (404, {"error": "snapshot_not_found"}),
        )

        # Write a marker after snap_id so we can prove dry_run leaves it intact and apply rolls it back
        self.engine.kernel.storage.set_meta("web_restore_marker", "after_snap")
        code, dry_rst = self._call(
            "/api/audit/backup/restore",
            method="POST",
            body={"snapshot_id": snap_id},
        )
        self.assertEqual(code, 200)
        self.assertTrue(dry_rst["ok"])
        self.assertTrue(dry_rst["dry_run"])
        self.assertFalse(dry_rst["applied"])
        self.assertEqual(self.engine.kernel.storage.get_meta("web_restore_marker"), "after_snap")

        # Apply restore via Web API -> replaces DB, records backup_snapshot_restored audit event, chain stays intact
        code, apply_rst = self._call(
            "/api/audit/backup/restore",
            method="POST",
            body={"snapshot_id": snap_id, "dry_run": False},
        )
        self.assertEqual(code, 200)
        self.assertTrue(apply_rst["ok"])
        self.assertFalse(apply_rst["dry_run"])
        self.assertTrue(apply_rst["applied"])
        self.assertTrue(apply_rst["post_verify_ok"])
        self.assertTrue(apply_rst["pre_restore_snapshot_id"])
        self.assertIn("self_health", apply_rst)
        self.assertIsNone(self.engine.kernel.storage.get_meta("web_restore_marker"))
        post_events = [ev["event_type"] for ev in self.engine.kernel.storage.list_audit_events(limit=20)]
        self.assertIn("backup_snapshot_restored", post_events)
        self.assertTrue(self.engine.verify_audit()["ok"])

        # Tampered snapshot restore returns 409 snapshot_verification_failed
        tampered_snap = self.engine.backup_manager.backup_now(reason="tamper_web_test")
        tconn = sqlite3.connect(str(Path(tampered_snap["path"]) / "jizaihou.db"))
        try:
            tconn.execute("UPDATE audit_events SET payload_json = '{\"bad\":1}' WHERE seq = 1")
            tconn.commit()
        finally:
            tconn.close()
        self.assertEqual(
            self._call(
                "/api/audit/backup/restore",
                method="POST",
                body={"snapshot_id": tampered_snap["snapshot_id"], "dry_run": True},
            ),
            (409, {"error": "snapshot_verification_failed"}),
        )

        # Backup directory & _versions are never exposed via static hosting
        for forbidden_static in (
            f"/backups/{snap_id}/jizaihou.db",
            "/_versions/engine_pre_auto_backup.py",
            "/plugins/_versions/audit.js",
        ):
            self.assertEqual(self._call(forbidden_static)[0], 403, forbidden_static)

    def test_disabled_plugins_mode_blocks_audit_backup_routes_and_imports(self) -> None:
        from jizaihou.bridges.web_ui import JizaiWebWorkbench

        with patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "1"}), patch(
            "importlib.import_module", wraps=__import__("importlib").import_module
        ) as loader:
            bare_ui = JizaiWebWorkbench(self.engine, token="bare-tok").start()
            self.addCleanup(bare_ui.stop)
            self.assertFalse(
                any(call.args[0] == "jizaihou.bridges.web_ui_audit" for call in loader.call_args_list)
            )
            import http.client
            from contextlib import closing

            for method, path in (
                ("GET", "/api/audit/health"),
                ("GET", "/api/audit/backup/status"),
                ("POST", "/api/audit/backup/config"),
                ("POST", "/api/audit/backup/run"),
                ("POST", "/api/audit/backup/verify"),
                ("POST", "/api/audit/backup/restore"),
            ):
                with closing(http.client.HTTPConnection(bare_ui.host, bare_ui.port, timeout=3)) as conn:
                    conn.request(method, path, headers={"Authorization": "Bearer bare-tok"})
                    with conn.getresponse() as resp:
                        resp.read()
                        self.assertEqual(resp.status, 404, path)

    def test_audit_js_css_csp_static_and_backup_dom_flow(self) -> None:
        import re
        import shutil
        import subprocess

        assets = Path(__file__).resolve().parents[1] / "jizaihou" / "bridges" / "ui_assets" / "plugins"
        js_src = (assets / "audit.js").read_text(encoding="utf-8")
        css_src = (assets / "audit.css").read_text(encoding="utf-8")
        combined = js_src + "\n" + css_src

        # Strict CSP static scan: zero innerHTML, .style, style=, eval, localStorage, data:, external URLs, hardcoded colors
        for forbidden in ("innerHTML", ".style", "style=", "eval(", "localStorage", "sessionStorage", "data:"):
            self.assertNotIn(forbidden, combined, f"CSP forbidden token found: {forbidden}")
        self.assertNotRegex(combined, r"https?://|(?<!:)//[a-z]+\.")
        self.assertNotRegex(combined, r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(")

        if not shutil.which("node"):
            return

        script = r'''
import assert from 'node:assert/strict';
class Element {
  constructor(tag) {
    this.tagName = tag; this.children = []; this.dataset = {}; this.value = ''; this.checked = false; this._text = '';
    this.classList = {toggle: (cls, on) => {
      const names = new Set((this.className || '').split(' ').filter(Boolean));
      if (on) names.add(cls); else names.delete(cls); this.className = [...names].join(' ');
    }};
  }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(n => n.textContent).join(''); }
  append(...nodes) { for (const n of nodes) { n.parent = this; this.children.push(n); } }
  replaceChildren(...nodes) { this.children = []; this._text = ''; this.append(...nodes); }
  setAttribute(key, value) { this[key] = value; }
  querySelectorAll() { return []; }
}
const head = new Element('head');
globalThis.document = {head, hidden: false, createElement: tag => new Element(tag),
  getElementById: id => head.children.find(el => el.id === id)};
const {activate} = await import('data:text/javascript;base64,' + Buffer.from(MODULE).toString('base64'));
const all = el => [el, ...el.children.flatMap(all)];
const findBtn = (root, text) => all(root).find(el => el.tagName === 'button' && el.textContent === text);
const flush = async () => { for (let i = 0; i < 6; i++) await new Promise(r => setImmediate(r)); };

for (const role of ['read_only', 'admin']) {
  const panels = new Map(), calls = [];
  const snap = {
    snapshot_id: 'snap_20261225T000000_0001_abc123',
    created_at: '2026-12-25T00:00:00+00:00',
    reason: 'manual_ui',
    size_bytes: 12288,
    db_sha256: 'a'.repeat(64),
    audit_verified: true,
    audit_count: 3,
    corpus_included: false,
    corpus_file_count: 0,
    manifest_valid: true,
  };
  const policy = {
    enabled: false, min_interval_sec: 1800, audit_delta_threshold: 20,
    backup_on_close: true, include_signal_corpus: false, max_snapshots: 10, max_total_mb: 128,
  };
  const health = {
    pid: 4321,
    status: role === 'read_only' ? 'warn' : 'ok',
    rss_bytes: 64 * 1024 * 1024,
    rss_mb: 64.0,
    thread_count: 5,
    db_bytes: 16384,
    wal_bytes: role === 'read_only' ? 40 * 1024 * 1024 : 4096,
    shm_bytes: 32768,
    wal_warning: role === 'read_only',
    active_sessions: 2,
    warnings: role === 'read_only' ? ['WAL exceeds 32 MiB'] : [],
  };
  globalThis.window = {confirm: () => true};
  const ctx = {
    manifest: {auth_role: role, read_only: role === 'read_only', plugins: []},
    registerPanel: (id, spec) => panels.set(id, spec),
    registerPopout: () => {},
    api: async (path, options = {}) => {
      const body = options.body ? JSON.parse(options.body) : null;
      calls.push({path, method: options.method || 'GET', body, signal: options.signal});
      if (path === '/api/audit/backup/status') return {enabled: policy.enabled, policy, snapshot_count: 1, total_mb: 0.01, snapshots: [snap], self_health: health};
      if (path === '/api/audit/backup/config') { Object.assign(policy, body); return {ok: true, enabled: policy.enabled, policy, snapshot_count: 1, total_mb: 0.01, snapshots: [snap], self_health: health}; }
      if (path === '/api/audit/backup/run') return {ok: true, snapshot: snap, status: {enabled: policy.enabled, policy, snapshot_count: 1, total_mb: 0.01}, snapshots: [snap], self_health: health};
      if (path === '/api/audit/backup/verify') return {ok: true, snapshot_id: body.snapshot_id, audit_ok: true, audit_count: 3, corpus_included: false, corpus_file_count: 0, errors: []};
      if (path === '/api/audit/backup/restore') {
        if (body.dry_run !== false) {
          return {ok: true, dry_run: true, applied: false, snapshot_id: body.snapshot_id, target_db_path: '/tmp/jizaihou.db', will_create_pre_restore_snapshot: true, source_snapshot: {audit_count: 3}};
        }
        return {ok: true, dry_run: false, applied: true, snapshot_id: body.snapshot_id, pre_restore_snapshot_id: 'snap_pre_001', post_verify_ok: true, status: {enabled: policy.enabled, policy, snapshot_count: 2, total_mb: 0.02}, snapshots: [snap], self_health: health};
      }
      if (path.includes('/verify')) return {ok: true, reason: 'ok', checked_at: 'now', count: 0, broken_at: null};
      if (path.includes('/skills/')) return {supported: true, skills: []};
      if (path.includes('/overview')) return {skill_count: 0, candidate_counts: {}, candidates: [], candidate_window_limit: 500, signal_rule_count: 0, signal_rules: [], ooda_loop_count: 0, ooda_loops: [], audit: {ok: true, count: 0}};
      if (path.includes('/receipts')) return {supported: true, receipts: [], has_more: false};
      return {records: [], has_more: false, window_limit: 500};
    },
  };
  activate(ctx);
  const host = new Element('main');
  const dispose = panels.get('audit').mount(ctx, host);
  await flush();
  assert(findBtn(host, '自动备份'));
  findBtn(host, '自动备份').onclick();
  assert(host.textContent.includes('自动备份已关闭'));
  assert(host.textContent.includes('PID 4321'));
  assert(host.textContent.includes('线程 5'));
  assert(findBtn(host, '一键验链'));
  await findBtn(host, '一键验链').onclick();
  await flush();
  const verCall = calls.find(c => c.path === '/api/audit/backup/verify');
  assert.equal(verCall.body.snapshot_id, snap.snapshot_id);
  assert(host.textContent.includes('快照完整'));

  if (role === 'read_only') {
    assert(host.textContent.includes('运行健康告警'));
    assert(host.textContent.includes('建议 checkpoint'));
    assert(!findBtn(host, '立即备份'));
    assert(!findBtn(host, '保存备份配置'));
    assert(!findBtn(host, '预检还原'));
  } else {
    assert(host.textContent.includes('运行健康'));
    const backupSec = host.children.at(-1);
    const inputs = all(backupSec).filter(el => el.tagName === 'input');
    inputs[0].checked = true;   // enabled
    inputs[1].checked = true;   // include_signal_corpus
    inputs[3].value = '5';      // max_snapshots
    await findBtn(host, '保存备份配置').onclick();
    await flush();
    const cfgCall = calls.find(c => c.path === '/api/audit/backup/config');
    assert.equal(cfgCall.body.enabled, true);
    assert.equal(cfgCall.body.include_signal_corpus, true);
    assert.equal(cfgCall.body.max_snapshots, 5);
    assert(host.textContent.includes('自动备份已启用'));

    await findBtn(host, '立即备份').onclick();
    await flush();
    const runCall = calls.find(c => c.path === '/api/audit/backup/run');
    assert.equal(runCall.method, 'POST');

    assert(findBtn(host, '预检还原'));
    await findBtn(host, '预检还原').onclick();
    await flush();
    const preCall = calls.find(c => c.path === '/api/audit/backup/restore' && c.body.dry_run === true);
    assert(preCall);
    assert.equal(preCall.body.snapshot_id, snap.snapshot_id);
    assert(host.textContent.includes('预检还原通过'));

    assert(findBtn(host, '确认执行还原'));
    await findBtn(host, '确认执行还原').onclick();
    await flush();
    const applyCall = calls.find(c => c.path === '/api/audit/backup/restore' && c.body.dry_run === false);
    assert(applyCall);
    assert(host.textContent.includes('snap_pre_001'));
  }
  dispose();
  assert.equal(host.children.length, 0);
  assert(calls.every(c => c.signal && c.signal.aborted));
}
'''.replace("MODULE", json.dumps(js_src))
        proc = subprocess.run(
            [shutil.which("node"), "--input-type=module", "-"],
            input=script,
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
