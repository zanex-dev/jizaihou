"""Tests for Python 3.15 live PID remote attach and clean detach."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from jizaihou.launcher import AttachedTargetHandle, PythonLivePidAttacher
from jizaihou.protocol.jrp import JrpLoopbackClient


_DUMMY_TARGET_SCRIPT = """\
import sys
import time

player = {"hp": 100, "gold": 50}
ticks = 0
print("READY", flush=True)
while True:
    ticks += 1
    time.sleep(0.05)
"""


@unittest.skipUnless(hasattr(sys, "remote_exec"), "sys.remote_exec requires Python 3.14+")
class TestLivePidRemoteAttach(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="jizai_live_attach_")
        self.home = Path(self._tmpdir.name) / "jizai_home"
        self.script_path = Path(self._tmpdir.name) / "dummy_target.py"
        self.script_path.write_text(_DUMMY_TARGET_SCRIPT, encoding="utf-8")
        self.proc: subprocess.Popen[str] | None = None

    def tearDown(self) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=3.0)
            if self.proc.stdout is not None:
                self.proc.stdout.close()
            if self.proc.stderr is not None:
                self.proc.stderr.close()
        self._tmpdir.cleanup()

    def _start_dummy_process(self) -> subprocess.Popen[str]:
        proc = subprocess.Popen(
            [sys.executable, str(self.script_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.proc = proc
        assert proc.stdout is not None
        ready = proc.stdout.readline().strip()
        self.assertEqual(ready, "READY")
        return proc

    def test_attach_read_write_idempotent_and_detach_keeps_target_alive(self) -> None:
        proc = self._start_dummy_process()
        attacher = PythonLivePidAttacher(home=self.home)
        client = JrpLoopbackClient(timeout=3.0)

        # 1. Live attach to an unmodified running Python process.
        handle = attacher.attach(proc.pid, app_name="dummy_game", wait_timeout=5.0, auth_token="wave5-test")
        self.assertIsInstance(handle, AttachedTargetHandle)
        self.assertEqual(handle.pid, proc.pid)
        self.assertEqual(handle.app_name, "dummy_game")
        self.assertFalse(handle.reused)
        self.assertTrue(handle.endpoint.startswith("127.0.0.1:"))

        # Staging payload must be cleaned up after successful handshake.
        leftovers = list(attacher.staging_dir.glob("inject_*.py"))
        self.assertEqual(leftovers, [])

        # 2. Read and mutate live state over JRP/1.0.
        hp_res = client.inspect(handle.endpoint, path="player.hp", auth_token="wave5-test")
        self.assertEqual(hp_res["value"], 100)
        gold_res = client.inspect(handle.endpoint, path="player.gold", auth_token="wave5-test")
        self.assertEqual(gold_res["value"], 50)

        client.mutate(handle.endpoint, path="player.gold", value=9999, auth_token="wave5-test")
        self.assertEqual(client.inspect(handle.endpoint, path="player.gold", auth_token="wave5-test")["value"], 9999)

        client.undo(handle.endpoint, auth_token="wave5-test")
        self.assertEqual(client.inspect(handle.endpoint, path="player.gold", auth_token="wave5-test")["value"], 50)

        # 3. Repeated attach is idempotent and reuses the same endpoint.
        handle2 = attacher.attach(proc.pid, app_name="dummy_game", wait_timeout=5.0, auth_token="wave5-test")
        self.assertTrue(handle2.reused)
        self.assertEqual(handle2.endpoint, handle.endpoint)
        self.assertEqual(handle2.slot_id, handle.slot_id)

        # 4. Even if announcement file is removed, target re-announces existing server without opening a new port.
        attacher.registry.withdraw(handle.slot_id, pid=proc.pid)
        handle3 = attacher.attach(proc.pid, app_name="dummy_game", wait_timeout=5.0, auth_token="wave5-test")
        self.assertEqual(handle3.endpoint, handle.endpoint)

        # 5. Clean detach stops JRP server and withdraws announcement, while target stays alive.
        detach_res = attacher.detach(proc.pid, wait_timeout=3.0)
        self.assertEqual(detach_res, {"pid": proc.pid, "detached": True})
        self.assertEqual(
            [item for item in attacher.registry.list_active() if item.pid == proc.pid],
            [],
        )
        with self.assertRaises(Exception):
            client.handshake(handle.endpoint, auth_token="wave5-test")

        # Target process must still be alive after detach.
        time.sleep(0.15)
        self.assertIsNone(proc.poll())

    def test_refuses_self_attach_and_dead_pid(self) -> None:
        attacher = PythonLivePidAttacher(home=self.home)
        with self.assertRaises(ValueError):
            attacher.attach(os.getpid())
        with self.assertRaises(ProcessLookupError):
            attacher.attach(99999999)


if __name__ == "__main__":
    unittest.main()
