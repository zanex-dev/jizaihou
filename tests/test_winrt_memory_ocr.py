"""WinRT transport stays in memory; no Windows process is launched by tests."""
import base64
import json
import subprocess
import unittest
from unittest.mock import patch

from jizaihou.vision.roi_reader import WinRtOcrBackend, _PS_WINRT_OCR_SCRIPT


class WinRtMemoryTests(unittest.TestCase):
    def test_stdin_transport_and_static_script_never_touch_files(self):
        backend = WinRtOcrBackend(platform="win32")
        png, lang = b"\x89PNG\r\n\x1a\nprivate", "en-US'; throw 'injected"
        with patch("builtins.open", side_effect=AssertionError("disk access")), \
                patch("tempfile.NamedTemporaryFile", side_effect=AssertionError("temporary PNG")), \
                patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, '{"text":"  读数 42  "}', "")) as run:
            self.assertEqual(backend.recognize_png(png, lang=lang), "读数 42")
        self.assertIs(backend.supports_in_memory, True)
        args, kwargs = run.call_args
        self.assertEqual(args[0], backend.build_command())
        self.assertNotIn(lang, args[0][-1])
        self.assertEqual(json.loads(kwargs["input"]), dict(png_b64=base64.b64encode(png).decode("ascii"), lang=lang))
        self.assertFalse(kwargs["shell"])
        self.assertEqual(kwargs["creationflags"], getattr(subprocess, "CREATE_NO_WINDOW", 0))
        for word in ("InMemoryRandomAccessStream", "DataWriter", "WriteBytes", "StoreAsync", "FlushAsync", "Seek(0)", "finally", "DetachStream", "Dispose"):
            self.assertIn(word, _PS_WINRT_OCR_SCRIPT)
        for word in ("StorageFile", "GetFileFromPathAsync", "Set-Content", "WriteAllBytes", "$req.path"):
            self.assertNotIn(word, _PS_WINRT_OCR_SCRIPT)

    def test_failures_do_not_relay_process_stderr_or_payload(self):
        backend = WinRtOcrBackend(platform="win32")
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1, "", "private OCR pixels")):
            with self.assertRaises(RuntimeError) as error: backend.recognize_png(b"private")
        self.assertNotIn("private", str(error.exception))
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("powershell", 15)):
            with self.assertRaises(subprocess.TimeoutExpired): backend.recognize_png(b"private")
        with patch("subprocess.run") as run:
            self.assertEqual(backend.recognize_png(b""), "")
            with self.assertRaises(TypeError): backend.recognize_png("not bytes")
            with self.assertRaises(ValueError): backend.recognize_png(b"png", lang="\x00")
            run.assert_not_called()
