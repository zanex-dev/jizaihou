import io
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from jizaihou.protocol.cdp_bridge import CdpPortScanner, resolve_browser_endpoint


class Discovery(unittest.TestCase):
    def test_browser_ports_are_resolved_per_profile_without_connecting(self):
        with TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp, JIZAIHOU_CDP_USER_DATA_DIRS=""), \
             patch("urllib.request.urlopen", side_effect=OSError), \
             patch("jizaihou.protocol.cdp_bridge.PersistentCdpSession") as session:
            dirs = [Path(tmp).resolve() / p for p in ("Google/Chrome/User Data", "Microsoft/Edge/User Data",
                    "Chromium/User Data", "Test Browser/Profile A", "Other Browser/Profile B")]
            for i, root in enumerate(dirs):
                root.mkdir(parents=True)
                (root / "DevToolsActivePort").write_text(f"{8750+i}\n/devtools/browser/instance-{i}", encoding="utf8")
            self.assertIsNone(resolve_browser_endpoint(8753))
            os.environ["JIZAIHOU_CDP_USER_DATA_DIRS"] = os.pathsep.join(map(str, dirs[3:]))
            for i in range(len(dirs)):
                self.assertEqual(resolve_browser_endpoint(8750+i), f"ws://127.0.0.1:{8750+i}/devtools/browser/instance-{i}")
            self.assertIsNone(resolve_browser_endpoint(8799))
            scan = CdpPortScanner(ports=(8751, 8753, 8754))
            rows = scan.scan(allow_browser_ws=False)
            self.assertEqual([r["port"] for r in rows], [8751, 8753, 8754])
            self.assertTrue(all(r["reason_code"] == "cdp_connect_required" for r in rows))
            self.assertNotIn("instance-", str(rows))
            self.assertNotIn(tmp, str(rows))
            session.assert_not_called()

    def test_bad_marker_cannot_hide_edge_or_override_explicit_file(self):
        with TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp, JIZAIHOU_CDP_USER_DATA_DIRS=""):
            bad = Path(tmp) / "Google/Chrome/User Data/DevToolsActivePort"
            edge = Path(tmp) / "Microsoft/Edge/User Data/DevToolsActivePort"
            for path in (bad, edge):
                path.parent.mkdir(parents=True)
            bad.write_bytes(b"\xff")
            edge.write_text("8751\n/devtools/browser/edge", encoding="utf8")
            self.assertEqual(resolve_browser_endpoint(8751), "ws://127.0.0.1:8751/devtools/browser/edge")
            with self.assertRaises(ValueError):
                resolve_browser_endpoint(8751, devtools_active_port=bad)
            with self.assertRaises(ValueError):
                resolve_browser_endpoint(8752)

    def test_extra_profiles_require_local_absolute_directories(self):
        with patch.dict(os.environ, LOCALAPPDATA=""), patch.object(Path, "open") as read:
            for directory in ("relative/User Data", "//remote/share/profile", "https://example.invalid/browser"):
                with self.subTest(directory=directory):
                    os.environ["JIZAIHOU_CDP_USER_DATA_DIRS"] = directory
                    with self.assertRaises(ValueError):
                        resolve_browser_endpoint(8754)
            read.assert_not_called()

    def test_custom_directory_cannot_redirect_the_marker(self):
        with TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA="", JIZAIHOU_CDP_USER_DATA_DIRS=tmp), \
             patch.object(Path, "is_junction", return_value=True), patch.object(Path, "open") as read:
            with self.assertRaises(ValueError):
                resolve_browser_endpoint(8754)
            read.assert_not_called()

    def test_ordinary_scan_does_not_request_permission(self):
        with TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp), \
             patch('urllib.request.urlopen',side_effect=OSError), \
             patch('jizaihou.protocol.cdp_bridge.PersistentCdpSession') as session:
            p=Path(tmp)/'Google/Chrome/User Data/DevToolsActivePort'
            p.parent.mkdir(parents=True)
            p.write_text('8765\n/devtools/browser/mock',encoding='utf8')
            scan=CdpPortScanner(ports=(8765,))
            for _ in range(2):
                r,=scan.scan(allow_browser_ws=False)
                self.assertEqual(r['reason_code'],'cdp_connect_required')
                self.assertNotIn('mock',str(r))
            session.assert_not_called()
            self.assertEqual(resolve_browser_endpoint(8765),'ws://127.0.0.1:8765/devtools/browser/mock')
            for bad in ('8766\n/devtools/browser/mock','8765\n/devtools/browser/bad?x','f'*4097):
                p.write_text(bad,encoding='utf8')
                with self.assertRaises(ValueError):
                    resolve_browser_endpoint(8765,devtools_active_port=p)
                self.assertEqual(scan.scan(allow_browser_ws=False,devtools_active_port=p)[0]['reason_code'],'cdp_active_port_invalid')

    def test_http_first(self):
        r = io.BytesIO(b'[{"id":"demo"}]')
        r.status = 200
        with patch('urllib.request.urlopen',return_value=r):
            self.assertEqual(CdpPortScanner(ports=(5678,)).scan(allow_browser_ws=False)[0]['id'],'demo')
