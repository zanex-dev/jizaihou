from __future__ import annotations

from pathlib import Path
import tempfile
import threading
import unittest

from jizaihou.analyzer import (
    AsyncDeepMiner,
    BaseCommandEntry,
    DeepDigJob,
    JizaiTrainerTable,
    PolyglotScanner,
    QuickTableBuilder,
    SUPPORTED_POLYGLOT_LANGUAGES,
    StateAddressEntry,
    compute_repo_fingerprint,
)


def _create_mock_repo(root: Path) -> None:
    (root / "editor").mkdir(parents=True)
    (root / "editor" / "__init__.py").write_text("", encoding="utf-8")
    (root / "editor" / "state.py").write_text(
        '''from dataclasses import dataclass


@dataclass
class CanvasState:
    """Core canvas state."""
    zoom: float = 1.0
    active_layer: str = "background"
    brush_size: int = 12


@dataclass(frozen=True)
class RenderConfig:
    width: int = 1920
    height: int = 1080
''',
        encoding="utf-8",
    )
    (root / "editor" / "controller.py").write_text(
        '''class CanvasController:
    """Controls canvas operations."""

    def __init__(self) -> None:
        self.current_mode = "draw"
        self._internal_cache = {}

    @property
    def opacity(self) -> float:
        """Current brush opacity."""
        return 1.0

    @opacity.setter
    def opacity(self, value: float) -> None:
        self._opacity = value

    @property
    def is_dirty(self) -> bool:
        return False

    def get_canvas_status(self) -> dict:
        """Return current canvas status."""
        return {}

    def set_brush_color(self, hex_color: str, alpha: float = 1.0) -> None:
        """Update active brush color."""
        pass

    def export_png(self, output_name: str, quality: int = 95) -> str:
        """Export canvas to PNG."""
        return output_name

    def _private_helper(self) -> None:
        pass
''',
        encoding="utf-8",
    )
    (root / "editor" / "broken.py").write_text(
        "def invalid_syntax(:\n    pass\n", encoding="utf-8"
    )

    # Directories that must be skipped by QuickTableBuilder and AsyncDeepMiner
    for skipped in (".git", "__pycache__", "tests", "_versions"):
        skip_dir = root / skipped
        skip_dir.mkdir(parents=True)
        (skip_dir / "ignored_state.py").write_text(
            '''from dataclasses import dataclass

@dataclass
class ShouldNotAppear:
    secret_state: str = "hidden"

def save_ignored() -> None:
    pass
''',
            encoding="utf-8",
        )


class TestTrainerTableContracts(unittest.TestCase):
    def test_validation_and_roundtrip(self) -> None:
        addr = StateAddressEntry(
            address="editor.state.CanvasState.zoom",
            kind="dataclass_field",
            source_file="editor/state.py",
            lineno=7,
            writable=True,
            summary="Canvas zoom level",
        )
        cmd = BaseCommandEntry(
            name="set_brush_color",
            call_path="editor.controller.CanvasController.set_brush_color",
            category="mutate",
            params_schema={
                "type": "object",
                "properties": {"hex_color": {"type": "str"}},
                "required": ["hex_color"],
            },
            source_file="editor/controller.py",
            lineno=25,
            summary="Update active brush color.",
        )
        table = JizaiTrainerTable(
            app_name="mock_editor",
            root_hint="mock_editor",
            addresses=(addr,),
            commands=(cmd,),
            version=1,
        )

        payload = table.to_dict()
        restored = JizaiTrainerTable.from_dict(payload)
        self.assertEqual(restored, table)

        with self.assertRaises(ValueError):
            BaseCommandEntry(
                name="bad",
                call_path="app.bad",
                category="destroy",
                params_schema={},
                source_file="app.py",
                lineno=1,
            )

        with self.assertRaises(ValueError):
            StateAddressEntry(
                address="",
                kind="dataclass_field",
                source_file="app.py",
                lineno=1,
            )

    def test_on_mutated_and_command_effect_validation(self) -> None:
        addr = StateAddressEntry(
            address="editor.state.CanvasState.zoom",
            kind="dataclass_field",
            source_file="editor/state.py",
            lineno=7,
            on_mutated="editor.view.repaint",
        )
        cmd = BaseCommandEntry(
            name="calc_bounds",
            call_path="editor.controller.calc_bounds",
            category="inspect",
            params_schema={},
            source_file="editor/controller.py",
            lineno=12,
            effect="pure",
        )
        self.assertEqual(addr.to_dict()["on_mutated"], "editor.view.repaint")
        self.assertEqual(cmd.to_dict()["effect"], "pure")
        self.assertEqual(StateAddressEntry.from_dict(addr.to_dict()), addr)
        self.assertEqual(BaseCommandEntry.from_dict(cmd.to_dict()), cmd)

        # Legacy payloads omitting on_mutated/effect keep backward-compatible defaults.
        legacy_addr = addr.to_dict()
        legacy_addr.pop("on_mutated")
        self.assertEqual(StateAddressEntry.from_dict(legacy_addr).on_mutated, "")

        legacy_cmd = cmd.to_dict()
        legacy_cmd.pop("effect")
        self.assertEqual(BaseCommandEntry.from_dict(legacy_cmd).effect, "external_io")

        with self.assertRaises(ValueError):
            BaseCommandEntry(
                name="bad_effect",
                call_path="app.bad_effect",
                category="mutate",
                params_schema={},
                source_file="app.py",
                lineno=1,
                effect="side_channel",
            )

        with self.assertRaises(TypeError):
            StateAddressEntry(
                address="app.State.x",
                kind="dataclass_field",
                source_file="app.py",
                lineno=1,
                on_mutated=123,  # type: ignore[arg-type]
            )

    def test_merge_entries_increments_version(self) -> None:
        addr1 = StateAddressEntry(
            address="app.State.zoom",
            kind="dataclass_field",
            source_file="app.py",
            lineno=5,
        )
        table_v1 = JizaiTrainerTable(
            app_name="demo",
            root_hint="demo",
            addresses=(addr1,),
            commands=(),
            version=1,
        )
        addr1_updated = StateAddressEntry(
            address="app.State.zoom",
            kind="dataclass_field",
            source_file="app.py",
            lineno=5,
            summary="Updated zoom doc",
        )
        addr2 = StateAddressEntry(
            address="app.State.layer",
            kind="dataclass_field",
            source_file="app.py",
            lineno=6,
        )
        cmd_new = BaseCommandEntry(
            name="save_project",
            call_path="app.Controller.save_project",
            category="commit",
            params_schema={"type": "object", "properties": {}},
            source_file="app.py",
            lineno=20,
        )

        table_v2 = table_v1.merge_entries(
            addresses=[addr1_updated, addr2],
            commands=[cmd_new],
        )
        self.assertEqual(table_v1.version, 1)
        self.assertEqual(table_v2.version, 2)
        self.assertEqual(len(table_v2.addresses), 2)
        self.assertEqual(table_v2.addresses[0].summary, "Updated zoom doc")
        self.assertEqual(len(table_v2.commands), 1)


class TestQuickTableBuilderAndAsyncDeepMiner(unittest.TestCase):
    def test_quick_table_builder_scans_and_skips_excluded_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = Path(tmp) / "mock_paint"
            repo_root.mkdir()
            _create_mock_repo(repo_root)

            builder = QuickTableBuilder()
            table = builder.build_base_table(repo_root)

            self.assertEqual(table.app_name, "mock_paint")
            self.assertEqual(table.version, 1)

            addr_map = {a.address: a for a in table.addresses}
            self.assertIn("editor.state.CanvasState.zoom", addr_map)
            self.assertTrue(addr_map["editor.state.CanvasState.zoom"].writable)
            self.assertIn("editor.state.RenderConfig.width", addr_map)
            self.assertFalse(addr_map["editor.state.RenderConfig.width"].writable)
            self.assertIn("editor.controller.CanvasController.opacity", addr_map)
            self.assertTrue(addr_map["editor.controller.CanvasController.opacity"].writable)
            self.assertIn("editor.controller.CanvasController.is_dirty", addr_map)
            self.assertFalse(addr_map["editor.controller.CanvasController.is_dirty"].writable)
            self.assertIn("editor.controller.CanvasController.current_mode", addr_map)

            # Excluded directories must never leak into table
            for addr in addr_map:
                self.assertNotIn("ShouldNotAppear", addr)

            cmd_map = {c.name: c for c in table.commands}
            self.assertIn("get_canvas_status", cmd_map)
            self.assertEqual(cmd_map["get_canvas_status"].category, "inspect")
            self.assertIn("set_brush_color", cmd_map)
            self.assertEqual(cmd_map["set_brush_color"].category, "mutate")
            self.assertEqual(
                cmd_map["set_brush_color"].params_schema.get("required"),
                ["hex_color"],
            )
            self.assertIn("export_png", cmd_map)
            self.assertEqual(cmd_map["export_png"].category, "commit")
            self.assertNotIn("_private_helper", cmd_map)
            self.assertNotIn("save_ignored", cmd_map)

    def test_async_deep_miner_slices_job_flow_and_hot_merge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = Path(tmp) / "mock_paint"
            repo_root.mkdir()
            _create_mock_repo(repo_root)

            builder = QuickTableBuilder()
            base_table = builder.build_base_table(repo_root)

            miner = AsyncDeepMiner()
            slices = miner.plan_deep_slices(repo_root, "export png quality", top_k=3)
            self.assertGreaterEqual(len(slices), 1)
            self.assertIn("export_png", slices[0].symbol)
            self.assertIn("def export_png", slices[0].snippet)

            callback_event = threading.Event()
            callback_jobs: list[DeepDigJob] = []

            def _on_done(job: DeepDigJob) -> None:
                callback_jobs.append(job)
                callback_event.set()

            job_id = miner.submit_dig_job(
                repo_root,
                "brush color opacity",
                callback=_on_done,
                top_k=4,
            )
            finished = miner.wait_job(job_id, timeout=5.0)
            self.assertTrue(callback_event.wait(timeout=5.0))
            self.assertEqual(finished.status, "completed")
            self.assertEqual(len(callback_jobs), 1)
            self.assertGreaterEqual(len(finished.slices), 1)

            merged = miner.merge_discovered(
                base_table,
                commands=[
                    BaseCommandEntry(
                        name="batch_export_layers",
                        call_path="editor.controller.CanvasController.batch_export_layers",
                        category="commit",
                        params_schema={"type": "object", "properties": {}},
                        source_file="editor/controller.py",
                        lineno=35,
                        summary="Discovered via AI deep slice.",
                    )
                ],
            )
            self.assertEqual(merged.version, base_table.version + 1)
            self.assertIn(
                "batch_export_layers",
                {c.name for c in merged.commands},
            )

    def test_async_deep_miner_handles_missing_repo_gracefully(self) -> None:
        miner = AsyncDeepMiner()
        job_id = miner.submit_dig_job("nonexistent_repo_dir_xyz", "find state")
        finished = miner.wait_job(job_id, timeout=5.0)
        self.assertEqual(finished.status, "failed")
        self.assertIsNotNone(finished.error)


def _create_polyglot_repo(root: Path) -> None:
    _create_mock_repo(root)

    # TypeScript: interface + class + comment/string traps
    (root / "web").mkdir(parents=True)
    (root / "web" / "store.ts").write_text(
        '''// class FakeCommented { public secretState: string; }
export interface ViewportState {
    zoomLevel: number;
    readonly devicePixelRatio: number;
}

export class TimelineController {
    public activeFrame: number = 0;
    private _hiddenToken: string = "set_fake_action() {}";

    public setPlaybackSpeed(speed: number, loop?: boolean): void {
        /* export function commentedOut() {} */
        this.activeFrame = speed;
    }

    public exportTimeline(format: string = "mp4"): string {
        return format;
    }
}
''',
        encoding="utf-8",
    )

    # Rust: pub struct + impl (&self -> inspect, &mut self -> mutate)
    (root / "native" / "src").mkdir(parents=True)
    (root / "native" / "src" / "engine.rs").write_text(
        '''pub struct AudioEngine {
    pub master_volume: f32,
    internal_buffer: Vec<f32>,
}

impl AudioEngine {
    pub fn current_peak(&self) -> f32 {
        self.master_volume
    }

    pub fn adjust_gain(&mut self, delta: f32) {
        self.master_volume += delta;
    }
}
''',
        encoding="utf-8",
    )

    # Go: exported struct + receiver methods
    (root / "daemon").mkdir(parents=True)
    (root / "daemon" / "server.go").write_text(
        '''package daemon

type SessionConfig struct {
    MaxWorkers int
    ActiveMode string
    secretKey  string
}

func (s *SessionConfig) SetActiveMode(mode string) {
    s.ActiveMode = mode
}

func (s SessionConfig) GetStatus() string {
    return s.ActiveMode
}
''',
        encoding="utf-8",
    )

    # C++ with Qt Q_PROPERTY (writable & readonly) + public/private sections
    (root / "qt_ui").mkdir(parents=True)
    (root / "qt_ui" / "brush_widget.hpp").write_text(
        '''class BrushWidget : public QObject {
    Q_OBJECT
    Q_PROPERTY(double brushOpacity READ brushOpacity WRITE setBrushOpacity NOTIFY opacityChanged)
    Q_PROPERTY(int layerCount READ layerCount)
private:
    int hiddenCounter;
public:
    double strokeWidth;
    void resetBrush();
};
''',
        encoding="utf-8",
    )

    # C# class with properties and methods
    (root / "dotnet").mkdir(parents=True)
    (root / "dotnet" / "SceneHost.cs").write_text(
        '''public class SceneHost {
    public float CameraZoom { get; set; }
    public string EngineVersion { get; }

    public void SaveScene(string path) {
    }
}
''',
        encoding="utf-8",
    )

    # Config files: Cargo.toml & package.json
    (root / "Cargo.toml").write_text(
        '''[package]
name = "polyglot-studio"
version = "0.2.5"

[dependencies]
serde = "1.0"
''',
        encoding="utf-8",
    )
    (root / "package.json").write_text(
        '''{
  "name": "polyglot-studio-ui",
  "version": "1.0.0",
  "scripts": {
    "build": "vite build"
  }
}
''',
        encoding="utf-8",
    )


class TestPolyglotScannerAndFingerprint(unittest.TestCase):
    def test_supported_languages_and_legacy_from_dict_compat(self) -> None:
        self.assertEqual(
            SUPPORTED_POLYGLOT_LANGUAGES,
            ("python", "typescript", "javascript", "rust", "go", "cpp", "csharp", "config"),
        )
        legacy_payload = {
            "app_name": "legacy_app",
            "root_hint": "legacy_app",
            "version": 1,
            "addresses": [
                {
                    "address": "app.State.zoom",
                    "kind": "dataclass_field",
                    "source_file": "app.py",
                    "lineno": 10,
                }
            ],
            "commands": [
                {
                    "name": "save_doc",
                    "call_path": "app.save_doc",
                    "category": "commit",
                    "params_schema": {},
                    "source_file": "app.py",
                    "lineno": 20,
                }
            ],
        }
        table = JizaiTrainerTable.from_dict(legacy_payload)
        self.assertEqual(table.languages, ())
        self.assertEqual(table.repo_fingerprint, "")
        self.assertEqual(table.addresses[0].language, "python")
        self.assertEqual(table.addresses[0].runtime_hint, "")
        self.assertEqual(table.commands[0].language, "python")

    def test_polyglot_repo_scan_and_fingerprint_stability(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = Path(tmp) / "polyglot_studio"
            repo_root.mkdir()
            _create_polyglot_repo(repo_root)

            fp1 = compute_repo_fingerprint(repo_root)
            fp2 = compute_repo_fingerprint(repo_root)
            self.assertEqual(fp1, fp2)
            self.assertEqual(len(fp1), 64)

            builder = QuickTableBuilder()
            table = builder.build_base_table(repo_root)
            self.assertEqual(table.repo_fingerprint, fp1)

            for expected_lang in ("python", "typescript", "rust", "go", "cpp", "csharp", "config"):
                self.assertIn(expected_lang, table.languages)

            addr_map = {a.address: a for a in table.addresses}
            cmd_map = {c.call_path: c for c in table.commands}

            # TypeScript
            self.assertIn("web.store.ViewportState.zoomLevel", addr_map)
            self.assertTrue(addr_map["web.store.ViewportState.zoomLevel"].writable)
            self.assertIn("web.store.ViewportState.devicePixelRatio", addr_map)
            self.assertFalse(addr_map["web.store.ViewportState.devicePixelRatio"].writable)
            self.assertNotIn("web.store.FakeCommented.secretState", addr_map)
            self.assertIn("web.store.TimelineController.setPlaybackSpeed", cmd_map)
            self.assertEqual(
                cmd_map["web.store.TimelineController.setPlaybackSpeed"].category, "mutate"
            )
            self.assertIn("web.store.TimelineController.exportTimeline", cmd_map)
            self.assertEqual(
                cmd_map["web.store.TimelineController.exportTimeline"].category, "commit"
            )

            # Rust: &self -> inspect, &mut self -> mutate
            self.assertIn("native.src.engine.AudioEngine.master_volume", addr_map)
            self.assertEqual(
                addr_map["native.src.engine.AudioEngine.master_volume"].language, "rust"
            )
            self.assertIn("native.src.engine.AudioEngine.current_peak", cmd_map)
            self.assertEqual(
                cmd_map["native.src.engine.AudioEngine.current_peak"].category, "inspect"
            )
            self.assertIn("native.src.engine.AudioEngine.adjust_gain", cmd_map)
            self.assertEqual(
                cmd_map["native.src.engine.AudioEngine.adjust_gain"].category, "mutate"
            )

            # Go
            self.assertIn("daemon.server.SessionConfig.ActiveMode", addr_map)
            self.assertNotIn("daemon.server.SessionConfig.secretKey", addr_map)
            self.assertIn("daemon.server.SessionConfig.SetActiveMode", cmd_map)
            self.assertIn("daemon.server.SessionConfig.GetStatus", cmd_map)

            # C++ & Qt Q_PROPERTY
            self.assertIn("qt_ui.brush_widget.BrushWidget.brushOpacity", addr_map)
            self.assertTrue(addr_map["qt_ui.brush_widget.BrushWidget.brushOpacity"].writable)
            self.assertEqual(
                addr_map["qt_ui.brush_widget.BrushWidget.brushOpacity"].runtime_hint, "qt/cpp"
            )
            self.assertIn("qt_ui.brush_widget.BrushWidget.layerCount", addr_map)
            self.assertFalse(addr_map["qt_ui.brush_widget.BrushWidget.layerCount"].writable)
            self.assertNotIn("qt_ui.brush_widget.BrushWidget.hiddenCounter", addr_map)
            self.assertIn("qt_ui.brush_widget.BrushWidget.resetBrush", cmd_map)

            # C#
            self.assertIn("dotnet.SceneHost.SceneHost.CameraZoom", addr_map)
            self.assertTrue(addr_map["dotnet.SceneHost.SceneHost.CameraZoom"].writable)
            self.assertIn("dotnet.SceneHost.SceneHost.EngineVersion", addr_map)
            self.assertFalse(addr_map["dotnet.SceneHost.SceneHost.EngineVersion"].writable)
            self.assertIn("dotnet.SceneHost.SceneHost.SaveScene", cmd_map)

            # Config (Cargo.toml & package.json)
            self.assertIn("config.Cargo.toml.package.name", addr_map)
            self.assertEqual(addr_map["config.Cargo.toml.package.name"].language, "config")
            self.assertIn("config.package.json.scripts.build", addr_map)

            # Roundtrip & merge preserves fingerprint and merges languages
            restored = JizaiTrainerTable.from_dict(table.to_dict())
            self.assertEqual(restored, table)
            merged = table.merge_entries(
                addresses=[
                    StateAddressEntry(
                        address="web.extra.jsFlag",
                        kind="store_field",
                        source_file="web/extra.js",
                        lineno=1,
                        language="javascript",
                        runtime_hint="js/node",
                    )
                ]
            )
            self.assertEqual(merged.repo_fingerprint, fp1)
            self.assertIn("javascript", merged.languages)

            # Modifying a file changes the fingerprint
            (repo_root / "Cargo.toml").write_text(
                '[package]\nname = "polyglot-studio"\nversion = "0.2.6"\n',
                encoding="utf-8",
            )
            fp3 = compute_repo_fingerprint(repo_root)
            self.assertNotEqual(fp1, fp3)

            # Cross-language AsyncDeepMiner slicing
            miner = AsyncDeepMiner()
            rust_slices = miner.plan_deep_slices(repo_root, "AudioEngine adjust gain", top_k=3)
            self.assertGreaterEqual(len(rust_slices), 1)
            self.assertTrue(
                any("AudioEngine" in s.symbol or "adjust_gain" in s.symbol for s in rust_slices)
            )
            qt_slices = miner.plan_deep_slices(repo_root, "BrushWidget brushOpacity", top_k=3)
            self.assertGreaterEqual(len(qt_slices), 1)
            self.assertTrue(any("BrushWidget" in s.symbol for s in qt_slices))
            self.assertIsInstance(PolyglotScanner(), PolyglotScanner)


if __name__ == "__main__":
    unittest.main()
