"""Joint checks use a temporary distribution built from the separate package's entry point."""
import os
from pathlib import Path
import subprocess
import sys
import unittest

CHECK = r"""
from pathlib import Path
from tempfile import TemporaryDirectory
import importlib.metadata
import os
import sys
import tomllib
from jizaihou.core.kernel import JizaiKernel

src = Path(os.environ["JIZAI_TEST_KEEPALIVE_DIR"]).resolve(strict=True)
project = tomllib.loads((src/"pyproject.toml").read_text(encoding="utf-8"))["project"]
name = "connection_keepalive"
group = "jizaihou.plugins"
spec = project["entry-points"][group][name]
assert project["name"] == "jizai-keepalive"
assert spec == "jizai_keepalive:create_plugin"
command = "connection.keepalive.plan"
with TemporaryDirectory() as tmp:
    meta = Path(tmp)/("jizai_keepalive-" + project["version"] + ".dist-info")
    meta.mkdir()
    (meta/"METADATA").write_text(f"Metadata-Version: 2.1\nName: {project['name']}\nVersion: {project['version']}\n",encoding="utf-8")
    (meta/"entry_points.txt").write_text(f"[{group}]\n{name} = {spec}\n",encoding="utf-8")
    sys.path[:0] = [tmp, str(src)]
    ep = importlib.metadata.distribution("jizai-keepalive").entry_points.select(group=group, name=name)
    assert len(ep) == 1 and next(iter(ep)).value == spec
    kernel = JizaiKernel(home=Path(tmp)/"home", auto_load_plugins=False)
    try:
        records = kernel.load_entry_point_plugins(entry_points=ep)
        mode = sys.argv[1]
        if mode != "enabled":
            assert "jizai_keepalive" not in sys.modules
            assert kernel.commands.get(command) is None
            if mode == "all_off":
                assert not records
            else:
                assert records[0].status == "skipped"
        else:
            assert records[0].status == "loaded", records
            assert Path(sys.modules["jizai_keepalive"].__file__).resolve().is_relative_to(src)
            plan = kernel.commands.get(command).handler
            assert plan(quiet_s=29, busy=False, misses=0)["after_s"] == 1
            assert plan(quiet_s=30, busy=False, misses=0)["action"] == "probe"
            assert plan(quiet_s=4, busy=False, misses=1)["action"] == "wait"
            assert plan(quiet_s=5, busy=False, misses=1)["action"] == "probe"
            assert kernel.unload_plugin(name)
            assert kernel.commands.get(command) is None
            assert kernel.load_entry_point_plugins(entry_points=ep)[0].status == "loaded"
            assert kernel.commands.get(command)
    finally:
        kernel.close()
"""


@unittest.skipUnless(os.environ.get("JIZAI_TEST_KEEPALIVE_DIR"), "Separate keepalive source not selected")
class Distribution(unittest.TestCase):
    def test_entry_point(self):
        for mode in ("all_off", "named_off", "enabled"):
            with self.subTest(mode=mode):
                env = dict(os.environ, JIZAIHOU_DISABLE_PLUGINS="1" if mode == "all_off" else "0",
                           JIZAIHOU_DISABLED_PLUGINS="connection_keepalive" if mode == "named_off" else "")
                result = subprocess.run([sys.executable, "-B", "-W", "error::ResourceWarning", "-c", CHECK, mode],
                                        cwd=Path(__file__).parents[1], env=env, capture_output=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn(b"ResourceWarning", result.stderr)
